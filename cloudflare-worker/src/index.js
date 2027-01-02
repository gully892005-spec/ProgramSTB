// ══════════════════════════════════════════════════════════════
// Trimite notificările de tură și de chat — rulează pe Cloudflare Workers
//
// Aceeași logică ca vechiul .github/scripts/trimite.js, dar aici cron-ul
// e nativ Cloudflare: rulează pe infrastructura de margine, nu într-o
// coadă de build-uri ca GitHub Actions, deci nu mai are întârzieri de
// zeci de minute — pornește la minutul programat, aproape mereu.
// ══════════════════════════════════════════════════════════════

// ══════════════════════════════════════════════════════════════
// PUSH NATIV PENTRU CLOUDFLARE WORKERS
//
// Biblioteca 'web-push' nu merge aici: folosește modulul https din
// Node, care nu există în Workers ("https.request is not implemented").
// Reimplementăm protocolul Web Push direct peste Web Crypto + fetch:
//   - criptare aes128gcm (RFC 8291)
//   - autentificare VAPID cu JWT semnat ES256 (RFC 8292)
// ══════════════════════════════════════════════════════════════

const _enc = new TextEncoder();

function _b64u(b) {
  const a = b instanceof Uint8Array ? b : new Uint8Array(b);
  let s = '';
  for (const x of a) s += String.fromCharCode(x);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function _unb64u(str) {
  const s = String(str).replace(/-/g, '+').replace(/_/g, '/');
  const pad = s.length % 4 ? '='.repeat(4 - (s.length % 4)) : '';
  const bin = atob(s + pad);
  const b = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) b[i] = bin.charCodeAt(i);
  return b;
}

function _cat(...arr) {
  let n = 0;
  for (const a of arr) n += a.length;
  const out = new Uint8Array(n);
  let i = 0;
  for (const a of arr) { out.set(a, i); i += a.length; }
  return out;
}

async function _hmac(keyBytes, data) {
  const k = await crypto.subtle.importKey('raw', keyBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await crypto.subtle.sign('HMAC', k, data));
}

// Token-ul care dovedește serverului de push că noi suntem cei care
// dețin cheia VAPID. Valabil 12 ore, generat la fiecare trimitere.
// [OPTIMIZARE] Tokenul VAPID depinde doar de serverul de push (Google, Apple,
// Mozilla), nu de destinatar, și e valabil 12 ore. Înainte se semna câte unul
// pentru fiecare notificare: la 55 de colegi însemna 55 de semnături ECDSA
// pentru două-trei servere distincte. Acum se calculează o dată pe rulare.
// La fel și importul cheii private, care se făcea tot de atâtea ori.
const _cacheToken = new Map();   // audiență -> { token, expira }
let _cacheCheie = null;

async function _cheieSemnare(publicKey, privateKey) {
  if (_cacheCheie) return _cacheCheie;
  const pub = _unb64u(publicKey);
  const jwk = {
    kty: 'EC', crv: 'P-256', ext: true,
    x: _b64u(pub.slice(1, 33)),
    y: _b64u(pub.slice(33, 65)),
    d: String(privateKey).replace(/=+$/, '')
  };
  _cacheCheie = await crypto.subtle.importKey('jwk', jwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  return _cacheCheie;
}

async function _vapidToken(audience, subject, publicKey, privateKey) {
  const acum = Math.floor(Date.now() / 1000);
  const dinCache = _cacheToken.get(audience);
  // Refolosim atâta timp cât mai are cel puțin o oră de trăit
  if (dinCache && dinCache.expira - acum > 3600) return dinCache.token;

  const key = await _cheieSemnare(publicKey, privateKey);
  const head = _b64u(_enc.encode(JSON.stringify({ typ: 'JWT', alg: 'ES256' })));
  const expira = acum + 12 * 3600;
  const body = _b64u(_enc.encode(JSON.stringify({ aud: audience, exp: expira, sub: subject })));
  const sig = new Uint8Array(await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' }, key, _enc.encode(head + '.' + body)
  ));
  const token = head + '.' + body + '.' + _b64u(sig);
  _cacheToken.set(audience, { token, expira });
  return token;
}

// Criptăm mesajul astfel încât doar browserul destinatarului să-l poată
// citi — serverul de push (Google/Apple/Mozilla) nu vede conținutul.
async function _cripteaza(sub, text) {
  const uaPub = _unb64u(sub.keys.p256dh);
  const auth  = _unb64u(sub.keys.auth);

  const efemer = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const asPub  = new Uint8Array(await crypto.subtle.exportKey('raw', efemer.publicKey));
  const uaKey  = await crypto.subtle.importKey('raw', uaPub, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const secret = new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: uaKey }, efemer.privateKey, 256));

  const prkKey = await _hmac(auth, secret);
  const ikm    = await _hmac(prkKey, _cat(_enc.encode('WebPush: info\x00'), uaPub, asPub, new Uint8Array([1])));

  const salt = crypto.getRandomValues(new Uint8Array(16));
  const prk  = await _hmac(salt, ikm);
  const cek   = (await _hmac(prk, _cat(_enc.encode('Content-Encoding: aes128gcm\x00'), new Uint8Array([1])))).slice(0, 16);
  const nonce = (await _hmac(prk, _cat(_enc.encode('Content-Encoding: nonce\x00'),     new Uint8Array([1])))).slice(0, 12);

  const aes = await crypto.subtle.importKey('raw', cek, { name: 'AES-GCM' }, false, ['encrypt']);
  const ct  = new Uint8Array(await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: nonce }, aes, _cat(_enc.encode(text), new Uint8Array([2]))
  ));

  const rs = new Uint8Array(4);
  new DataView(rs.buffer).setUint32(0, 4096);
  return _cat(salt, rs, new Uint8Array([65]), asPub, ct);
}

// Înlocuitorul lui webpush.sendNotification. Aruncă eroare cu
// .statusCode, ca restul codului să poată curăța abonamentele moarte.
// [v11] Un număr de serviciu poate avea mai multe telefoane — de serviciu și
// personal. Înainte, în cloud încăpea un singur abonament: fiecare telefon îl
// suprascria pe celălalt la sincronizare, deci notificările ajungeau doar pe
// ultimul care deschisese aplicația, fără ca omul să afle.
//
// Acum abonamentele stau într-o listă, `subs`, cheie = id-ul telefonului.
// `sub` (vechiul câmp) rămâne citit, ca cine n-a apucat să treacă pe versiunea
// nouă a aplicației să nu rămână fără notificări.
function abonamentele(u) {
  const out = [];
  const vazute = new Set();
  const pune = (id, sub) => {
    if (!sub || !sub.endpoint || vazute.has(sub.endpoint)) return;
    vazute.add(sub.endpoint);
    out.push({ id, sub });
  };
  if (u && u.subs && typeof u.subs === 'object') {
    for (const id of Object.keys(u.subs)) {
      const v = u.subs[id];
      pune(id, v && v.sub ? v.sub : v);
    }
  }
  pune('_vechi', u && u.sub);
  return out;
}

// Trimite același mesaj pe toate telefoanele omului. Abonamentele moarte se
// șterg pe loc, fiecare din locul lui, ca să nu se adune gunoi în cloud.
// ══════════════════════════════════════════════════════════════
// [5.2] BUGETUL DE CERERI AL UNEI RULĂRI
// Planul gratuit Cloudflare oprește orice cerere peste 50 într-o rulare
// („Too many subrequests”). Când chatul era activ, notificările de chat
// consumau tot, iar restul rulării (anunțuri, arhivă, curățenie și chiar
// rezumatul pentru panou) cădea. Acum numărăm cererile, păstrăm o rezervă
// pentru marcaje și rezumat, iar ce nu încape se trimite la rularea următoare.
// ══════════════════════════════════════════════════════════════
// [10.4] planul Workers Paid: 10.000 de cereri pe rulare (gratuit: 50). Ținem 1000, cu marjă mare.
// Dacă revii vreodată la planul gratuit, pune înapoi 50 — altfel rularea crapă la cererea 51.
const LIMITA_CERERI = 1000, REZERVA_CERERI = 14, REZERVA_TURE = 6;
let _SR_ACTIV = null;
const _fetchCF = globalThis.fetch;
globalThis.fetch = function (...a) { if (_SR_ACTIV) _SR_ACTIV.n++; return _fetchCF(...a); };
function _srRamase(env) { const b = env && env._sr; return b ? LIMITA_CERERI - b.n - b.pend : 99; }
// pentru o notificare: lasă rezerva neatinsă
function _srRezerva(env, k, prioritar) {
  const b = env && env._sr; if (!b) return true;
  // [10.4] alertele de tură pot folosi și o parte din rezervă (rămân 6 cereri pentru scrierile de la final)
  if (b.n + b.pend + k > LIMITA_CERERI - (prioritar ? REZERVA_TURE : REZERVA_CERERI)) { b.amanate++; return false; }
  b.pend += k; return true;
}
function _srElibereaza(env, k) { const b = env && env._sr; if (b) b.pend = Math.max(0, b.pend - k); }

async function trimiteToate(env, nr, u, text, optiuni, vapid) {
  const lista = abonamentele(u);
  if (!lista.length) return { trimise: 0, moarte: 0 };
  // [5.2] nu mai încape în rularea asta: rămâne pentru următoarea (fără marcaj)
  if (!_srRezerva(env, lista.length, !!(optiuni && optiuni.prioritar))) return { trimise: 0, moarte: 0, amanat: true };
  try { return await _trimiteToate(env, nr, u, text, optiuni, vapid, lista); }
  finally { _srElibereaza(env, lista.length); }
}
async function _trimiteToate(env, nr, u, text, optiuni, vapid, lista) {
  let trimise = 0, moarte = 0, ultimaEroare = null;
  for (const { id, sub } of lista) {
    try {
      await trimitePush(sub, text, optiuni, vapid);
      trimise++;
    } catch (e) {
      // [4.3] 404/410 = abonament mort; 400 „abonament incomplet” = date stricate în cloud.
      // Amândouă se șterg, doar acel telefon.
      if (e.statusCode === 404 || e.statusCode === 410 || (e.statusCode === 400 && /incomplet/.test(e.message || ''))) {
        moarte++;
        const cale = id === '_vechi' ? `push/${nr}/sub.json` : `push/${nr}/subs/${id}.json`;
        await fetch(urlBroadcast(env, cale), { method: 'DELETE' }).catch(() => {});
      } else {
        // [4.3] Înainte, prima eroare de alt fel (ex. 403, 429, 500 de la serverul de push)
        // oprea bucla: celelalte telefoane ale omului nu mai primeau nimic. Dacă eroarea
        // ținea (un abonament făcut cu altă cheie), omul nu mai primea NICIO notificare.
        ultimaEroare = e;
      }
    }
  }
  // Aruncăm doar dacă n-a ajuns pe niciun telefon, ca rularea să noteze eroarea și să reîncerce.
  if (!trimise && ultimaEroare) throw ultimaEroare;
  return { trimise, moarte };
}

async function trimitePush(sub, text, optiuni, vapid) {
  if (!sub || !sub.endpoint || !sub.keys || !sub.keys.p256dh || !sub.keys.auth) {
    const e = new Error('abonament incomplet');
    e.statusCode = 400;
    throw e;
  }
  const audienta = new URL(sub.endpoint).origin;
  const [token, corp] = await Promise.all([
    _vapidToken(audienta, vapid.subject, vapid.publicKey, vapid.privateKey),
    _cripteaza(sub, text)
  ]);

  const r = await fetch(sub.endpoint, {
    method: 'POST',
    headers: {
      'TTL': String((optiuni && optiuni.TTL) || 3600),
      'Content-Encoding': 'aes128gcm',
      'Content-Type': 'application/octet-stream',
      'Urgency': (optiuni && optiuni.urgency) || 'normal',
      'Authorization': `vapid t=${token}, k=${vapid.publicKey}`
    },
    body: corp,
    signal: AbortSignal.timeout(10000)   // [22.6] un telefon la care serverul de push nu răspunde nu mai ține pe loc alertele celorlalți
  });

  if (!r.ok) {
    const detaliu = await r.text().catch(() => '');
    const e = new Error(`${r.status} ${detaliu.slice(0, 120)}`.trim());
    e.statusCode = r.status;
    throw e;
  }
  return r.status;
}

// Fereastră de siguranță — mult mai mică decât la GitHub Actions,
// pentru că aici cron-ul chiar rulează la 5 minute, nu "quand poate".
const INTARZIERE_MAX = 30;

// [OPTIMIZARE] Notificările plecau una câte una: fiecare aștepta răspunsul
// serverului de push înainte de următoarea. La zeci de abonați, o rulare
// dura secunde bune degeaba — sunt așteptări de rețea, nu calcul.
// Le trimitem pe grupuri de 10, ca să nu deschidem prea multe conexiuni
// simultan (Cloudflare limitează la 6 conexiuni deschise per worker).
const GRUP = 10;

async function peGrupuri(elemente, treaba) {
  const rezultate = [];
  for (let i = 0; i < elemente.length; i += GRUP) {
    const felie = elemente.slice(i, i + GRUP);
    // [7.3] o înregistrare stricată (ex. start care nu e text) nu mai oprește toată rularea
    rezultate.push(...await Promise.all(felie.map(x => Promise.resolve().then(() => treaba(x)).catch(e => ({ eroare: `${x}: ${String((e && e.message) || e).slice(0, 80)}` })))));
  }
  return rezultate;
}

// [4.5] Marcajele „am trimis” (tură, seara, sărbătoare, chat, anunț) se scriau
// câte unul pe om, fiecare o cerere separată. Cloudflare limitează cererile pe
// rulare (50 pe planul gratuit), iar la un mesaj în chat către mulți colegi
// limita se atingea și restul nu mai primeau nimic. Acum toate marcajele unei
// etape pleacă într-o singură cerere (actualizare pe mai multe căi).
async function _marcajeScrie(env, cale, m) {
  const chei = Object.keys(m || {}); if (!chei.length) return;
  for (let i = 0; i < chei.length; i += 300) {
    const parte = {}; for (const k of chei.slice(i, i + 300)) parte[k] = m[k];
    // [10.4] cu cheia de server (ca _fbPatch): fără ea, scrierea în adminJetoane era refuzată de reguli
    // și panoul arăta „Worker-ul n-a mai rulat”, deși rula
    await fetch(urlBroadcast(env, cale + '.json'), { method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(parte) }).catch(() => {});
  }
}

// Un abonament expirat (utilizator care a șters aplicația) trebuie curățat.
async function stergeAbonament(env, nr) {
  await fetch(urlBroadcast(env, `push/${nr}.json`), { method: 'DELETE' }).catch(() => {});   // [15.05] cu cheia
}

// ══════════════════════════════════════════════════════════════
// "DE CÂND" ARE OMUL DREPTUL LA NOTIFICĂRI
//
// Cine activează push-ul azi nu trebuie să primească dintr-o dată tot ce
// s-a trimis înainte: anunțurile din ultimele zile, notificarea de seară
// sau sărbătoarea de dimineață. Aplicația scrie `pushDin` (momentul
// activării) la abonare, iar aici sărim peste orice moment anterior lui.
//
// Abonații vechi nu au câmpul — pentru ei nu filtrăm nimic, altfel le-am
// tăia notificări legitime.
// ══════════════════════════════════════════════════════════════
function inainteDeAbonare(u, momentMs) {
  const din = Number(u && u.pushDin) || 0;
  return din > 0 && momentMs < din;
}

// Transformă o oră din ziua curentă (minute de la miezul nopții) în timp real,
// ca s-o putem compara cu pushDin. Ora României e UTC+3 vara, UTC+2 iarna —
// o luăm din diferența dintre ceasul local formatat și UTC, ca să nu greșim
// la schimbarea orei.
function momentulZilei(dataISO, minute) { return momentRo(dataISO, minute); }
// [7.4] Ora României → timp real, corect și în nopțile cu schimbarea orei
// (25.10.2026: 04:00 → 03:00; 28.03.2027: 03:00 → 04:00). Înainte se lucra
// cu minutele ceasului, iar în noaptea de 25.10 alerta de la 04:30 pleca
// cu 2 ore înainte, iar primăvara se pierdeau alertele dintre 03:00 și 04:00.
const _fmtZiRo = new Intl.DateTimeFormat('sv-SE', { timeZone: 'Europe/Bucharest' });
const _ziRoIso = ms => _fmtZiRo.format(new Date(ms));   // [14.6] ziua din România, ca 2026-11-11
const _fmtRo = new Intl.DateTimeFormat('en-US', { timeZone: 'Europe/Bucharest', hourCycle: 'h23',
  year: 'numeric', month: 'numeric', day: 'numeric', hour: 'numeric', minute: 'numeric', second: 'numeric' });
function _decalajRo(ms) {
  const p = {}; for (const x of _fmtRo.formatToParts(new Date(ms))) p[x.type] = x.value;
  const h = Number(p.hour) % 24;
  return Date.UTC(+p.year, +p.month - 1, +p.day, h, +p.minute, +p.second) - Math.floor(ms / 1000) * 1000;
}
function momentRo(dataISO, minute) {
  const [a, l, z] = String(dataISO).split('-').map(Number);
  const u = Date.UTC(a, l - 1, z, 0, minute, 0);
  return u - _decalajRo(u - _decalajRo(u));
}

// ══════════════════════════════════════════════════════════════
// SCRIEREA ÎN /broadcast — doar workerul are voie
//
// Odată ce regula Firebase pentru /broadcast devine "citire da, scriere nu",
// nimeni din aplicație nu mai poate strecura un anunț fals care ajunge ca
// notificare pe telefoanele tuturor colegilor. Workerul trece de regulă cu
// cheia de serviciu (FB_SECRET), ținută tot ca secret în Cloudflare.
//
// Dacă FB_SECRET nu e configurat, funcționează exact ca înainte — util ca să
// poți urca worker-ul fără să blochezi nimic până schimbi regula.
// ══════════════════════════════════════════════════════════════
// [7.3] ?shallow=true trebuie pus după ?auth=…, altfel se pierde parola
function _urlShallow(env, cale) { const u = urlBroadcast(env, cale); return u + (u.includes('?') ? '&' : '?') + 'shallow=true'; }
function urlBroadcast(env, cale) {
  // [2.7] Nicio cale cu „..”, „#”, „\” sau „.”/„/” codate: fetch le-ar rezolva și ar
  // scrie în alt loc din Firebase decât cel cerut (ex. adminJetoane).
  if (/(^|\/)\.\.?(\/|$)|#|\\|%2e|%2f|%5c/i.test(String(cale).split('?')[0])) throw new Error('Cale nepermisă');
  const u = `${env.FB_URL}/${cale}`;
  return env.FB_SECRET ? `${u}?auth=${encodeURIComponent(env.FB_SECRET)}` : u;
}

// Depourile pentru care se poate urca o repartizare. Aceleași chei ca în
// db.json și în aplicație — se folosesc ca nume de folder în Firebase.
const DEPOURI = ['dudesti', 'giurgiu', 'victoria', 'titan', 'alexandria',
                 'colentina', 'militari', 'budesti', 'autobuze', 'troleibuze'];

// ══════════════════════════════════════════════════════════════
// UTILIZATORI BLOCAȚI
//
// Lista stă în /blocati/<nr> și se scrie DOAR de aici, cu cheia de serviciu.
// Regula Firebase trebuie să fie ".read": true, ".write": false — altfel
// cel blocat s-ar putea șterge singur din listă.
//
// Blocarea oprește cu adevărat notificările (aici, în worker, nu are cum s-o
// ocolească). Ecranul de blocare din aplicație e o măsură de bună-cuviință:
// programul e în telefonul lui și merge și fără internet.
// ══════════════════════════════════════════════════════════════
async function citesteBlocati(env) {
  try {
    const b = await getJSON(urlBroadcast(env, 'blocati.json'));   // [15.05]
    return b && typeof b === 'object' ? b : {};
  } catch (e) {
    return {};   // dacă nu putem citi lista, nu blocăm pe nimeni din greșeală
  }
}

function nrCurat(x) {
  return String(x || '').replace(/[^0-9]/g, '').slice(0, 12);
}
// [14.1] În listă pot apărea și chei care nu sunt numere (ex. „baza”: o aplicație fără număr
// de serviciu scria în stats//baza). nrCurat le transforma în „” și nu se puteau deschide
// sau șterge. Pentru fișă și ștergere acceptăm și o cheie din litere, așa cum e.
function nrSauCheie(x) {
  const n = nrCurat(x); if (n) return n;
  const k = String(x || '').trim();
  return /^[A-Za-z][A-Za-z0-9_-]{0,30}$/.test(k) ? k : '';
}

function acumRo() {
  // [FIX v12.6] Era `hour12: false`, care în unele motoare JS dă ora
  // miezului nopții ca „24\", nu „00\" — și atunci data formatată e a zilei
  // dinainte. În primele minute după miezul nopții cronul ar fi lucrat cu
  // ziua greșită și cu minutul 1440. `hourCycle: 'h23'` cere explicit 00–23,
  // iar dacă totuși vine 24, rotim noi ziua înainte.
  const f = new Intl.DateTimeFormat('sv-SE', {
    timeZone: 'Europe/Bucharest',
    year: 'numeric', month: '2-digit', day: '2-digit',
    hour: '2-digit', minute: '2-digit', hourCycle: 'h23'
  });
  const s = f.format(new Date());
  const [data, ora] = s.split(' ');
  let [h, m] = ora.split(':').map(Number);
  if (h === 24) {
    const [a, l, z] = data.split('-').map(Number);
    const d = new Date(Date.UTC(a, l - 1, z));
    d.setUTCDate(d.getUTCDate() + 1);
    const p = n => String(n).padStart(2, '0');
    return { data: `${d.getUTCFullYear()}-${p(d.getUTCMonth() + 1)}-${p(d.getUTCDate())}`, minute: m };
  }
  return { data, minute: h * 60 + m };
}

async function getJSON(url) {
  const r = await fetch(url);
  if (!r.ok) throw new Error('HTTP ' + r.status + ' la ' + url);
  return r.json();
}

async function trimiteTure(env, toti, numere, now, vapid) {
  let trimise = 0, sarite = 0, expirate = 0, intarziate = 0, maxIntarziere = 0; const listaIntarziate = [];
  const marcaje = {};   // [4.5]
  const erori = [];

  // [10.4] Înainte, utilizatorii erau luați în ordinea numărului de serviciu.
  // Când într-o rulare erau mai multe alerte decât încap în limita de cereri,
  // restul se amânau — și tot ultimii din listă rămâneau pe dinafară la
  // rularea următoare, de câteva ori la rând (alerta de „1 oră” venea cu
  // 10–15 minute întârziere). Acum întâi găsim, fără nicio cerere, TOATE
  // alertele de trimis, apoi le trimitem pe cele mai vechi primele.
  const _gaseste = (nr) => {
    const u = toti[nr];
    if (!u || !abonamentele(u).length || !Array.isArray(u.ture)) return { sarit: 1 };
    if (u.alerteTura === false) return { sarit: 1 };   // [4.5] omul a apăsat „Dezactivează” la alertele dinainte de tură

    // Un coleg poate cere mai multe alerte pentru aceeași tură (2 ore, 1 oră,
    // 30 de minute). Fiecare are marcajul ei, altfel a doua ar fi luată drept
    // trimisă. Ținem ultimele marcaje într-o listă, nu doar pe ultimul.
    const trimiseDeja = Array.isArray(u.trimise) ? u.trimise : (u.trimis ? [u.trimis] : []);

    // Plasă de siguranță: aplicația trimite și lista `zile`, cu descrierea
    // fiecărei zile. Dacă acolo scrie că azi e liber sau concediu, nu trimitem
    // alerta de tură, oricât de veche ar fi lista de ture. Așa nu mai ajunge
    // pe telefon tura rămasă în cloud de la alt depou sau de la un coleg.
    const _liber = d => { const x = Array.isArray(u.zile) ? u.zile.find(y => y && y.data === d) : null; return !!(x && x.lucrata === false); };   // [7.4] și pentru mâine
    const acumMs = Date.now();

    // [2.7] O tură care începe după miezul nopții (ex. 00:30, liniile de noapte)
    // are alerta de „cu o oră înainte" în ziua de dinainte. Înainte nu pleca.
    const maine = (() => { const [a, l, z] = now.data.split('-').map(Number); return new Date(Date.UTC(a, l - 1, z + 1)).toISOString().slice(0, 10); })();
    for (const t of u.ture) {
      if (!t || !t.data || !t.start) continue;
      if (t.data !== now.data && t.data !== maine) continue;
      if (_liber(t.data)) continue;

      const [h, m] = String(t.start).split(':').map(Number);
      if (isNaN(h) || isNaN(m)) continue;
      const startMs = momentRo(t.data, h * 60 + m);   // [7.4] în timp real

      const timpi = Array.isArray(t.mins) && t.mins.length
        ? t.mins.map(Number).filter(x => x > 0)
        : [Number(t.minBefore) || 60];

      let minBefore = null, tinta = null, marcaj = null;

      for (const cat of timpi) {
        const t2 = startMs - cat * 60000;
        const d2 = (acumMs - t2) / 60000;
        // [10.4] rularea cea mai apropiată de moment o trimite, chiar dacă e cu până la 2 minute înainte;
        // altfel o alertă de la 13:57 aștepta rularea de la 14:00, iar una „la fix” pierdea rularea dacă ceasul o lua cu o clipă înainte
        if (d2 < -2.5 || d2 >= INTARZIERE_MAX) continue;
        const mc = `${t.data}_${t.start}_${cat}`;
        if (trimiseDeja.includes(mc)) continue;
        if (inainteDeAbonare(u, t2)) continue;   // [22.6] s-a abonat după ce trecuse alerta asta; următoarea a aceleiași ture vine la timp (înainte aștepta până la 30 de minute)
        minBefore = cat; tinta = t2; marcaj = mc;
        break;
      }
      if (marcaj === null) continue;

      return { nr, u, t, startMs, minBefore, tinta, marcaj, trimiseDeja };

    }
    return {};
  };
  const deTrimis = [];
  for (const nr of numere) {
    let r; try { r = _gaseste(nr); } catch (e) { r = { eroare: `${nr}: ${String((e && e.message) || e).slice(0, 80)}` }; }
    if (r.marcaj) deTrimis.push(r);
    else { sarite += r.sarit || 0; if (r.eroare && erori.length < 3) erori.push(r.eroare); }
  }
  deTrimis.sort((x, y) => x.tinta - y.tinta);   // cea mai întârziată întâi

  const rezultate = await peGrupuri(deTrimis, async (c) => {
    const { nr, u, t, startMs, minBefore, tinta, marcaj, trimiseDeja } = c;
    const acumMs = Date.now();
      const ramase = Math.round((startMs - acumMs) / 60000);
      // „Tură în 116 minute" se citește greu. Peste o oră scriem „1h 56m".
      const cat = ramase >= 60
        ? `${Math.floor(ramase / 60)}h${ramase % 60 ? ' ' + (ramase % 60) + 'm' : ''}`
        : `${ramase} min`;
      const payload = JSON.stringify(ramase > 0 ? {
        title: `🚃 Tură în ${cat}`,
        body: t.text ? `${t.text}\nPregătește-te!` : `Plecare la ${t.start}. Pregătește-te!`,
        tag: 'tura-' + t.data,
        start: startMs, ora: t.start,   // [11.8] telefonul recalculează „Tură în …” când o arată (iPhone o poate primi cu întârziere)
        url: './'
      } : {
        title: `🚃 Tura ta a început`,
        body: t.text || `Plecare la ${t.start}`,
        tag: 'tura-' + t.data,
        url: './'
      });

      try {
        const r = await trimiteToate(env, nr, u, payload, { TTL: Math.max(300, Math.min(3600, Math.round((startMs - acumMs) / 1000) + 600)), urgency: 'high', prioritar: true }, vapid);   // [11.8] după începutul turei (+10 min) serverul de push n-o mai livrează
        if (r.amanat) { marcaje[`${nr}/amanatLa`] = acumMs; return { amanat: 1 }; }   // [5.2] la rularea următoare
        if (!r.trimise) return { expirat: 1 };
        marcaje[`${nr}/trimise`] = trimiseDeja.concat(marcaj).slice(-12);   // [4.5] scrise toate odată, mai jos
        // [10.4] urmă pentru diagnostic: când trebuia și când a plecat de fapt
        const intarziere = Math.max(0, Math.round((acumMs - tinta) / 60000));
        const urcat = Date.parse(u.updat || '') || 0;
        marcaje[`${nr}/ultimaAlerta`] = { tura: `${t.data} ${t.start}`, cat: minBefore, trebuia: tinta, plecat: acumMs, intarziere,
          motiv: intarziere < 5 ? 'ok' : (urcat > tinta ? 'tura urcată din aplicație după momentul alertei' : ((Number(u.amanatLa) || 0) >= tinta ? 'amânată (prea multe alerte în aceeași rulare)' : 'rularea automată a întârziat sau a eșuat')) };
        return { trimis: 1, intarziere, nr, motiv: marcaje[`${nr}/ultimaAlerta`].motiv, tura: `${t.start}/${minBefore}` };
      } catch (e) {
        return { eroare: `${nr}: ${e.statusCode || '-'} ${String(e.message || e).slice(0, 80)}` };   // [4.3] apare în raport
      }
  });
  for (const r of rezultate) {
    trimise  += r.trimis  || 0;
    expirate += r.expirat || 0;
    if (r.trimis && r.intarziere >= 5) { intarziate++; maxIntarziere = Math.max(maxIntarziere, r.intarziere); if (listaIntarziate.length < 20) listaIntarziate.push({ nr: r.nr, tura: r.tura, min: r.intarziere, motiv: r.motiv }); }
    if (r.eroare && erori.length < 3) erori.push(r.eroare);
  }
  // cei care au primit acum alerta de tură nu mai primesc și anunțul de mai jos în aceeași rulare
  const auPrimit = new Set(deTrimis.map(c => c.nr));

  // [7.4] anunțul „deschide aplicația” — cel mai puțin urgent, după alertele de tură
  await peGrupuri(numere.filter(nr => !auPrimit.has(nr)), async (nr) => {
    const u = toti[nr];
    // [7.4] Telefonul urcă turele pe câteva săptămâni înainte. Cine nu deschide aplicația
    // rămâne fără alerte când se termină lista — fără să afle. Acum primește o notificare
    // (cel mult o dată la 3 zile, între 10 și 20) cu câteva zile înainte să se termine.
    if (u && abonamentele(u).length && u.alerteTura !== false && now.minute >= 600 && now.minute < 1200) {
      const ultima = (Array.isArray(u.ture) ? u.ture : []).map(t => t && t.data).filter(Boolean).sort().pop() || '';
      const urcat = Date.parse(u.updat || '') || 0;
      const peste4 = (() => { const [a, l, z] = now.data.split('-').map(Number); return new Date(Date.UTC(a, l - 1, z + 4)).toISOString().slice(0, 10); })();
      if (urcat && Date.now() - urcat > 7 * 864e5 && ultima < peste4 && (Number(u.expiraAnuntat) || 0) < Date.now() - 3 * 864e5) {
        try {
          const r = await trimiteToate(env, nr, u, JSON.stringify({ title: '📅 Deschide aplicația Program STB',
            body: 'N-ai mai deschis-o de ceva vreme și se termină turele pentru care primești alerte. Deschide-o o dată ca să le primești în continuare.',
            tag: 'expira-ture', url: './' }), { TTL: 12 * 3600, urgency: 'normal' }, vapid);
          if (r.trimise) { marcaje[`${nr}/expiraAnuntat`] = Date.now(); }
        } catch (e) {}
      }
    }
  });

  await _marcajeScrie(env, 'push', marcaje);   // [4.5]
  return { trimise, sarite, expirate, erori, intarziate, maxIntarziere, listaIntarziate };
}

async function trimiteChat(env, toti, numere, vapid) {
  let recent;
  try { recent = await getJSON(urlBroadcast(env, 'chat/recent.json')); }   // [15.05]
  catch (e) { return { chatTrimise: 0, eroare: e.message }; }
  if (!recent) return { chatTrimise: 0 };

  const mesaje = Object.values(recent).filter(m => m && m.t).sort((a, b) => a.t - b.t);
  const ultimul = mesaje.length ? mesaje[mesaje.length - 1].t : 0;
  if (!ultimul) return { chatTrimise: 0 };

  let chatTrimise = 0;
  const marcaje = {};   // [4.5]
  await peGrupuri(numere, async (nr) => {
    const u = toti[nr];
    if (!u || !abonamentele(u).length) return;
    if (u.chatMute === true) return;

    const vazut = Number(u.chatSeen) || 0;
    const notificat = Number(u.chatNotificat) || 0;
    // [FIX v12.6] Toate celelalte notificări sar peste ce s-a întâmplat înainte
    // de activarea push-ului; chatul nu o făcea. Cine pornea notificările
    // primea imediat un „mesaje noi" pentru discuții de dinaintea lui.
    const dinPush = Number(u.pushDin) || 0;
    // [14.6] 10 secunde de îngăduință după ultima citire. „Am văzut până la…” e ora mesajului (de pe
    // server) sau ceasul telefonului care citește; ora din ping e ceasul telefonului care SCRIE. Fără
    // îngăduință, cei aflați chiar atunci în chat — și cel care a scris — primeau „X a scris un mesaj nou”.
    const referinta = Math.max(vazut ? vazut + 10000 : 0, notificat, dinPush);
    const noi = mesaje.filter(m => m.t > referinta);
    if (noi.length === 0) return;

    const nume = [...new Set(noi.map(m => m.n).filter(Boolean))];
    const cine = nume.length === 1 ? nume[0]
               : nume.length === 2 ? `${nume[0]} și ${nume[1]}`
               : `${nume[0]} și încă ${nume.length - 1}`;
    const body = noi.length === 1 ? `${cine} a scris un mesaj nou` : `${noi.length} mesaje noi de la ${cine}`;

    try {
      // [FIX v12.6] la fel ca la seara/sărbători: numărăm doar ce a ajuns
      // chiar pe un telefon. Marcajul primea `.catch` — fără el, o eroare de
      // rețea la scriere ieșea din try și notificarea de chat se repeta la
      // fiecare rulare de cinci minute.
      const rez = await trimiteToate(env, nr, u, JSON.stringify({
        title: '💬 Chat STB', body, tag: 'chat', urgent: false, discret: true, url: './?deschide=chat'   // [4.5] atingerea deschide chatul
      }), { TTL: 1800, urgency: 'normal' }, vapid);
      if (!rez.trimise) return;
      marcaje[`${nr}/chatNotificat`] = ultimul;   // [4.5]
      chatTrimise++;
    } catch (e) {
      // [4.3] trimiteToate șterge singur doar telefoanele moarte; aici nu mai ștergem tot nodul omului
    }
  });

  await _marcajeScrie(env, 'push', marcaje);   // [4.5]
  // curățăm jurnalul de mesaje mai vechi de 24h — [4.5] o singură cerere, nu una pe mesaj
  const limita = Date.now() - 24 * 3600 * 1000, vechi = {};
  for (const [k, m] of Object.entries(recent)) if (!m || !m.t || m.t < limita) vechi[k] = null;
  await _marcajeScrie(env, 'chat/recent', vechi);

  return { chatTrimise };
}

// ══════════════════════════════════════════════════════════════
// SĂRBĂTORI LEGALE
// Aceeași listă ca în aplicație, ca să nu apară nepotriviri între ce
// scrie în calendar și ce zice notificarea. Anunțul pleacă dimineața,
// în ziua respectivă, către toți cei cu notificări pornite.
// ══════════════════════════════════════════════════════════════
const SARB={"2026-1-1":"Anul Nou","2026-1-2":"Anul Nou","2026-1-6":"Boboteaza","2026-1-7":"Sf. Ioan Botezătorul","2026-1-24":"Unirea Principatelor","2026-4-10":"Vinerea Mare","2026-4-12":"Paște","2026-4-13":"Paște","2026-5-1":"Ziua Muncii","2026-5-31":"Rusalii","2026-6-1":"Ziua Copilului · Rusalii","2026-8-15":"Sf. Maria","2026-11-30":"Sf. Andrei","2026-12-1":"Ziua Națională","2026-12-25":"Crăciun","2026-12-26":"Crăciun","2027-1-1":"Anul Nou","2027-1-2":"Anul Nou","2027-1-6":"Boboteaza","2027-1-7":"Sf. Ioan Botezătorul","2027-1-24":"Unirea Principatelor","2027-4-30":"Vinerea Mare","2027-5-1":"Ziua Muncii","2027-5-2":"Paște","2027-5-3":"Paște","2027-6-1":"Ziua Copilului","2027-6-20":"Rusalii","2027-6-21":"Rusalii","2027-8-15":"Sf. Maria","2027-11-30":"Sf. Andrei","2027-12-1":"Ziua Națională","2027-12-25":"Crăciun","2027-12-26":"Crăciun","2028-1-1":"Anul Nou","2028-1-2":"Anul Nou","2028-1-6":"Boboteaza","2028-1-7":"Sf. Ioan Botezătorul","2028-1-24":"Unirea Principatelor","2028-4-14":"Vinerea Mare","2028-4-16":"Paște","2028-4-17":"Paște","2028-5-1":"Ziua Muncii","2028-6-1":"Ziua Copilului","2028-6-4":"Rusalii","2028-6-5":"Rusalii","2028-8-15":"Sf. Maria","2028-11-30":"Sf. Andrei","2028-12-1":"Ziua Națională","2028-12-25":"Crăciun","2028-12-26":"Crăciun","2029-1-1":"Anul Nou","2029-1-2":"Anul Nou","2029-1-6":"Boboteaza","2029-1-7":"Sf. Ioan Botezătorul","2029-1-24":"Unirea Principatelor","2029-4-6":"Vinerea Mare","2029-4-8":"Paște","2029-4-9":"Paște","2029-5-1":"Ziua Muncii","2029-5-27":"Rusalii","2029-5-28":"Rusalii","2029-6-1":"Ziua Copilului","2029-8-15":"Sf. Maria","2029-11-30":"Sf. Andrei","2029-12-1":"Ziua Națională","2029-12-25":"Crăciun","2029-12-26":"Crăciun","2030-1-1":"Anul Nou","2030-1-2":"Anul Nou","2030-1-6":"Boboteaza","2030-1-7":"Sf. Ioan Botezătorul","2030-1-24":"Unirea Principatelor","2030-4-26":"Vinerea Mare","2030-4-28":"Paște","2030-4-29":"Paște","2030-5-1":"Ziua Muncii","2030-6-1":"Ziua Copilului","2030-6-16":"Rusalii","2030-6-17":"Rusalii","2030-8-15":"Sf. Maria","2030-11-30":"Sf. Andrei","2030-12-1":"Ziua Națională","2030-12-25":"Crăciun","2030-12-26":"Crăciun","2031-1-1":"Anul Nou","2031-1-2":"Anul Nou","2031-1-6":"Boboteaza","2031-1-7":"Sf. Ioan Botezătorul","2031-1-24":"Unirea Principatelor","2031-4-11":"Vinerea Mare","2031-4-13":"Paște","2031-4-14":"Paște","2031-5-1":"Ziua Muncii","2031-6-1":"Ziua Copilului · Rusalii","2031-6-2":"Rusalii","2031-8-15":"Sf. Maria","2031-11-30":"Sf. Andrei","2031-12-1":"Ziua Națională","2031-12-25":"Crăciun","2031-12-26":"Crăciun","2032-1-1":"Anul Nou","2032-1-2":"Anul Nou","2032-1-6":"Boboteaza","2032-1-7":"Sf. Ioan Botezătorul","2032-1-24":"Unirea Principatelor","2032-4-30":"Vinerea Mare","2032-5-1":"Ziua Muncii","2032-5-2":"Paște","2032-5-3":"Paște","2032-6-1":"Ziua Copilului","2032-6-20":"Rusalii","2032-6-21":"Rusalii","2032-8-15":"Sf. Maria","2032-11-30":"Sf. Andrei","2032-12-1":"Ziua Națională","2032-12-25":"Crăciun","2032-12-26":"Crăciun","2033-1-1":"Anul Nou","2033-1-2":"Anul Nou","2033-1-6":"Boboteaza","2033-1-7":"Sf. Ioan Botezătorul","2033-1-24":"Unirea Principatelor","2033-4-22":"Vinerea Mare","2033-4-24":"Paște","2033-4-25":"Paște","2033-5-1":"Ziua Muncii","2033-6-1":"Ziua Copilului","2033-6-12":"Rusalii","2033-6-13":"Rusalii","2033-8-15":"Sf. Maria","2033-11-30":"Sf. Andrei","2033-12-1":"Ziua Națională","2033-12-25":"Crăciun","2033-12-26":"Crăciun","2034-1-1":"Anul Nou","2034-1-2":"Anul Nou","2034-1-6":"Boboteaza","2034-1-7":"Sf. Ioan Botezătorul","2034-1-24":"Unirea Principatelor","2034-4-7":"Vinerea Mare","2034-4-9":"Paște","2034-4-10":"Paște","2034-5-1":"Ziua Muncii","2034-5-28":"Rusalii","2034-5-29":"Rusalii","2034-6-1":"Ziua Copilului","2034-8-15":"Sf. Maria","2034-11-30":"Sf. Andrei","2034-12-1":"Ziua Națională","2034-12-25":"Crăciun","2034-12-26":"Crăciun","2035-1-1":"Anul Nou","2035-1-2":"Anul Nou","2035-1-6":"Boboteaza","2035-1-7":"Sf. Ioan Botezătorul","2035-1-24":"Unirea Principatelor","2035-4-27":"Vinerea Mare","2035-4-29":"Paște","2035-4-30":"Paște","2035-5-1":"Ziua Muncii","2035-6-1":"Ziua Copilului","2035-6-17":"Rusalii","2035-6-18":"Rusalii","2035-8-15":"Sf. Maria","2035-11-30":"Sf. Andrei","2035-12-1":"Ziua Națională","2035-12-25":"Crăciun","2035-12-26":"Crăciun","2036-1-1":"Anul Nou","2036-1-2":"Anul Nou","2036-1-6":"Boboteaza","2036-1-7":"Sf. Ioan Botezătorul","2036-1-24":"Unirea Principatelor","2036-4-18":"Vinerea Mare","2036-4-20":"Paște","2036-4-21":"Paște","2036-5-1":"Ziua Muncii","2036-6-1":"Ziua Copilului","2036-6-8":"Rusalii","2036-6-9":"Rusalii","2036-8-15":"Sf. Maria","2036-11-30":"Sf. Andrei","2036-12-1":"Ziua Națională","2036-12-25":"Crăciun","2036-12-26":"Crăciun"};

function sarbatoareaZilei(dataISO) {
  const [a, l, z] = dataISO.split('-').map(Number);
  return SARB[`${a}-${l}-${z}`] || null;
}

async function trimiteSarbatori(env, toti, numere, now, vapid) {
  // Fereastră de dimineață: 08:00–09:59, o singură dată pe zi.
  if (now.minute < 8 * 60 || now.minute >= 10 * 60) return { trimise: 0 };

  const nume = sarbatoareaZilei(now.data);
  if (!nume) return { trimise: 0 };

  let trimise = 0;
  const erori = [], marcaje = {};   // [4.5]

  await peGrupuri(numere, async (nr) => {
    const u = toti[nr];
    if (!u || !abonamentele(u).length) return;
    if (u.sarbTrimis === now.data) return;
    // s-a abonat după ora la care pleca anunțul de sărbătoare
    if (inainteDeAbonare(u, momentulZilei(now.data, 8 * 60))) return;

    // Dacă știm ce are omul azi, i-o spunem în același mesaj —
    // sărbătoare legală nu înseamnă automat zi liberă la transport.
    const zi = Array.isArray(u.zile) ? u.zile.find(x => x && x.data === now.data) : null;
    const t  = Array.isArray(u.ture) ? u.ture.find(x => x && x.data === now.data) : null;
    let corp = 'Sărbătoare legală';
    if (t) corp += ` · azi ai tură: ${t.text || t.start}`;
    else if (zi) corp += ` · azi: ${zi.txt}`;

    try {
      // [FIX v12.6] vezi nota de la notificarea de seară: fără verificarea
      // asta, marcajul se punea și când n-a ajuns pe niciun telefon.
      const rez = await trimiteToate(env, nr, u, JSON.stringify({
        title: `🎉 ${nume}`,
        body: corp,
        tag: 'sarb-' + now.data,
        url: './'
      }), { TTL: 43200, urgency: 'normal' }, vapid);
      if (!rez.trimise) return;

      marcaje[`${nr}/sarbTrimis`] = now.data;   // [4.5]
      trimise++;
    } catch (e) {
      if (erori.length < 3) {   // [4.3] nu mai ștergem tot nodul omului (toate telefoanele și setările)
        erori.push(`${nr}: ${e.statusCode || '-'} ${e.message || e}`);
      }
    }
  });
  await _marcajeScrie(env, 'push', marcaje);   // [4.5]
  return { trimise, erori };
}

// ══════════════════════════════════════════════════════════════
// NOTIFICAREA DE SEARĂ ("ce ai mâine")
//
// Era făcută în aplicație, cu un cronometru în pagină — deci pleca doar
// dacă aplicația era deschisă la ora aia. Cu telefonul blocat nu venea
// niciodată. Aici o trimitem ca push adevărat, la fel ca anunțurile.
// ══════════════════════════════════════════════════════════════
const ZILE_RO = ['Duminică', 'Luni', 'Marți', 'Miercuri', 'Joi', 'Vineri', 'Sâmbătă'];

function ziuaUrmatoare(dataISO) {
  const [a, l, z] = dataISO.split('-').map(Number);
  const d = new Date(Date.UTC(a, l - 1, z));
  d.setUTCDate(d.getUTCDate() + 1);
  const p = n => String(n).padStart(2, '0');
  return {
    iso: `${d.getUTCFullYear()}-${p(d.getUTCMonth() + 1)}-${p(d.getUTCDate())}`,
    zi: ZILE_RO[d.getUTCDay()],
    numar: d.getUTCDate()
  };
}

// Ora la care omul vrea notificarea de seara, în minute de la miezul nopții.
// Implicit 20:00, dar fiecare și-o poate muta din aplicație.
function oraSerii(u) {
  const v = Number(u && u.oraSeara);
  return (Number.isFinite(v) && v >= 0 && v < 24 * 60) ? v : 20 * 60;
}

// [13.6] Zi pusă singură din foaia de repartizare și neatinsă de om.
function _ziAuto(z) {
  return !!(z && typeof z === 'object' && z._auto && ((Number(z._m) || 0) < 1e9));
}

// ══ [14.11] „DESCHIDE APLICAȚIA”: foaia sau indicatorii s-au schimbat, dar telefonul are în cloud turele vechi ══
// Alertele de tură pleacă după lista de ture urcată de TELEFON (el știe orele, din indicatori).
// Worker-ul nu poate reface singur lista: are foaia, dar nu și tot ce face aplicația din ea.
// Deci cât timp omul nu deschide aplicația după ce s-a urcat o foaie corectată, foaia zilei,
// foaia pe luna viitoare sau indicatori noi, alerta vine după tura VECHE (sau nu vine deloc).
// Aici ținem minte CE s-a schimbat și pentru cine; cronul compară cu ce e în cloud și, doar
// dacă nu se potrivește și omul n-a mai deschis aplicația de atunci, îi trimite o singură
// notificare: „deschide aplicația o dată”. Cine a deschis-o între timp nu primește nimic.
const _DA_CALE = 'deAnuntat';
const _daZi = (rand, z) => { if (rand == null) return ''; const v = Array.isArray(rand) ? rand[z - 1] : (typeof rand === 'object' ? (rand[z] !== undefined ? rand[z] : rand[String(z)]) : ''); return String(v == null ? '' : v).trim().toUpperCase(); };
const _daCod = v => String(v && typeof v === 'object' ? (v.cod || '') : (v == null ? '' : v)).trim().toUpperCase();

// La urcarea unei foi: ce zile (de azi încolo) s-au schimbat, pentru cei care au notificări.
async function _daFoaie(env, depou, luna, lunara, vechiLun, zl, vechiZl) {
  const azi = acumRo().data;
  if (luna < azi.slice(0, 7)) return 0;
  const abon = (await getJSON(_urlShallow(env, 'push.json')).catch(() => null)) || {};
  const [a, l] = luna.split('-').map(Number); const zileLuna = new Date(Date.UTC(a, l, 0)).getUTCDate();
  const sch = {};
  const pune = (nr, iso, cod) => { if (/^[A-Za-z0-9_-]{1,40}$/.test(nr)) (sch[nr] = sch[nr] || {})[iso] = String(cod).slice(0, 20); };
  for (const nr of Object.keys(lunara)) {
    if (!abon[nr]) continue;
    for (let z = 1; z <= zileLuna; z++) {
      const iso = `${luna}-${String(z).padStart(2, '0')}`; if (iso < azi) continue;
      const nou = _daZi(lunara[nr], z);
      if (!nou || nou === _daZi(vechiLun[nr], z)) continue;      // celula goală / necitită nu spune nimic
      pune(nr, iso, nou);
    }
  }
  for (const iso of Object.keys(zl)) {
    if (iso < azi) continue; const z = Number(iso.slice(8));
    for (const nr of Object.keys(zl[iso] || {})) {
      if (!abon[nr]) continue;
      const v = zl[iso][nr], cod = _daCod(v); if (!cod) continue;
      const inainte = vechiZl[iso] ? vechiZl[iso][nr] : undefined;
      const codVechi = inainte !== undefined && inainte !== null ? _daCod(inainte) : _daZi(lunara[nr] !== undefined ? lunara[nr] : vechiLun[nr], z);
      const oraN = v && typeof v === 'object' ? String(v.start || '') : '', oraV = inainte && typeof inainte === 'object' ? String(inainte.start || '') : '';
      if (cod !== codVechi || (inainte && oraV !== oraN)) pune(nr, iso, cod + (/^\d{1,2}:\d{2}$/.test(oraN) ? '@' + oraN.padStart(5, '0') : ''));
    }
  }
  const numere = Object.keys(sch); if (!numere.length) return 0;
  const exista = (await getJSON(urlBroadcast(env, `${_DA_CALE}/foaie.json`)).catch(() => null)) || {};
  const patch = {};
  for (const nr of numere) {
    const z = Object.assign({}, (exista[nr] && exista[nr].z) || {}, sch[nr]);
    const chei = Object.keys(z).filter(k => k >= azi).sort().slice(0, 10);
    patch[nr] = { la: Date.now(), dep: depou, z: Object.fromEntries(chei.map(k => [k, z[k]])) };
  }
  await _marcajeScrie(env, `${_DA_CALE}/foaie`, patch);
  return numere.length;
}
// La publicarea indicatorilor: orele de plecare noi ale fiecărui tur, pe fel de zi.
async function _daIndicatori(env, p) {
  try {
    const t = {};
    const ad = (tab, k, ora) => { const K = String(k).toUpperCase().replace('/', '_'); if (!/^[A-Z0-9]+_[A-Z0-9]+$/.test(K)) return; const T = (t[tab] = t[tab] || {}); const L = (T[K] = T[K] || []); const o = ora || 'X'; if (!L.includes(o)) L.push(o); };
    for (const tab of ['zl', 'we', 'l', 's', 'd']) {
      const T = p[tab]; if (!T) continue;
      for (const [k, v] of Object.entries(T.set || {})) {
        if (!v || typeof v !== 'object') continue;
        if (v.s1 || v.s2) { if (v.s1) ad(tab, k, v.s1.i); if (v.s2) ad(tab, k, v.s2.i); }
        else for (const sc of ['1', '2', '0']) if (Array.isArray(v[sc])) ad(tab, k, v[sc][0]);
      }
      for (const k of (T.del || [])) if (!(t[tab] && t[tab][String(k).toUpperCase().replace('/', '_')])) ad(tab, k, null);
    }
    if (!Object.keys(t).length) return;
    await _fbPut(env, `${_DA_CALE}/ind/${p.id}`, { la: Date.now(), dep: p.dep, din: p.valabilDin, ...(p.panaLa && p.panaLa !== '9999-12-31' ? { pana: p.panaLa } : {}), t });
  } catch (e) {}
}
// „L5 T7 11:55–20:46” / „N101 T3 …” → { linie:'5', tur:'7' }
function _daTuraDinText(txt) {
  const m = /^L?(\S+) T(\d+)(?:\s|$)/.exec(String(txt || '')); if (!m) return null;
  return { linie: m[1].toUpperCase().replace(/^N1(\d\d)$/, '5$1'), tur: m[2] };
}
// Ce are telefonul în cloud pentru ziua asta se potrivește cu foaia?
function _daLaFel(u, iso, codOra, dep) {
  const [cod, ora] = String(codOra || '').split('@');
  const t = Array.isArray(u.ture) ? u.ture.find(x => x && x.data === iso) : null;
  const m = /^(\d+)\/([A-Z0-9]+)$/.exec(cod);
  if (m) {
    const zi = Array.isArray(u.zile) ? u.zile.find(x => x && x.data === iso && x.lucrata) : null;
    const p = _daTuraDinText((t && t.text) || (zi && zi.txt) || '');
    if (!p || p.tur !== m[1] || p.linie !== m[2].replace(/^N1(\d\d)$/, '5$1')) return false;
    if (ora && (dep === 'autobuze' || dep === 'troleibuze') && t && t.start && t.start !== ora) return false;
    return true;
  }
  if (cod === 'L' || cod === 'CO' || cod === 'CM') return !t;   // zi fără tură: nu trebuie să plece nicio alertă
  return true;                                                   // rezervă, VMA, coduri necunoscute: n-avem ce compara
}
async function trimiteDeschide(env, toti, numere, now, vapid) {
  let tot = null;
  try { tot = await getJSON(urlBroadcast(env, `${_DA_CALE}.json`)); } catch (e) { return { trimise: 0 }; }
  if (!tot || typeof tot !== 'object') return { trimise: 0 };
  const acum = Date.now(), sterse = {}, marcaje = {}, cui = {};
  const activi = new Set(numere);                                  // fără cei blocați
  const inOre = now.minute >= 420 && now.minute < 1350;            // 07:00 – 22:30
  const urcat = u => Date.parse((u && u.updat) || '') || 0;
  const vrea = u => !!(u && abonamentele(u).length && (u.alerteTura !== false || u.notifSeara));
  const plus = (iso, n) => { const [a, l, z] = iso.split('-').map(Number); return new Date(Date.UTC(a, l - 1, z + n)).toISOString().slice(0, 10); };
  const ziRo = iso => iso === now.data ? 'azi' : (iso === plus(now.data, 1) ? 'mâine' : `${Number(iso.slice(8))}.${iso.slice(5, 7)}`);
  const LUNI_RO = ['ianuarie', 'februarie', 'martie', 'aprilie', 'mai', 'iunie', 'iulie', 'august', 'septembrie', 'octombrie', 'noiembrie', 'decembrie'];

  for (const [nr, m] of Object.entries(tot.foaie || {})) {
    const u = activi.has(nr) ? toti[nr] : null;
    if (!m || !m.la || !vrea(u) || urcat(u) > m.la || acum - m.la > 12 * 864e5) { sterse[`foaie/${nr}`] = null; continue; }
    const nepotrivite = Object.entries(m.z || {}).filter(([iso]) => iso >= now.data).sort().filter(([iso, cod]) => !_daLaFel(u, iso, cod, m.dep));
    if (!nepotrivite.length) { sterse[`foaie/${nr}`] = null; continue; }
    if (acum - m.la < 20 * 60000 || !inOre) continue;              // 20 de minute: cine are aplicația deschisă o ia singur
    if (!m.a) {
      // prima dată: imediat ce s-a schimbat foaia
      const prima = nepotrivite[0], luna = prima[0].slice(0, 7);
      const lunaNoua = luna > now.data.slice(0, 7) && !(Array.isArray(u.ture) && u.ture.some(x => x && String(x.data).startsWith(luna)));
      cui[nr] = { scrie: { [`foaie/${nr}/a`]: acum },
        title: lunaNoua ? `📋 A apărut repartizarea pe ${LUNI_RO[Number(luna.slice(5)) - 1]}` : '📋 Repartizarea ta s-a schimbat',
        body: lunaNoua ? 'Deschide aplicația o dată, ca să-ți completeze zilele și să primești alertele de tură.'
                       : `Foaia are altceva pe ${ziRo(prima[0])} decât ce știe telefonul. Deschide aplicația o dată, ca alertele de tură să vină după foaia nouă.` };
    } else {
      // n-a deschis-o nici după aceea: îi mai spunem în seara dinaintea zilei schimbate (cel mult de 3 ori)
      const maine = plus(now.data, 1), x = nepotrivite.find(([iso]) => iso === maine);
      if (!x || now.minute < 1080 || m.r === maine || (Number(m.n) || 0) >= 3 || acum - m.a < 12 * 3600e3) continue;   // nu de două ori în aceeași zi
      const cod = String(x[1]).split('@')[0];
      cui[nr] = { scrie: { [`foaie/${nr}/r`]: maine, [`foaie/${nr}/n`]: (Number(m.n) || 0) + 1 }, title: '📋 Mâine: foaia s-a schimbat',
        body: /^\d+\//.test(cod) ? `Mâine ai pe foaie tura ${cod}, dar telefonul n-o știe. Deschide aplicația o dată, ca alerta să vină la ora bună.`
                                 : `Pe foaia nouă mâine nu mai ai tură (${cod}), dar telefonul o are încă pe cea veche. Deschide aplicația o dată.` };
    }
  }
  const parcZ = Object.keys(tot.ind || {}).length ? ((await _parcCiteste(env)) || {}).z || {} : {};   // [19.4]
  for (const [id, m] of Object.entries(tot.ind || {})) {
    if (!m || !m.la || !m.t || acum - Math.max(m.la, Date.parse((m.din || '') + 'T00:00:00Z') || 0) > 30 * 864e5 || (m.pana && m.pana < now.data)) { sterse[`ind/${id}`] = null; continue; }
    if (acum - m.la < 20 * 60000 || !inOre) continue;
    const bus = m.dep === 'autobuze' || m.dep === 'troleibuze';
    for (const nr of numere) {
      const u = toti[nr];
      if (cui[nr] || !u || u.depot !== m.dep || !vrea(u) || urcat(u) > m.la || (m.gata && m.gata[nr]) || !Array.isArray(u.ture)) continue;
      for (const iso of [now.data, plus(now.data, 1)]) {
        if (iso < m.din || (m.pana && iso > m.pana)) continue;
        const t = u.ture.find(x => x && x.data === iso);
        const zi = !t && Array.isArray(u.zile) ? u.zile.find(x => x && x.data === iso && x.lucrata) : null;   // zi cu tură, dar fără ore până acum
        const p = _daTuraDinText(t ? t.text : (zi && zi.txt)); if (!p) continue;
        const zs = new Date(iso + 'T12:00:00Z').getUTCDay(), sarb = !!sarbatoareaZilei(iso);
        const tab = bus ? (sarb || zs === 0 ? 'd' : (zs === 6 ? 's' : parcZ[iso] || 'l')) : (sarb || zs === 0 || zs === 6 || parcZ[iso] ? 'we' : 'zl');
        const ore = m.t[tab] && m.t[tab][`${p.tur}_${p.linie}`];
        if (!ore || (t ? ore.includes(t.start) : ore.every(o => o === 'X'))) continue;
        cui[nr] = { scrie: { [`ind/${id}/gata/${nr}`]: acum }, title: '⏱ S-au schimbat orele turei tale',
          body: `Tura de ${ziRo(iso)} (${String(t ? t.text : zi.txt).split(' ').slice(0, 2).join(' ')}) are alte ore în indicatorii noi. Deschide aplicația o dată, ca alerta să vină la ora bună.` };
        break;
      }
    }
  }
  let trimise = 0;
  await peGrupuri(Object.keys(cui), async (nr) => {
    const u = toti[nr], c = cui[nr];
    if ((Number(u.deschideAnuntat) || 0) > acum - 6 * 3600e3) return;       // cel mult una la 6 ore
    try {
      const r = await trimiteToate(env, nr, u, JSON.stringify({ title: c.title, body: c.body, tag: 'deschide', url: './' }), { TTL: 6 * 3600, urgency: 'high' }, vapid);
      if (r.amanat || !r.trimise) return;
      trimise++; marcaje[`${nr}/deschideAnuntat`] = acum;
      Object.assign(sterse, c.scrie);
    } catch (e) {}
  });
  await _marcajeScrie(env, 'push', marcaje);
  await _marcajeScrie(env, _DA_CALE, sterse);
  return { trimise };
}

async function trimiteSeara(env, toti, numere, now, vapid) {
  const maine = ziuaUrmatoare(now.data);
  let trimise = 0;
  const erori = [], marcaje = {};   // [4.5]

  await peGrupuri(numere, async (nr) => {
    const u = toti[nr];
    if (!u || !abonamentele(u).length || !u.notifSeara) return;
    if (u.searaTrimis === now.data) return;   // deja trimisă azi

    // Fereastră de 3 ore de la ora aleasă, ca înainte: dacă telefonul a fost
    // închis exact atunci, o primește la următorul cron, nu o pierde de tot.
    const ora = oraSerii(u);
    if (now.minute < ora || now.minute >= ora + 180) return;

    // s-a abonat după ora aleasă — notificarea de azi îi scapă, o primește mâine
    if (inainteDeAbonare(u, momentulZilei(now.data, ora))) return;

    // Preferăm descrierea completă (acoperă și liber/concediu/sărbătoare).
    // Dacă utilizatorul are o versiune veche a aplicației, care nu trimite
    // încă `zile`, cădem înapoi pe lista de ture.
    const zi = Array.isArray(u.zile) ? u.zile.find(x => x && x.data === maine.iso) : null;
    const t  = Array.isArray(u.ture) ? u.ture.find(x => x && x.data === maine.iso) : null;
    if (!zi && !t) return;   // ziua nu e completată — nu inventăm nimic

    const orar = t ? (t.end ? `${t.start}–${t.end}` : `de la ${t.start}`) : '';
    const descriere = zi ? zi.txt : (t.text || orar);
    try {
      // [FIX v12.6] trimiteToate NU aruncă atunci când toate abonamentele sunt
      // moarte: le șterge și întoarce trimise:0. Fără verificarea asta număram
      // notificarea ca trimisă și puneam marcajul „searaTrimis", deși pe niciun
      // telefon n-a ajuns nimic. Raportul ieșea umflat, iar dacă omul se
      // reabona în aceeași seară nu mai primea nimic, marcajul fiind deja pus.
      const rez = await trimiteToate(env, nr, u, JSON.stringify({
        title: `🌙 Mâine — ${maine.zi} ${maine.numar}`,
        body: descriere,
        tag: 'seara-' + maine.iso,
        url: './'
        // [FIX v14.3] Era `urgency: 'normal'`. Android pune deoparte
        // notificările de prioritate normală cât timp telefonul doarme (Doze)
        // și le livrează abia la următoarea fereastră de trezire — de aici
        // întârzierile de zeci de minute la notificarea de seară. Alerta
        // dinaintea turei era deja 'high', de-aia aia venea la timp.
        // O notificare pe zi, la o oră aleasă de om, merită trezirea.
      }), { TTL: 43200, urgency: 'high' }, vapid);
      if (!rez.trimise) return;

      marcaje[`${nr}/searaTrimis`] = now.data;   // [4.5]
      trimise++;
    } catch (e) {
      if (erori.length < 3) {   // [4.3] nu mai ștergem tot nodul omului (toate telefoanele și setările)
        erori.push(`${nr}: ${e.statusCode || '-'} ${e.message || e}`);
      }
    }
  });
  await _marcajeScrie(env, 'push', marcaje);   // [4.5]
  return { trimise, erori };
}

// ══════════════════════════════════════════════════════════════
// ANUNȚURI DE LA ADMIN — push către toți abonații
// Aplicația scrie anunțul în /broadcast, workerul îl livrează, pentru că
// doar el are cheia de semnare. Fiecare coleg primește un anunț o singură
// dată (marcaj broadcastNotificat cu ora ultimului primit).
// ══════════════════════════════════════════════════════════════
async function trimiteAnunturi(env, toti, numere, vapid) {
  let anunturi;
  try { anunturi = await getJSON(urlBroadcast(env, 'broadcast.json')); }   // [15.05]
  catch (e) { return { trimise: 0, eroare: e.message }; }
  if (!anunturi) return { trimise: 0 };

  const lista = Object.entries(anunturi)
    .filter(([, a]) => a && a.t)
    .sort((a, b) => a[1].t - b[1].t);
  if (!lista.length) return { trimise: 0 };

  const celMaiNou = lista[lista.length - 1][1].t;
  let trimise = 0;
  // [v12.6] Contoare de livrare, ca butonul din panou să poată spune pe câte
  // telefoane a ajuns anunțul, nu doar câți colegi l-au primit. Înainte
  // exista un al doilea buton, „Trimite la toți", care făcea exact același
  // lucru doar ca să arate cifrele astea — l-am scos și le-am adus aici.
  let telefoane = 0, expirate = 0, faraTelefon = 0;
  const erori = [];   // [DIAGNOSTIC] ce anume refuză trimiterea
  const marcaje = {};   // [4.5]

  await peGrupuri(numere, async (nr) => {
    const u = toti[nr];
    if (!u || !abonamentele(u).length) { faraTelefon++; return; }

    const primit = Number(u.broadcastNotificat) || 0;
    // Trimitem doar anunțurile mai noi decât ultimul primit, maxim 3 deodată,
    // și doar pe cele apărute după ce omul și-a activat notificările — altfel
    // cine se abonează azi primește dintr-o dată tot ce s-a anunțat săptămâna
    // trecută.
    const noi = lista
      .filter(([, a]) => a.t > primit && !inainteDeAbonare(u, a.t))
      .slice(-3);

    if (!noi.length) {
      // Abonat nou fără niciun anunț de primit: notăm totuși ultimul anunț ca
      // "văzut", ca să nu recalculăm asta la fiecare rulare de cinci minute.
      if (u.pushDin && primit < celMaiNou) marcaje[`${nr}/broadcastNotificat`] = celMaiNou;   // [4.5]
      return;
    }

    let okPentruAcesta = false, ultimOk = 0, amanat = false;
    for (const [, a] of noi) {
      if (amanat) break;
      try {
        await trimiteToate(env, nr, u, JSON.stringify({
          title: a.titlu || '📢 Anunț Program STB',
          body: a.text || '',
          tag: 'anunt-' + a.t,
          urgent: true,
          url: './'
        }), { TTL: 86400, urgency: 'high' }, vapid).then(r => {
          // [FIX v12.6] marcajul `broadcastNotificat` se punea și când toate
          // abonamentele erau moarte, deci anunțul se pierdea definitiv pentru
          // omul care se reabona după aceea.
          if (r && r.amanat) { amanat = true; return; }   // [5.2]
          if (r && r.trimise) { okPentruAcesta = true; ultimOk = a.t; trimise++; telefoane += r.trimise; }
          if (r && r.moarte) expirate += r.moarte;
        });
      } catch (e) {
        // [4.3] nu mai ștergem tot nodul omului: trimiteToate scoate singur doar telefoanele moarte
        // orice altă eroare: o reținem, ca să apară în raport
        if (erori.length < 3) {
          erori.push(`${nr}: ${e.statusCode || '-'} ${e.name || ''} ${e.message || e}`.trim());
        }
      }
    }
    if (okPentruAcesta) marcaje[`${nr}/broadcastNotificat`] = amanat ? ultimOk : celMaiNou;   // [4.5] [5.2]
  });
  await _marcajeScrie(env, 'push', marcaje);

  // curățăm anunțurile mai vechi de 7 zile
  const limita = Date.now() - 7 * 24 * 3600 * 1000, vechi = {};
  for (const [k, a] of Object.entries(anunturi)) if (!a || !a.t || a.t < limita) vechi[k] = null;
  await _fbPatch(env, 'broadcast', vechi).catch(() => {});   // [7.3] o eroare aici nu mai oprește restul rulării · [5.2] o singură cerere, nu una pe anunț

  return { trimise, telefoane, expirate, faraTelefon, erori };
}

// ══════════════════════════════════════════════════════════════
// [v17.9] COPIE ZILNICĂ A BACKUPURILOR
//
// Firebase, pe planul gratuit, nu ține versiuni vechi: ce s-a scris peste s-a
// dus. Am pierdut așa programul a doi colegi — un telefon aproape gol a urcat
// peste un program de luni întregi, iar recuperarea n-a mai fost posibilă.
// Aici facem o copie pe zi a întregului nod `backup`, în `arhiva/<data>`, și
// ținem ultimele ARHIVA_ZILE. Nu împiedică greșeala, dar o face reparabilă.
// ══════════════════════════════════════════════════════════════
const ARHIVA_ZILE = 10;

async function facArhiva(env) {
  const azi = new Date().toISOString().slice(0, 10);   // 2026-09-15

  // S-a făcut deja azi? Copia e mare, n-o repetăm la fiecare cinci minute.
  try {
    const gata = await getJSON(urlBroadcast(env, `arhiva/${azi}/ts.json`));
    if (gata) return { sarit: true };
  } catch (e) {}

  let tot;
  try { tot = await getJSON(urlBroadcast(env, 'backup.json')); }
  catch (e) { return { eroare: 'nu am putut citi backupurile: ' + e.message }; }
  if (!tot) return { eroare: 'nu există backupuri' };

  const numere = Object.keys(tot).length;
  let zile = 0;
  for (const u of Object.values(tot)) zile += Number(u && u.zile) || 0;

  const w = await fetch(urlBroadcast(env, `arhiva/${azi}.json`), {
    method: 'PUT', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ ts: Date.now(), numere, zile, backup: tot })
  });
  if (!w.ok) return { eroare: 'Firebase ' + w.status };

  // Ștergem copiile mai vechi decât ARHIVA_ZILE, ca să nu creștem la nesfârșit.
  let sterse = 0;
  try {
    const index = await getJSON(_urlShallow(env, 'arhiva.json'));
    const date = Object.keys(index || {}).filter(d => /^\d{4}-\d{2}-\d{2}$/.test(d)).sort();
    for (const d of date.slice(0, Math.max(0, date.length - ARHIVA_ZILE))) {
      await fetch(urlBroadcast(env, `arhiva/${d}.json`), { method: 'DELETE' }).catch(() => {});
      sterse++;
    }
  } catch (e) {}

  return { azi, numere, zile, sterse };
}

async function ruleaza(envOrig, programatLa) {
  // [5.2] contorul de cereri al acestei rulări
  const _sr = { n: 0, pend: 0, amanate: 0 };
  const env = Object.assign({}, envOrig, { _sr });
  const anterior = _SR_ACTIV; _SR_ACTIV = _sr;
  try { return await _ruleaza(env, programatLa); } finally { if (_SR_ACTIV === _sr) _SR_ACTIV = anterior; }   // [7.4]
}
async function _ruleaza(env, programatLa) {
  const pornit = Date.now();
  const raport = [];
  const log = (s) => { raport.push(s); console.log(s); };

  if (!env.FB_URL || !env.VAPID_PUBLIC || !env.VAPID_PRIVATE) {
    // [DIAGNOSTIC] Dashboard-ul poate arăta secretele ca setate, dar codul să
    // primească altceva. Aici afișăm exact ce vede workerul, ca să nu ghicim.
    log('❌ Lipsește un secret.');
    log('');
    log('Ce vede workerul, concret:');
    let chei = [];
    try { chei = Object.keys(env); } catch (e) { chei = ['(nu pot citi env)']; }
    log('  chei disponibile în env: ' + (chei.length ? chei.join(', ') : '(NICIUNA)'));
    for (const n of ['FB_URL', 'VAPID_PUBLIC', 'VAPID_PRIVATE']) {
      const v = env[n];
      const tip = typeof v;
      const lung = (tip === 'string') ? v.length : '-';
      log(`  ${n}: tip=${tip}, lungime=${lung}` + (tip === 'string' && v.length ? `, începe cu "${v.slice(0,4)}"` : ''));
    }
    log('');
    log('Dacă lista de chei e goală sau nu conține numele de mai sus,');
    log('secretele nu ajung la cod, deși apar salvate în dashboard.');
    return raport.join('\n');
  }

  const vapid = {
    subject: 'mailto:programstb@example.com',
    publicKey: env.VAPID_PUBLIC,
    privateKey: env.VAPID_PRIVATE
  };

  const now = acumRo();
  log(`Ora României: ${now.data} ${String(Math.floor(now.minute / 60)).padStart(2, '0')}:${String(now.minute % 60).padStart(2, '0')}`);

  let toti;
  try { toti = await getJSON(urlBroadcast(env, 'push.json')); }   // [15.05]
  catch (e) { log('❌ Nu am putut citi abonamentele: ' + e.message); await _fbPut(env, 'adminJetoane/_rulare', { la: pornit, crapat: 'Nu am putut citi abonamentele: ' + String(e.message).slice(0, 150), erori: [] }).catch(() => {}); return raport.join('\n'); }

  if (!toti) { log('Niciun abonament înregistrat.'); return raport.join('\n'); }

  let numere = Object.keys(toti);
  const blocati = await citesteBlocati(env);
  const nrBlocati = numere.filter(n => blocati[n]);
  if (nrBlocati.length) {
    numere = numere.filter(n => !blocati[n]);
    log(`${nrBlocati.length} blocat(i), sărit(i): ${nrBlocati.join(', ')}`);
  }
  log(`${numere.length} abonamente de verificat.`);

  const { trimise, sarite, expirate, erori: eroriTure, intarziate, maxIntarziere, listaIntarziate } = await trimiteTure(env, toti, numere, now, vapid);
  log(`Ture: ${trimise} trimise · ${sarite} sărite · ${expirate} expirate` + (intarziate ? ` · ${intarziate} cu întârziere (max ${maxIntarziere} min)` : ''));
  for (const x of eroriTure || []) log('  ⚠ tură, refuzată: ' + x);
  const _rul = { la: pornit, abonati: numere.length, ture: trimise, tureIntarziate: intarziate || 0, amanateTure: env._sr.amanate, erori: (eroriTure || []).map(x => 'tură · ' + x) };   // [4.3]

  const sarb = await trimiteSarbatori(env, toti, numere, now, vapid);
  for (const x of (sarb.erori || [])) _rul.erori.push('sărbătoare · ' + x);
  if (sarb.trimise) log(`Sărbătoare: ${sarb.trimise} notificări trimise`);
  if (sarb.erori && sarb.erori.length) {
    log('  ⚠ sărbătoare, refuzate:');
    for (const x of sarb.erori) log('    ' + x);
  }

  const fel = await trimiteFelicitari(env, toti, numere, now, vapid).catch(e => ({ trimise: 0, erori: [String(e && e.message || e)] }));   // [23.1]
  for (const x of (fel.erori || [])) _rul.erori.push('felicitare · ' + x);
  if (fel.trimise) log(`Felicitări: ${fel.trimise} notificări trimise`);

  const seara = await trimiteSeara(env, toti, numere, now, vapid);
  _rul.seara = seara.trimise || 0;
  for (const x of (seara.erori || [])) _rul.erori.push('seara · ' + x);
  if (seara.trimise) log(`Seara: ${seara.trimise} notificări trimise`);
  if (seara.erori && seara.erori.length) {
    log('  ⚠ seara, refuzate:');
    for (const x of seara.erori) log('    ' + x);
  }

  // [15.04] o dată pe zi (după 10:00): câți colegi sunt „în așteptare”; curățăm ce e mai vechi de 60 de zile
  if (now.minute >= 600 && now.minute < 615) {
    try {
      const marc = await getJSON(urlBroadcast(env, 'adminJetoane/_asteptAnunt.json')).catch(() => null);
      if (marc !== now.data) {
        await _fbPut(env, 'adminJetoane/_asteptAnunt', now.data);
        const d = (await getJSON(urlBroadcast(env, `${AST}.json`))) || {}; let n = 0; const vechi = {};
        const bl = await citesteBlocati(env).catch(() => ({})) || {};   // [15.24] numărăm ca în panou
        for (const [nr, dv] of Object.entries(d)) for (const [dev, a] of Object.entries(dv || {})) {
          if (!a || Date.now() - (Number(a.vazut) || Number(a.respins) || Number(a.la) || 0) > 60 * 864e5) { vechi[`${nr}/${dev}`] = null; continue; }
          if (a.respins) continue;
          // [15.24] rămase în urmă: telefonul e deja înregistrat pe număr → nu mai așteaptă nimic
          const pr = await getJSON(urlBroadcast(env, `proprietar/${nr}.json`)).catch(() => null);
          if (pr && _normalizeaza(pr).disp[dev]) { vechi[`${nr}/${dev}`] = null; continue; }
          // panoul nu le arată aici: telefon blocat care încearcă alt număr (card separat) și numerele blocate
          if (a.motiv === 'blocat' || bl[nr]) continue;
          n++;
        }
        await _marcajeScrie(env, AST, vechi);
        if (n) { await _anuntaAdminii(env, `⏳ ${n} ${n === 1 ? 'coleg' : 'colegi'} în așteptare`, 'Numere care nu sunt pe foaie sau au alt schimb. Deschide panoul → De rezolvat.', 'asteptare').catch(() => 0); log(`În așteptare: ${n} (adminii anunțați)`); }
      }
    } catch (e) {}
  }

  // [14.11] foaie / indicatori schimbați, iar telefonul are în cloud turele vechi → „deschide aplicația”
  const desch = await trimiteDeschide(env, toti, numere, now, vapid).catch(e => ({ trimise: 0, eroare: e.message }));
  if (desch.trimise) log(`Foaie / indicatori schimbați: ${desch.trimise} colegi anunțați să deschidă aplicația`);
  if (desch.eroare) log('  ⚠ deschide: ' + desch.eroare);

  // [5.2] anunțurile înaintea chatului: dacă bugetul nu ajunge, chatul așteaptă, nu anunțurile
  const anunt = await trimiteAnunturi(env, toti, numere, vapid).catch(e => ({ trimise: 0, eroare: e.message }));
  _rul.anunturi = anunt.trimise || 0;
  if (anunt.eroare) _rul.erori.push('anunțuri · ' + anunt.eroare);
  for (const x of (anunt.erori || [])) _rul.erori.push('anunțuri · ' + x);

  // [5.6] alertă TPBI nouă pe linia turei de azi / mâine
  const alL = await trimiteAlerteLinii(env, toti, numere, now, vapid);
  if (alL.trimise) log(`Alerte linii: ${alL.trimise} notificări trimise`);
  if (alL.eroare) log('Alerte linii: ' + alL.eroare);
  _rul.alerte = alL.trimise || 0;

  const { chatTrimise, eroare } = await trimiteChat(env, toti, numere, vapid);
  if (eroare) log('Chat: eroare — ' + eroare);
  else log(`Chat: ${chatTrimise} notificări trimise`);
  _rul.chat = chatTrimise || 0; if (eroare) _rul.erori.push('chat · ' + eroare);
  if (env._sr.amanate) { log(`Amânate pentru rularea următoare (limita de ${LIMITA_CERERI} de cereri): ${env._sr.amanate} notificări`); _rul.amanate = env._sr.amanate; }

  // [4.3] rezumatul rulării: panoul îl arată în „De rezolvat” doar dacă ceva nu merge
  if (/subrequest/i.test(JSON.stringify(_rul.erori))) _rul.erori.unshift(`Cloudflare: s-a atins limita de cereri pe rulare (${LIMITA_CERERI}) — unii colegi n-au primit notificarea`);   // [4.5]
  _rul.erori = _rul.erori.slice(0, 6); _rul.durata = Date.now() - pornit; _rul.cereri = env._sr.n;
  // [10.4] cât a întârziat Cloudflare pornirea rulării față de ora programată (cron la 5 minute)
  if (programatLa) _rul.pornireIntarziata = Math.max(0, Math.round((pornit - programatLa) / 1000));   // secunde
  // [10.4] jurnal pe zile cu alertele de tură plecate cu ≥ 5 min întârziere și de ce
  // (se vede în Firebase: adminJetoane → _intarzieri → data → ora rulării). Aceeași cerere ca raportul.
  const _scr = { _rulare: _rul };
  const _hm = String(Math.floor(now.minute / 60)).padStart(2, '0') + String(now.minute % 60).padStart(2, '0');
  if (listaIntarziate && listaIntarziate.length) _scr[`_intarzieri/${now.data}/${_hm}`] = { pornireIntarziata: _rul.pornireIntarziata || 0, alerte: listaIntarziate };
  if (_rul.pornireIntarziata > 120) _scr[`_intarzieri/${now.data}/${_hm}_pornire`] = _rul.pornireIntarziata;
  if (now.minute < 5) { const [a8, l8, z8] = now.data.split('-').map(Number); _scr[`_intarzieri/${new Date(Date.UTC(a8, l8 - 1, z8 - 8)).toISOString().slice(0, 10)}`] = null; }   // păstrăm o săptămână
  await _marcajeScrie(env, 'adminJetoane', _scr);

  // [5.2] întreținerea (arhivă, statistici, curățenie) doar cu ce a mai rămas din buget;
  // ce nu încape se face la o rulare mai liniștită (sunt 288 de rulări pe zi)
  const poate = (cat, ce) => { if (_srRamase(env) >= cat) return true; log(`${ce}: amânat, nu mai încape în rularea asta`); return false; };
  if (poate(7, 'Arhivă')) try {
    const arh = await facArhiva(env);
    if (arh.sarit) log('Arhivă: deja făcută azi');
    else if (arh.eroare) log('Arhivă: eroare — ' + arh.eroare);
    else log(`Arhivă ${arh.azi}: ${arh.numere} colegi · ${arh.zile} zile` + (arh.sterse ? ` · ${arh.sterse} copii vechi șterse` : ''));
  } catch (e) { log('Arhivă: eroare — ' + e.message); }

  if (anunt.eroare) log('Anunțuri: eroare — ' + anunt.eroare);
  else {
    log(`Anunțuri: ${anunt.trimise} trimise · ${anunt.telefoane || 0} telefoane · ${anunt.expirate || 0} expirate · ${anunt.faraTelefon || 0} fără abonament`);
    if (anunt.erori && anunt.erori.length) {
      log('  ⚠ refuzate de serviciul de push:');
      for (const x of anunt.erori) log('    ' + x);
    }
  }

  // ── Raport de utilizare ─────────────────────────────────────
  if (poate(3, 'Statistici')) try {
    const stats = await getJSON(urlBroadcast(env, 'stats.json'));   // [15.05]
    if (stats) {
      const v = Object.values(stats);
      const nrCu = (f) => v.filter(f).length;
      const grup = (camp) => {
        const g = {};
        for (const x of v) { const k = x[camp] || '?'; g[k] = (g[k] || 0) + 1; }
        return Object.entries(g).sort((a, b) => b[1] - a[1]);
      };
      log('');
      log('── UTILIZARE ──');
      log(`Total cu statistică: ${v.length}`);
      log(`  instalate pe ecran: ${nrCu(x => x.instalat === true)}`);
      log(`  doar în browser:    ${nrCu(x => x.instalat !== true)}`);
      log(`  cu push pornit:     ${nrCu(x => x.push === true)}`);
      log('Pe platformă: ' + grup('platforma').map(([k, n]) => `${k}=${n}`).join(', '));
      log('Pe depou:     ' + grup('depot').map(([k, n]) => `${k}=${n}`).join(', '));

      // Cazul critic: iPhone neinstalat = nu poate primi notificări deloc
      const iphoneRau = v.filter(x => x.platforma === 'iPhone' && x.instalat !== true).length;
      if (iphoneRau) {
        log('');
        log(`⚠️ ${iphoneRau} colegi pe iPhone folosesc aplicația din browser —`);
        log('   pentru ei notificările NU pot funcționa până n-o instalează pe ecran.');
      }
    } else {
      log('');
      log('── UTILIZARE ── încă nicio statistică (apar după ce colegii deschid v1.8+)');
    }
  } catch (e) { log('Statistici: ' + e.message); }

  // [10.6] amintire pentru Mara: abonamentul Cloudflare Workers Paid (5 $) se plătește pe 27 ale lunii
  // (cumpărat pe 27.10.2026). Pe 25, între 10:00 și 21:00, o singură notificare pe lună, doar pe telefonul ei.
  if (poate(3, 'Amintire plată')) try {
    const NR_PLATA = '10890', luna = now.data.slice(0, 7), u = toti[NR_PLATA];
    if (now.data.slice(8) === '25' && now.minute >= 600 && now.minute < 1260 && u && u.plataAnuntata !== luna && abonamentele(u).length) {
      const r = await trimiteToate(env, NR_PLATA, u, JSON.stringify({ title: '💳 Plata Cloudflare peste 2 zile',
        body: 'Pe 27 se ia abonamentul Workers Paid (5 $). Pune bani pe card ca să nu pice plata.',
        tag: 'plata-' + luna, url: './' }), { TTL: 86400, urgency: 'high' }, vapid);
      if (r.trimise) { await _fbPatch(env, `push/${NR_PLATA}`, { plataAnuntata: luna }); log('Amintire plată: trimisă'); }
    }
  } catch (e) { log('Amintire plată: ' + e.message); }

  if (poate(30, 'Amintire repartizare')) await _repAmintireAutomata(env, log);   // [1.0]
  if (poate(9, 'Curățenie')) await _curataTrimiteri(env, log);       // [1.2]
  if (poate(16, 'Ștergere 6 luni')) await _sterge6Luni(env, log);           // [1.6]
  if (poate(6, 'Copiile celor scoși')) await _curataScosi(env, log);         // [21.6]

  log('');
  log(`Rulare terminată în ${Date.now() - pornit} ms · ${env._sr.n} cereri din ${LIMITA_CERERI}.`);
  return raport.join('\n');
}

// ══════════════════════════════════════════════════════════════
// [16.2] 📰 ȘTIRI DESPRE STB — din Bing News (căutări RSS publice), o dată pe oră.
// Se păstrează doar titlul, sursa, data și linkul (nu textul articolelor).
//   stiri         { act, lista:[{ id, t, s, u, la }] }   ultimele 20, cel mult 14 zile
//   stiriAscunse/<id>  ascunse de admin
// ══════════════════════════════════════════════════════════════
const STIRI_CAUTARI = [
  { q: '"Societatea de Transport București"', toate: true },
  { q: 'site:stb.ro', toate: true },
  { q: 'STB București tramvai OR autobuz OR troleibuz', toate: false },
  // [16.4] și știrile în care titlul nu scrie „STB” (ex. „Opt mașini lovite de un autobuz în București”) — STB se caută și în rezumat
  { q: 'autobuz București', toate: false },
  { q: 'tramvai București', toate: false },
  { q: 'troleibuz București', toate: false },
  { q: 'STB', toate: false },   // [16.4] orice știre cu „STB” (ex. „Firma lui Gruia Stoica cere 1,1 miliarde de lei de la STB…”)
];
const STIRI_TRANSPORT = /tramvai|autobuz|troleibuz|insolven|datori|creditor|licita|achizi|primări|primari|\blini[ae]\b|\blinii\b|depou|vatman|șofer|sofer|transport|călăt|calat|abonament|bilet|grev|salari|stație|statie|traseu|metrou|călători/i;
// [16.4] + insolvență, datorii, creditori, licitații, achiziții, primărie (cu „STB” în titlu)
const STIRI_STB = /\bSTB\b|Societ(?:atea|ății|atii|ăţii) de Transport Bucure/i;   // [16.4] și „Societății de Transport București”
function _stiriEnt(t) {
  return String(t || '').replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1')
    .replace(/&#(\d+);/g, (m, n) => String.fromCharCode(+n)).replace(/&#x([0-9a-f]+);/gi, (m, n) => String.fromCharCode(parseInt(n, 16)))
    .replace(/&quot;/g, '"').replace(/&apos;|&#39;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&nbsp;/g, ' ').replace(/&amp;/g, '&')
    .replace(/<[^>]+>/g, '').replace(/\s+/g, ' ').trim();
}
function _stiriDinRss(xml, toate) {
  const out = [];
  for (const m of String(xml || '').matchAll(/<item>([\s\S]*?)<\/item>/g)) {
    const it = m[1], g = re => { const x = re.exec(it); return x ? _stiriEnt(x[1]) : ''; };
    let t = g(/<title>([\s\S]*?)<\/title>/), u = g(/<link>([\s\S]*?)<\/link>/), s = g(/<source[^>]*>([\s\S]*?)<\/source>/) || g(/<News:Source>([\s\S]*?)<\/News:Source>/i);   // [16.3] și Bing
    const la = Date.parse(g(/<pubDate>([\s\S]*?)<\/pubDate>/)) || 0;
    const rez = g(/<description>([\s\S]*?)<\/description>/);   // [16.4] rezumatul articolului (doar pentru filtru, nu se păstrează)
    if (s && t.endsWith(' - ' + s)) t = t.slice(0, -(s.length + 3)).trim();
    try { const q = new URL(u); if (/bing\.com$/.test(q.hostname) && q.searchParams.get('url')) u = q.searchParams.get('url'); } catch (e) {}   // [16.3] linkul direct
    if (!t || !/^https:\/\//.test(u) || !la) continue;
    if (!STIRI_STB.test(t + ' ' + s + ' ' + rez) && !toate) continue;   // [16.4] STB poate fi doar în rezumat
    if (!toate && !STIRI_TRANSPORT.test(t)) continue;
    out.push({ id: _hashScurt(t.toLowerCase().replace(/[^a-z0-9ăâîșțşţ]/g, '')), t: t.slice(0, 200), s: s.slice(0, 60), u: u.slice(0, 600), la });
  }
  return out;
}
// [16.4] link care trece prin Google News (nu duce direct la articol)
function _stiriGoogle(x) { return /^https:\/\/news\.google\./i.test(String(x && x.u || '')); }
async function _stiriPoate(env, fortat) {
  const m = await getJSON(urlBroadcast(env, 'stiri/act.json')).catch(() => null);
  if (m && Date.now() - m < (fortat ? 5 * 60e3 : 60 * 60e3)) return null;   // și „refa” cel mult o dată la 5 minute
  await _fbPut(env, 'stiri/act', Date.now()).catch(() => {});
  const toate = [], erori = [], surse = {};
  // [16.3] Google News + Bing News (dacă unul nu răspunde serverului, merge celălalt)
  const H = { 'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0 Safari/537.36', 'Accept': 'application/rss+xml, application/xml, text/xml;q=0.9, */*;q=0.8', 'Accept-Language': 'ro-RO,ro;q=0.9' };
  // [16.3] toate cererile deodată, fiecare cu cel mult 8 secunde; răspunsurile cu eroare se închid (altfel țin conexiunea ocupată)
  const cereri = [];
  // [16.4] fără Google News: linkurile lui trec prin news.google.com, care pe telefon arată uneori „We're sorry…” (blocare anti-robot)
  // [16.4] fiecare căutare de două ori: după relevanță și după dată (altfel articolele de pe site-uri mici, ca radarlocal.ro, rămân pe dinafară)
  for (const c of STIRI_CAUTARI) for (const [nume, url] of [
      ['bing', 'https://www.bing.com/news/search?q=' + encodeURIComponent(c.q) + '&format=rss&setlang=ro-RO&cc=RO'],
      ['bing-data', 'https://www.bing.com/news/search?q=' + encodeURIComponent(c.q) + '&qft=' + encodeURIComponent('sortbydate="1"') + '&format=rss&setlang=ro-RO&cc=RO']])
    cereri.push((async () => {
      try {
        const r = await fetch(url, { headers: H, redirect: 'follow', signal: AbortSignal.timeout(8000) });
        if (!r.ok) { try { await r.body?.cancel(); } catch (e) {} erori.push(nume + ' ' + r.status); return; }
        const txt = await r.text();
        if (!/<item>/i.test(txt)) { if (!/<rss|<channel/i.test(txt)) erori.push(nume + ': nu e RSS (' + txt.slice(0, 60).replace(/\s+/g, ' ') + ')'); return; }
        const g = _stiriDinRss(txt, c.toate); surse[nume] = (surse[nume] || 0) + g.length; toate.push(...g);
      } catch (e) { erori.push(nume + ': ' + String(e.message || e).slice(0, 80)); }
    })());
  await Promise.all(cereri);
  const vechi = await getJSON(urlBroadcast(env, 'stiri/lista.json')).catch(() => null) || [];
  const dupa = new Map(), prag = Date.now() - 14 * 864e5;
  for (const x of [...toate, ...(Array.isArray(vechi) ? vechi : Object.values(vechi || {}))]) if (x && x.id && x.la >= prag && !_stiriGoogle(x) && !dupa.has(x.id)) dupa.set(x.id, x);   // [16.4] fără linkuri Google
  const lista = [...dupa.values()].sort((a, b) => b.la - a.la).slice(0, 40);   // [16.4] 40 în loc de 20 (sunt mai multe căutări)
  if (lista.length || !toate.length) await _fbPut(env, 'stiri/lista', lista).catch(() => {});
  await _fbPut(env, 'stiri/info', { gasite: toate.length, surse, erori: erori.slice(0, 6), la: Date.now() }).catch(() => {});
  return { lista, erori, surse, gasite: toate.length };
}
async function stiriPublic(env) {
  const [l, a, act, info] = await Promise.all([
    getJSON(urlBroadcast(env, 'stiri/lista.json')).catch(() => null),
    getJSON(urlBroadcast(env, 'stiriAscunse.json')).catch(() => null),
    getJSON(urlBroadcast(env, 'stiri/act.json')).catch(() => null),
    getJSON(urlBroadcast(env, 'stiri/info.json')).catch(() => null)]);   // [16.3] ce a găsit ultima căutare (pentru verificare)
  const asc = a || {};
  const lista = (Array.isArray(l) ? l : Object.values(l || {})).filter(x => x && x.id && !asc[x.id] && !_stiriGoogle(x));   // [16.4] cele vechi de la Google nu se mai arată
  return { ok: true, act: Number(act) || 0, lista, info: info || null };
}

export default {
  // Rulare automată, la fiecare 5 minute (vezi wrangler.toml)
  async scheduled(event, env, ctx) {
    // [16.73] cronul de la fiecare minut face doar foaia de parcurs GPS; restul rămâne la 5 minute
    // [16.85] pozițiile se citesc de două ori pe minut (la :00 și la :30): sursele (STB, TPBI) dau poziții noi la 6–20 s,
    // iar Cloudflare nu pornește cronul mai des de un minut — a doua citire o face aceeași rulare, după 30 s
    if (event && event.cron === '* * * * *') {
      await _gpsMinut(env).catch(() => {});
      const asteapta = Number(event.scheduledTime || Date.now()) + 30000 - Date.now();
      if (asteapta > 0 && asteapta <= 31000) await new Promise(r => setTimeout(r, asteapta));
      if (asteapta > -15000) await _gpsMinut(env).catch(() => {});   // dacă prima citire a durat prea mult, o sărim pe a doua
      return;
    }
    // [4.3] dacă rularea crapă la jumătate, rămâne scris de ce (îl vezi în „De rezolvat”)
    ctx.waitUntil(_tbPoate(env).catch(() => {}));   // [15.23] traseele troleibuzelor, o dată la 7 zile
    ctx.waitUntil(tureLive(env).catch(() => {}));   // [23.8] turele se refac și când nu se uită nimeni la Mers live, ca ștampila să se pună la timp
    // [16.65] știrile nu mai apar în aplicație: nu le mai căutăm o dată pe oră (rândul de mai jos, oprit)
    // ctx.waitUntil(_stiriPoate(env).catch(() => {}));   // [16.2] știrile despre STB, o dată pe oră
    ctx.waitUntil(ruleaza(env, event && event.scheduledTime).catch(e => _fbPut(env, 'adminJetoane/_rulare', { la: Date.now(), crapat: String(e && e.message || e).slice(0, 200), erori: [] }).catch(() => {})));
  },

  // Rulare manuală: deschide URL-ul workerului în browser, ca un buton
  // "Run workflow" — util pentru testare, fără să aștepți următorul cron.
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    // ── Aplicația vorbește cu workerul din browser, deci are nevoie de CORS ──
    const cors = {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type'
    };
    if (request.method === 'OPTIONS') return new Response(null, { headers: cors });

    // ── Revendicarea numărului de serviciu ──
    // Backupul programului, prin worker.
    // Până acum telefonul scria direct în Firebase, iar regulile lăsau pe
    // oricine să citească sau să șteargă backupul altuia dacă îi știa numărul
    // de serviciu — fereastra „număr deja folosit" era doar în aplicație și se
    // ocolea complet. Acum trece pe aici, iar worker-ul cere ca telefonul să
    // fie unul dintre cele înregistrate pe numărul ăla.
    // Trimite o notificare de probă chiar acum, către telefonul unui coleg.
    // Fără asta, când cineva zice „nu-mi vin notificările" nu ai cum să afli
    // unde se rupe lanțul: la abonament, la worker sau la setările telefonului.
    if (url.pathname === '/testtura') {               // [6.8] test „ca la tură” pentru oricine, pe propriul telefon
      const r = await testTura(request, env, ctx);
      return new Response(JSON.stringify(r.corp), { status: r.status, headers: { 'Content-Type': 'application/json; charset=utf-8', ...cors } });
    }
    if (url.pathname === '/testpush') {
      const r = await testPush(request, env, ctx);
      return new Response(JSON.stringify(r.corp), {
        status: r.status,
        headers: { 'Content-Type': 'application/json; charset=utf-8', ...cors }
      });
    }

    if (url.pathname === '/backup') {
      const r = await backup(request, env);
      return new Response(JSON.stringify(r.corp), {
        status: r.status,
        headers: { 'Content-Type': 'application/json; charset=utf-8', ...cors }
      });
    }

    // [v18.1] Notificările de chat plecau doar la rularea de cinci minute, deci
    // ajungeau cu întârziere sau păreau că nu mai vin deloc. Aplicația cheamă
    // acum ruta asta imediat ce cineva trimite un mesaj. Nu poate fi folosită
    // pentru spam: trimite doar dacă există mesaje mai noi decât ultima citire
    // a fiecăruia, iar între două rulări trebuie să treacă 15 secunde.
    if (url.pathname === '/chatping') {
      const raspuns = (corp, status = 200) => new Response(JSON.stringify(corp), {
        status, headers: { 'Content-Type': 'application/json; charset=utf-8', ...cors }
      });
      if (!env.VAPID_PUBLIC || !env.VAPID_PRIVATE) return raspuns({ ok: false, eroare: 'VAPID neconfigurat' }, 500);
      try {
        const acum = Date.now();
        const ultim = Number(await getJSON(urlBroadcast(env, 'chat/ultimPing.json')).catch(() => 0)) || 0;
        if (acum - ultim < 15000) return raspuns({ ok: true, sarit: true });
        await fetch(urlBroadcast(env, 'chat/ultimPing.json'), {
          method: 'PUT', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(acum)
        }).catch(() => {});

        const toti = await getJSON(urlBroadcast(env, 'push.json'));
        if (!toti) return raspuns({ ok: true, trimise: 0 });
        const vapid = {
          subject: 'mailto:programstb@example.com',
          publicKey: env.VAPID_PUBLIC,
          privateKey: env.VAPID_PRIVATE
        };
        // [7.3] și aici cu contor de cereri, ca la rularea automată
        // [7.4] dacă rulează deja ceva, împarte același contor (prudent); altfel are contorul lui
        const alMeu = !_SR_ACTIV, _sr = _SR_ACTIV || { n: 0, pend: 0, amanate: 0 };
        const env2 = Object.assign({}, env, { _sr });
        if (alMeu) _SR_ACTIV = _sr;
        // [14.0] ca la rularea automată: numerele blocate nu primesc notificarea de chat
        const _blocChat = await citesteBlocati(env);
        let r; try { r = await trimiteChat(env2, toti, Object.keys(toti).filter(n => !_blocChat[n]), vapid); } finally { if (alMeu && _SR_ACTIV === _sr) _SR_ACTIV = null; }
        return raspuns({ ok: true, trimise: r.chatTrimise || 0 });
      } catch (e) {
        return raspuns({ ok: false, eroare: e.message }, 500);
      }
    }

    if (url.pathname === '/acces') {
      const r = await acces(request, env);
      return new Response(JSON.stringify(r.corp), {
        status: r.status,
        headers: { 'Content-Type': 'application/json; charset=utf-8', ...cors }
      });
    }

    if (url.pathname === '/revendica') {
      const r = await revendica(request, env);
      return new Response(JSON.stringify(r.corp), {
        status: r.status,
        headers: { 'Content-Type': 'application/json; charset=utf-8', ...cors }
      });
    }

    if (url.pathname === '/indicatori') {
      const r = await indicatoriPublic(env);
      return new Response(JSON.stringify(r.corp), {
        status: r.status,
        headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'public, max-age=60', ...cors }
      });
    }

    // [1.0] „Am citit" la un anunț — se numără în /anuntCitit/<id>/<nr>.
    if (url.pathname === '/citit') {
      let corp = { ok: false }, st = 400;
      try {
        const c = await request.json();
        const id = String(c.id || '').replace(/[^A-Za-z0-9_-]/g, '').slice(0, 40);
        const nr = nrCurat(c.nr);
        if (id && nr) {
          await fetch(urlBroadcast(env, `anuntCitit/${id}/${nr}.json`), { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(Date.now()) });
          corp = { ok: true }; st = 200;
        }
      } catch (e) {}
      return new Response(JSON.stringify(corp), { status: st, headers: { 'Content-Type': 'application/json; charset=utf-8', ...cors } });
    }
    // [1.0] Versiunea minimă cerută (actualizare forțată).
    if (url.pathname === '/versiune') {
      let min = null;
      try { min = await getJSON(urlBroadcast(env, 'config/versiuneMinima.json')); } catch (e) {}
      // [16.30] de la termenul legitimației (pornită pentru toți) se cere singură versiunea cu blocarea, ca nimeni să nu rămână pe una veche
      try { const cfg = await _legitCfg(env); if (cfg.stare === 'toti' && _legitObligatoriu(cfg) && (!min || _verMai(min, LEGIT_VER_MIN) < 0)) min = LEGIT_VER_MIN; } catch (e) {}
      return new Response(JSON.stringify({ ok: true, min: min || null }), {
        headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'public, max-age=60', ...cors } });
    }

    // [12.7] Radio: lista posturilor care nu merg (o citește oricine)
    if (url.pathname === '/radio') {
      let r = null;
      try { r = await getJSON(urlBroadcast(env, 'config/radioStricate.json')); } catch (e) {}
      return new Response(JSON.stringify({ ok: true, stricate: (r && Array.isArray(r.l)) ? r.l : [], la: (r && r.la) || 0 }), {
        headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'public, max-age=300', ...cors } });
    }
    // [1.2] Banda de avertizare (o citește oricine), ore greșite, foi trimise.
    if (url.pathname === '/stiri') {   // [16.2]
      let rulare = null;   // [16.3] la „refa”: ce a făcut căutarea chiar acum (sau de ce n-a rulat)
      if (url.searchParams.get('refa')) { try { const x = await _stiriPoate(env, true); rulare = x ? { gasite: x.gasite, surse: x.surse, erori: x.erori } : 'n-a rulat: ultima căutare a fost acum mai puțin de 5 minute'; } catch (e) { rulare = 'eroare: ' + String(e && e.message || e).slice(0, 150); } }
      let r; try { r = await stiriPublic(env); } catch (e) { r = { ok: false, lista: [] }; }
      if (rulare) r.rulare = rulare;
      return new Response(JSON.stringify(r), { headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': rulare ? 'no-store' : 'public, max-age=300', ...cors } });
    }
    if (url.pathname === '/banda') {
      let b = null;
      try { b = await getJSON(urlBroadcast(env, 'config/banda.json')); } catch (e) {}
      // [15.53] telefoanele cu aplicația mai veche de 15.51 nu știu „tricolor” și dădeau eroare (cul[0]):
      // le trimitem o culoare pe care o știu, iar cele noi citesc `tri`
      if (b && b.culoare === 'tricolor') b = Object.assign({}, b, { culoare: 'albastru', tri: true });
      return new Response(JSON.stringify({ ok: true, banda: b || null }), {
        headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'public, max-age=60', ...cors } });
    }
    if (url.pathname === '/eroare' || url.pathname === '/mesaj-admin' || url.pathname === '/datele-mele') {
      let r;
      try { r = url.pathname === '/eroare' ? await raportEroare(request, env) : url.pathname === '/mesaj-admin' ? await mesajAdmin(request, env) : await dateleMele(request, env); }
      catch (e) { r = { status: 500, corp: { ok: false, eroare: e.message } }; }
      return new Response(JSON.stringify(r.corp), { status: r.status, headers: { 'Content-Type': 'application/json; charset=utf-8', ...cors } });
    }
    if (url.pathname === '/live/alerte') {              // [5.6] alertele TPBI (devieri, întreruperi)
      let r;
      try { const a = await alerteTpbi(env); r = { status: 200, corp: { ok: true, la: a.la, alerte: a.lista, ...(url.searchParams.get('brut') ? { brut: a.brut } : {}) } }; }
      catch (e) { r = { status: 502, corp: { ok: false, eroare: String(e && e.message || e).slice(0, 200) } }; }
      return new Response(JSON.stringify(r.corp), { headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...cors } });
    }
    if (url.pathname === '/live/ture') {                // [17.2] ce tură face fiecare tramvai acum (Mers live)
      let r; try { r = await tureLive(env); } catch (e) { r = { status: 200, corp: { ok: false, v: {} } }; }
      return new Response(JSON.stringify(r.corp), { status: r.status, headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'public, max-age=20', ...cors } });
    }
    if (url.pathname === '/live/rute-tb') {             // [15.23] traseele troleibuzelor (din GTFS TPBI)
      let r; try { r = await liveRuteTb(url, env); } catch (e) { r = { status: 502, corp: { ok: false, eroare: String(e && e.message || e).slice(0, 200) } }; }
      return new Response(JSON.stringify(r.corp), { status: r.status, headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'public, max-age=600', ...cors } });
    }
    if (url.pathname === '/live/diag') {                // [5.2] diagnostic: coduri de linie necunoscute
      let t; try { t = await mersLiveDiag(); } catch (e) { t = 'Eroare: ' + (e && e.message || e); }
      return new Response(t, { headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store', ...cors } });
    }
    // [12.10] VERIFICARE pentru „înaintare / întârziere”: ce dă TPBI despre cursa unui tramvai.
    // /live/orar-diag?v=413 → cursa lui (din vehiclePositions), intrarea din tripUpdates, linkurile GTFS static.
    // [12.10] VERIFICARE: orarul oficial (GTFS static TPBI). Lista fișierelor din zip + orele din
    // orar ale unei curse (stop_times.txt), citit pe bucăți, fără să țină tot fișierul în memorie.
    // /live/gtfs-diag?trip=TRIP_LV_68_0_163
    if (url.pathname === '/live/orar') {   // [13.0] starea orarului; ?refa=1 îl reface acum (cel mult o dată la 10 min)
      let m = await getJSON(urlBroadcast(env, 'orarTpbi/_meta.json')).catch(() => null);
      if (url.searchParams.get('refa') && !(m && m.la && Date.now() - m.la < 10 * 60e3)) { try { m = await _orarConstruieste(env); } catch (e) { m = Object.assign({}, m, { eroare: String(e.message || e) }); } }
      return new Response(JSON.stringify({ ok: true, meta: m, rute: [...TRAM_RID] }), { headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...cors } });
    }
    if (url.pathname === '/live/gtfs-diag') {
      const out = { ok: true };
      try {
        const r = await fetch('https://gtfs.tpbi.ro/regional/BUCHAREST-REGION.zip');
        const z = new Uint8Array(await r.arrayBuffer()); out.marime = z.length;
        const dv = new DataView(z.buffer);
        let e = z.length - 22; while (e > 0 && dv.getUint32(e, true) !== 0x06054b50) e--;
        const n = dv.getUint16(e + 10, true); let c = dv.getUint32(e + 16, true); const fis = [];
        for (let k = 0; k < n; k++) {
          const met = dv.getUint16(c + 10, true), csz = dv.getUint32(c + 20, true), usz = dv.getUint32(c + 24, true);
          const nl = dv.getUint16(c + 28, true), xl = dv.getUint16(c + 30, true), cl = dv.getUint16(c + 32, true), off = dv.getUint32(c + 42, true);
          fis.push({ nume: new TextDecoder().decode(z.subarray(c + 46, c + 46 + nl)), met, csz, usz, off }); c += 46 + nl + xl + cl;
        }
        out.fisiere = fis.map(f => [f.nume, f.usz]);
        const citeste = async (f, fiecareLinie, max) => {
          const lo = f.off, start = lo + 30 + dv.getUint16(lo + 26, true) + dv.getUint16(lo + 28, true);
          const raw = new Blob([z.subarray(start, start + f.csz)]).stream();
          const st = f.met === 8 ? raw.pipeThrough(new DecompressionStream('deflate-raw')) : raw;
          const rd = st.pipeThrough(new TextDecoderStream()).getReader(); let rest = '', i = 0;
          while (true) { const { value, done } = await rd.read(); if (done) break; const parti = (rest + value).split('\n'); rest = parti.pop();
            for (const l of parti) { if (fiecareLinie(l, i++) === false || i > max) { try { rd.cancel(); } catch (x) {} return; } } }
          if (rest) fiecareLinie(rest, i);
        };
        const trip = String(url.searchParams.get('trip') || 'TRIP_LV_68_0_163');
        const fT = fis.find(f => /trips\.txt$/.test(f.nume)), fS = fis.find(f => /stop_times\.txt$/.test(f.nume));
        out.trips = []; if (fT) await citeste(fT, (l, i) => { if (i === 0 || l.includes(trip) || (out.trips.length < 6 && l.includes('TRIP_LV_68_'))) out.trips.push(l); }, 400000);
        out.stopTimes = []; let gasit = false;
        if (fS) await citeste(fS, (l, i) => { if (i === 0) out.stopTimes.push(l); else if (l.startsWith(trip + ',') || l.includes(',' + trip + ',') || l.includes(trip)) { gasit = true; out.stopTimes.push(l); } else if (gasit) return false; }, 8000000);
      } catch (x) { out.eroare = String(x.message || x); }
      return new Response(JSON.stringify(out), { headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...cors } });
    }
    if (url.pathname === '/live/orar-diag') {
      const ce = String(url.searchParams.get('v') || '').trim();
      const out = { ok: true, v: ce };
      try {
        const tp = await _liveTpbi();
        const veh = tp.find(o => o.lab === ce || o.id === ce || String(o.nr).replace(/\W/g, '') === ce.replace(/\W/g, ''));
        out.vehicul = veh || null;
        const r = await fetch('https://gtfs.tpbi.ro/api/gtfs-rt/tripUpdates', { headers: { 'Accept': 'application/x-protobuf, */*' } });
        out.tripUpdates = { status: r.status, tip: r.headers.get('content-type') };
        if (r.ok) {
          const b = new Uint8Array(await r.arrayBuffer()); out.tripUpdates.bytes = b.length;
          const sgn = v => v > 2147483647 ? v - 18446744073709551616 : v;
          const ents = _pbCampuri(b, 0, b.length).filter(x => x.f === 2 && x.t === 2);
          out.tripUpdates.entitati = ents.length;
          const dec = ent => {
            const tu = _pbCampuri(b, ent.v[0], ent.v[1]).find(x => x.f === 3 && x.t === 2); if (!tu) return null;
            const o = { trip: {}, veh: {}, stu: [], ts: 0, delay: null };
            for (const c of _pbCampuri(b, tu.v[0], tu.v[1])) {
              if (c.f === 1 && c.t === 2) for (const x of _pbCampuri(b, c.v[0], c.v[1])) { if (x.t === 2) o.trip['f' + x.f] = _pbTxt(b, x.v); else o.trip['f' + x.f] = x.v; }
              else if (c.f === 3 && c.t === 2) for (const x of _pbCampuri(b, c.v[0], c.v[1])) { if (x.t === 2) o.veh['f' + x.f] = _pbTxt(b, x.v); }
              else if (c.f === 2 && c.t === 2) { const s = {}; for (const x of _pbCampuri(b, c.v[0], c.v[1])) {
                  if ((x.f === 2 || x.f === 3) && x.t === 2) { const e = {}; for (const y of _pbCampuri(b, x.v[0], x.v[1])) e[{ 1: 'delay', 2: 'time', 3: 'unc' }[y.f] || 'f' + y.f] = y.f === 1 ? sgn(y.v) : y.v; s[x.f === 2 ? 'arr' : 'dep'] = e; }
                  else if (x.t === 2) s['f' + x.f] = _pbTxt(b, x.v); else s['f' + x.f] = x.v; }
                o.stu.push(s); }
              else if (c.f === 4 && c.t === 0) o.ts = c.v;
              else if (c.f === 5 && c.t === 0) o.delay = sgn(c.v);
            }
            return o;
          };
          const toate = ents.map(dec).filter(Boolean);
          out.tripUpdates.exemplu = toate.slice(0, 2).map(o => Object.assign({}, o, { stu: o.stu.slice(0, 4), nStu: o.stu.length }));
          if (veh) { const m = toate.find(o => o.trip.f1 === veh.trip || o.veh.f1 === veh.id || o.veh.f2 === veh.lab); out.tripUpdates.alLui = m ? Object.assign({}, m, { nStu: m.stu.length }) : null; }
          out.tripUpdates.cuDelay = toate.filter(o => o.delay != null || o.stu.some(s => (s.arr && s.arr.delay != null) || (s.dep && s.dep.delay != null))).length;
        }
      } catch (e) { out.eroare = String(e.message || e); }
      out.static = [];
      for (const u of ['https://gtfs.tpbi.ro/regional/BUCHAREST-REGION.zip', 'https://gtfs.tpbi.ro/api/gtfs/static', 'https://gtfs.tpbi.ro/gtfs.zip', 'https://gtfs.tpbi.ro/api/gtfs-static']) {
        try { const r = await fetch(u, { method: 'HEAD' }); out.static.push({ u, status: r.status, tip: r.headers.get('content-type'), marime: r.headers.get('content-length') }); }
        catch (e) { out.static.push({ u, eroare: String(e.message || e).slice(0, 80) }); }
      }
      return new Response(JSON.stringify(out), { headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...cors } });
    }
    if (url.pathname === '/live' || url.pathname === '/live/sosiri' || url.pathname === '/live/test' || url.pathname === '/live/tpbi' || url.pathname === '/live/traseu') {   // [4.6] mers live; [9.8] /live/tpbi
      let r;
      try { r = await mersLive(url, env); }
      catch (e) { r = { status: 502, corp: { ok: false, eroare: String(e && e.message || e).slice(0, 200) } }; }
      return new Response(JSON.stringify(r.corp), { status: r.status, headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...cors } });
    }
    // [15.05] notificările, statistica, blocarea și „mesaj nou în chat” trec prin worker: Firebase se poate închide
    if (url.pathname === '/legitimatie') {   // [16.12]
      let r;
      try { r = await legitimatieTel(request, env); } catch (e) { r = { status: 500, corp: { ok: false, eroare: String(e && e.message || e).slice(0, 120) } }; }
      return new Response(JSON.stringify(r.corp), { status: r.status, headers: { 'Content-Type': 'application/json; charset=utf-8', ...cors } });
    }
    if (url.pathname === '/felicitare' || url.pathname === '/felicitare/poza') {   // [23.1] felicitările programate de admin
      const jsn = (corp, status = 200) => new Response(JSON.stringify(corp), { status, headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...cors } });
      try {
        if (url.pathname === '/felicitare') { const r = await felicitareTel(request, env); return jsn(r.corp, r.status); }
        const p = await _felPoza(env, url.searchParams.get('id'));
        if (!p) return jsn({ ok: false, eroare: 'Poza nu mai există.' }, 404);
        return new Response(p.octeti, { headers: { 'Content-Type': p.tip, 'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'public, max-age=604800, immutable', ...cors } });
      } catch (e) { return jsn({ ok: false, eroare: String(e && e.message || e).slice(0, 120) }, 500); }
    }
    if (url.pathname === '/dispozitiv') {   // [16.20] dispozitiv nou pe număr: cod, aprobare, legitimație
      let r;
      try { r = await dispozitivTel(request, env); } catch (e) { r = { status: 500, corp: { ok: false, eroare: String(e && e.message || e).slice(0, 120) } }; }
      return new Response(JSON.stringify(r.corp), { status: r.status, headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...cors } });
    }
    if (url.pathname === '/push-telefon' || url.pathname === '/stat' || url.pathname === '/blocat-stare' || url.pathname === '/chat-recent') {
      let r;
      try { r = url.pathname === '/push-telefon' ? await pushTelefon(request, env) : url.pathname === '/stat' ? await statTelefon(request, env)
              : url.pathname === '/blocat-stare' ? await blocatStare(request, env) : await chatRecent(request, env); }
      catch (e) { r = { status: 500, corp: { ok: false, eroare: String(e && e.message || e).slice(0, 120) } }; }
      return new Response(JSON.stringify(r.corp), { status: r.status, headers: { 'Content-Type': 'application/json; charset=utf-8', ...cors } });
    }
    if (url.pathname === '/chatNume') {                   // [4.2] legătura nume din chat ↔ număr (o vede doar adminul)
      let r;
      try { r = await chatNumeLeaga(request, env); }
      catch (e) { r = { status: 500, corp: { ok: false, eroare: e.message } }; }
      return new Response(JSON.stringify(r.corp), { status: r.status, headers: { 'Content-Type': 'application/json; charset=utf-8', ...cors } });
    }
    if (url.pathname === '/conversatie') {                // [3.8] conversația privată cu adminul
      let r;
      try { r = await conversatie(request, env); }
      catch (e) { r = { status: 500, corp: { ok: false, eroare: e.message } }; }
      return new Response(JSON.stringify(r.corp), { status: r.status, headers: { 'Content-Type': 'application/json; charset=utf-8', ...cors } });
    }
    if (url.pathname === '/blocat-disp') {                 // [2.9]
      let r;
      try { r = await blocatDisp(request, env); }
      catch (e) { r = { status: 500, corp: { ok: false, eroare: e.message } }; }
      return new Response(JSON.stringify(r.corp), { status: r.status, headers: { 'Content-Type': 'application/json; charset=utf-8', ...cors } });
    }
    if (url.pathname === '/cerere-admin' || url.pathname === '/cerere-stare') {
      let r;
      try { r = url.pathname === '/cerere-admin' ? await cerereAdmin(request, env) : await cerereStare(request, env); }
      catch (e) { r = { status: 500, corp: { ok: false, eroare: e.message } }; }
      return new Response(JSON.stringify(r.corp), { status: r.status, headers: { 'Content-Type': 'application/json; charset=utf-8', ...cors } });
    }
    if (url.pathname === '/trimite-fisier' || url.pathname === '/trimite-gata') {
      let r;
      try { r = url.pathname === '/trimite-fisier' ? await trimiteFisier(request, env) : await trimiteGata(request, env); }
      catch (e) { r = { status: 500, corp: { ok: false, eroare: e.message } }; }
      return new Response(JSON.stringify(r.corp), { status: r.status, headers: { 'Content-Type': 'application/json; charset=utf-8', ...cors } });
    }
    if (url.pathname === '/raport-ore' || url.pathname === '/trimite') {
      let r;
      try { r = url.pathname === '/trimite' ? await trimiteFoaie(request, env) : await raportOre(request, env); }
      catch (e) { r = { status: 500, corp: { ok: false, eroare: e.message } }; }
      return new Response(JSON.stringify(r.corp), { status: r.status, headers: { 'Content-Type': 'application/json; charset=utf-8', ...cors } });
    }

    if (url.pathname === '/numar-nou') {
      const r = await numarNou(request, env);
      return new Response(JSON.stringify(r.corp), {
        status: r.status,
        headers: { 'Content-Type': 'application/json; charset=utf-8', ...cors }
      });
    }

    if (url.pathname === '/admin') {
      const r = await admin(request, env);
      return new Response(JSON.stringify(r.corp), {
        status: r.status,
        headers: { 'Content-Type': 'application/json; charset=utf-8', ...cors }
      });
    }

    // [SECURITATE v4.5] Oricine deschidea adresa workerului pornea o rulare
    // completă și vedea raportul — inclusiv numerele colegilor blocați. Deschisă
    // de multe ori la rând, putea consuma și cota gratuită Firebase. Rularea
    // manuală cere acum parola de admin: .../?cheie=PAROLA
    const cheie = url.searchParams.get('cheie') || '';
    if (!env.ADMIN_PASS || !paroleEgale(cheie, String(env.ADMIN_PASS))) {
      if (cheie) await new Promise(r => setTimeout(r, 600));
      return new Response('Program STB · worker activ.\nRularea manuală: adaugă ?cheie=<parola de admin> la adresă.',
        { headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
    }
    const raport = await ruleaza(env);
    return new Response(raport, { headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' } });
  }
};

// ══════════════════════════════════════════════════════════════
// REVENDICAREA NUMĂRULUI DE SERVICIU
//
// Un număr de serviciu aparține primului telefon care îl folosește. Altcineva
// care îl tastează nu mai poate nici să vadă, nici să suprascrie backupul
// colegului. Perechea număr–telefon stă în /proprietar/<nr>, nod închis și la
// citire (altfel s-ar putea copia identificatorul altui telefon).
//
// Când cineva își schimbă telefonul, adminul șterge perechea din panou și
// următorul telefon revendică numărul.
// ══════════════════════════════════════════════════════════════
// Un număr poate avea mai multe dispozitive (telefon + tabletă). Câte, spune
// `locuri`; adminul mărește numărul dintr-un buton. Formatul vechi — un singur
// { dev, la } — e citit în continuare și convertit din mers.
function _normalizeaza(actual) {
  if (!actual) return { locuri: 1, disp: {} };
  if (actual.dev) return { locuri: 1, disp: { [actual.dev]: { la: actual.la || Date.now() } } };
  return {
    locuri: Math.max(1, Number(actual.locuri) || 1),
    disp: (actual.disp && typeof actual.disp === 'object') ? actual.disp : {}
  };
}

// Telefonul are voie la backupul numărului doar dacă e înregistrat pe el.
async function _telefonulAreVoie(env, nr, dev) {
  try {
    const brut = await getJSON(urlBroadcast(env, `proprietar/${nr}.json`));
    const { disp } = _normalizeaza(brut);
    // Număr nefolosit încă de nimeni: primul telefon care ajunge aici îl ia,
    // exact ca la revendicare. Altfel un coleg nou n-ar putea salva nimic.
    if (!disp || Object.keys(disp).length === 0) return !(await getJSON(urlBroadcast(env, `${AST}/${nr}/${dev}.json`)).catch(() => null));   // [15.04] cel în așteptare (sau respins) nu
    return !!disp[dev];
  } catch (e) {
    return false;   // nu putem verifica → nu dăm acces
  }
}

// [6.8] Oricine își poate testa PROPRIUL telefon: aplicația trimite abonamentul
// ei de notificări, iar worker-ul trimite pe el, peste 20 de secunde, exact
// notificarea de tură. Nu poate ajunge la altcineva (abonamentul e al telefonului).
const _testTuraLa = new Map();
async function testTura(request, env, ctx) {
  if (request.method !== 'POST') return { status: 405, corp: { ok: false, eroare: 'Doar POST' } };
  let c; try { c = await request.json(); } catch (e) { return { status: 400, corp: { ok: false, eroare: 'JSON invalid' } }; }
  const sub = c && c.sub;
  let gazda = '';
  try { gazda = new URL(String(sub && sub.endpoint || '')).hostname; } catch (e) {}
  const permis = /(^|\.)(fcm\.googleapis\.com|android\.googleapis\.com|push\.services\.mozilla\.com|push\.apple\.com|notify\.windows\.com)$/i;
  if (!gazda || !permis.test(gazda) || !sub.keys || !sub.keys.p256dh || !sub.keys.auth)
    return { status: 400, corp: { ok: false, eroare: 'Abonament de notificări invalid. Oprește și pornește notificările push.' } };
  const ultim = _testTuraLa.get(sub.endpoint) || 0;
  if (Date.now() - ultim < 60000) return { status: 429, corp: { ok: false, eroare: 'Așteaptă un minut între teste.' } };
  _testTuraLa.set(sub.endpoint, Date.now());
  if (!env.VAPID_PUBLIC || !env.VAPID_PRIVATE) return { status: 500, corp: { ok: false, eroare: 'VAPID neconfigurat' } };
  const vapid = { subject: 'mailto:programstb@example.com', publicKey: env.VAPID_PUBLIC, privateKey: env.VAPID_PRIVATE };
  const tp = JSON.stringify({ title: '🚃 Tură în 1h (TEST)', body: 'Notificare de probă, ca la tură. Dacă a vibrat telefonul (și ceasul), e totul în regulă.', tag: 'tura-test', url: './' });
  const trimite = async () => { await new Promise(r => setTimeout(r, 20000)); try { await trimitePush(sub, tp, { TTL: 600, urgency: 'high' }, vapid); } catch (e) {} };
  if (ctx && ctx.waitUntil) ctx.waitUntil(trimite()); else await trimite();
  return { status: 200, corp: { ok: true, programat: 20 } };
}
async function testPush(request, env, ctx) {
  if (request.method !== 'POST') return { status: 405, corp: { ok: false, eroare: 'Doar POST' } };
  let c;
  try { c = await request.json(); } catch (e) { return { status: 400, corp: { ok: false, eroare: 'JSON invalid' } }; }

  // [SECURITATE v14.4] Ruta asta n-avea NICIO verificare: oricine îi știa
  // adresa putea trimite o notificare, cu ce text voia, pe telefonul oricărui
  // coleg al cărui număr de serviciu îl ghicea — iar numerele au patru-cinci
  // cifre. Nu e o rută publică, e o unealtă de diagnostic din panou, deci
  // cere parola sau jetonul, ca restul panoului.
  if (!env.ADMIN_PASS || !paroleEgale(String(c.parola || ''), String(env.ADMIN_PASS))) {
    let stareTP = c.jeton ? await jetonValid(env, String(c.jeton)) : 'nu';
    if (stareTP !== 'da' && codAdm2Curat(c.parola)) {
      const a = await _adm2DinCod(env, codAdm2Curat(c.parola));
      stareTP = a === 'necunoscut' ? 'necunoscut' : (a ? 'da' : stareTP);
    }
    if (stareTP === 'necunoscut') {
      return { status: 503, corp: { ok: false,
        eroare: 'Nu am putut verifica jetonul' + (_motivJeton ? ': ' + _motivJeton : '.') } };
    }
    if (stareTP !== 'da') {
      await new Promise(r => setTimeout(r, 400));
      return { status: 401, corp: { ok: false, jetonAnulat: !!c.jeton, eroare: 'Nepermis' } };
    }
  }

  const nr = nrCurat(c.nr);
  if (!nr) return { status: 400, corp: { ok: false, eroare: 'Lipsește numărul' } };

  if (!env.VAPID_PUBLIC || !env.VAPID_PRIVATE) {
    return { status: 500, corp: { ok: false, eroare: 'VAPID neconfigurat în Cloudflare' } };
  }
  const vapid = {
    subject: 'mailto:programstb@example.com',
    publicKey: env.VAPID_PUBLIC,
    privateKey: env.VAPID_PRIVATE
  };

  let u;
  try { u = await getJSON(urlBroadcast(env, `push/${nr}.json`)); }
  catch (e) { return { status: 502, corp: { ok: false, eroare: 'Nu am putut citi abonamentul' } }; }

  if (!u) return { status: 404, corp: { ok: false, eroare: 'Numărul ăsta nu are nimic în cloud. Pornește notificările din aplicație.' } };
  const cateTelefoane = abonamentele(u).length;
  if (!cateTelefoane) return { status: 404, corp: { ok: false, eroare: 'Nu există abonament de notificări. Oprește și pornește notificările din aplicație.' } };

  const cateTure = Array.isArray(u.ture) ? u.ture.length : 0;
  // Titlul și mesajul pot veni din panou. Goale → textul de probă obișnuit.
  const titlu = String(c.titlu || '').trim().slice(0, 60);
  const mesaj = String(c.mesaj || '').trim().slice(0, 300);
  // [6.7] „ca la tură”: exact aceeași notificare ca reminderul de tură, trimisă
  // după 20 de secunde — ca să apuci să închizi ecranul și să vezi dacă vibrează.
  if (c.tura) {
    const tp = JSON.stringify({ title: '🚃 Tură în 1h (TEST)', body: 'Notificare de probă, ca la tură. Dacă a vibrat telefonul (și ceasul), e totul în regulă.', tag: 'tura-test', url: './' });
    const trimite = async () => { await new Promise(r => setTimeout(r, 20000)); try { await trimiteToate(env, nr, u, tp, { TTL: 3600, urgency: 'high' }, vapid); } catch (e) {} };
    if (ctx && ctx.waitUntil) ctx.waitUntil(trimite()); else await trimite();
    return { status: 200, corp: { ok: true, nr, programat: 20, telefoane: cateTelefoane } };
  }
  const payload = JSON.stringify({
    title: titlu || '✅ Notificare de probă',
    body: mesaj || `Merge. În cloud sunt ${cateTure} ture pe următoarele 10 zile.`,
    tag: 'test-' + Date.now(),
    url: './'
  });

  let r;
  try {
    r = await trimiteToate(env, nr, u, payload, { TTL: 600, urgency: 'high' }, vapid);
  } catch (e) {
    return { status: 502, corp: { ok: false, eroare: 'Trimiterea a eșuat: ' + (e.message || e) } };
  }
  if (!r.trimise) {
    return { status: 410, corp: { ok: false, eroare: 'Toate abonamentele erau expirate — le-am șters. Oprește și pornește notificările din aplicație.' } };
  }

  return {
    status: 200,
    corp: {
      ok: true, nr, ture: cateTure,
      telefoane: r.trimise,
      expirate: r.moarte,
      ultimaSincronizare: u.updat || null,
      zile: Array.isArray(u.zile) ? u.zile.length : 0
    }
  };
}

// ══════════════════════════════════════════════════════════════
// [W-copii] COPII DE SIGURANȚĂ ZILNICE
// Regula Firebase: "backupIstoric": { ".read": false, ".write": false }
// (doar workerul, cu FB_SECRET).
// ══════════════════════════════════════════════════════════════
const ZILE_COPII = 7;

async function _copieZilnica(env, nr, backupVechi) {
  const azi = acumRo().data;
  const caleZi = urlBroadcast(env, `backupIstoric/${nr}/${azi}/ts.json`);
  const r = await fetch(caleZi, { headers: { 'Cache-Control': 'no-cache' } });
  if (r.ok) {
    const exista = await r.json().catch(() => null);
    if (exista) return false;                  // azi avem deja copia
  }
  await fetch(urlBroadcast(env, `backupIstoric/${nr}/${azi}.json`), {
    method: 'PUT', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(Object.assign({}, backupVechi, { copiatLa: Date.now() }))
  });
  // Curățăm copiile mai vechi de 7 zile.
  try {
    const u0 = urlBroadcast(env, `backupIstoric/${nr}.json`);
    const lista = await getJSON(u0 + (u0.includes('?') ? '&' : '?') + 'shallow=true');
    const zile = Object.keys(lista || {}).sort();
    const deSters = zile.slice(0, Math.max(0, zile.length - ZILE_COPII));
    await Promise.all(deSters.map(z =>
      fetch(urlBroadcast(env, `backupIstoric/${nr}/${z}.json`), { method: 'DELETE' })));
  } catch (e) {}
  return true;
}

async function backup(request, env) {
  if (request.method !== 'POST') return { status: 405, corp: { ok: false, eroare: 'Doar POST' } };

  let c;
  try { c = await request.json(); } catch (e) { return { status: 400, corp: { ok: false, eroare: 'JSON invalid' } }; }

  const nr  = nrCurat(c.nr);
  const dev = String(c.dev || '').replace(/[^a-zA-Z0-9-]/g, '').slice(0, 64);
  if (!nr || !dev) return { status: 400, corp: { ok: false, eroare: 'Lipsește numărul sau telefonul' } };

  // ── [v14.4] Citiri care NU cer să fii proprietarul numărului ──────────
  // Odată ce regula Firebase pentru `backup` devine „nici citire, nici
  // scriere", aplicația nu mai poate lua nimic direct. Dar două lucruri
  // trebuie să rămână posibile pentru oricine:
  //   `citesteColeg` — programul unui coleg, exact ce face „Vreau programul
  //                    unui coleg". A fost dintotdeauna deschis; nu ascundem
  //                    aici ceva ce înainte se vedea.
  //   `ts`           — doar momentul ultimei salvări, ca omul să vadă că
  //                    programul lui chiar e în cloud. Câțiva octeți.
  // Ce se închide e SCRIEREA peste backupul altuia — aia trece în continuare
  // prin verificarea de mai jos.
  //
  // ATENȚIE la `fetch`: în Cloudflare Workers opțiunea `cache: 'no-store'` NU
  // e implementată și aruncă „The 'cache' field on 'RequestInitializerDict'
  // is not implemented". Era pusă în cinci locuri în worker, copiată din codul
  // de browser — deci și acțiunea `citeste` era stricată de mult, doar că
  // aplicația cădea tăcut pe citirea directă din Firebase și nu s-a văzut.
  // Prospețimea se cere prin antet, care merge.
  if (c.actiune === 'citesteColeg') {
    // [v14.5] Aici se aplică permisiunea. Un singur loc de trecut, fiindcă
    // nodul `backup` e închis în regulile Firebase și nimeni nu-l mai poate
    // citi pe lângă worker.
    const voie = await _areVoieLaProgram(env, nr, c);
    if (!voie.ok) {
      await new Promise(r => setTimeout(r, 250));
      const mesaje = {
        asteapta: 'Ai cerut deja. Aștepți răspunsul lui.',
        refuzat:  'Nu ți-a dat voie la programul lui.',
        fara:     'N-ai voie la programul lui. Trimite-i o cerere.',
        necunoscut: 'Nu te pot identifica.'
      };
      return { status: 403, corp: { ok: false, stare: voie.motiv,
        eroare: mesaje[voie.motiv] || 'N-ai voie la programul lui.' } };
    }
    try {
      const u = urlBroadcast(env, `backup/${nr}.json`);
      const r = await fetch(u, { headers: { 'Cache-Control': 'no-cache' } });
      if (!r.ok) {
        const t = await r.text().catch(() => '');
        return { status: 502, corp: { ok: false,
          eroare: `Firebase a răspuns ${r.status} la citirea backupului ${t.slice(0, 120)}` } };
      }
      const d = await r.json();
      return { status: 200, corp: { ok: true, backup: d, acum: Date.now() } };
    } catch (e) {
      return { status: 502, corp: { ok: false,
        eroare: 'Nu am putut citi backupul: ' + (e && e.message ? e.message : e) } };
    }
  }

  if (c.actiune === 'ts') {
    try {
      const r = await fetch(urlBroadcast(env, `backup/${nr}/ts.json`), { headers: { 'Cache-Control': 'no-cache' } });
      if (!r.ok) {
        return { status: 502, corp: { ok: false, eroare: `Firebase a răspuns ${r.status} la citirea datei` } };
      }
      const d = await r.json();
      // [v17.8] Trimitem și câte zile are backupul din cloud. Aplicația compară
      // înainte să scrie: un telefon aproape gol nu mai are voie să acopere un
      // program de sute de zile. Așa s-au pierdut programele a doi colegi.
      let zile = null;
      try {
        const rz = await fetch(urlBroadcast(env, `backup/${nr}/zile.json`), { headers: { 'Cache-Control': 'no-cache' } });
        if (rz.ok) zile = await rz.json();
      } catch (e) {}
      return { status: 200, corp: { ok: true, ts: d, zile, acum: Date.now() } };
    } catch (e) {
      return { status: 502, corp: { ok: false,
        eroare: 'Nu am putut citi data salvării: ' + (e && e.message ? e.message : e) } };
    }
  }

  if (!(await _telefonulAreVoie(env, nr, dev))) {
    await new Promise(r => setTimeout(r, 300));
    return { status: 403, corp: { ok: false, eroare: 'Telefonul ăsta nu e înregistrat pe numărul ' + nr } };
  }
  // [2.7] Citirea întregului backup și ștergerea lui cer telefon chiar înregistrat
  // pe număr. Înainte, un număr fără niciun telefon (după „Resetează telefonul”
  // din panou) putea fi citit sau șters de oricine îi știa numărul.
  if ((c.actiune === 'citeste' || c.actiune === 'sterge') && !(await _dispInregistrat(env, nr, dev))) {
    await new Promise(r => setTimeout(r, 300));
    return { status: 403, corp: { ok: false, eroare: 'Telefonul ăsta nu e înregistrat pe numărul ' + nr } };
  }

  const cale = urlBroadcast(env, `backup/${nr}.json`);

  if (c.actiune === 'citeste') {
    try {
      const r = await fetch(cale, { headers: { 'Cache-Control': 'no-cache' } });
      const d = r.ok ? await r.json() : null;
      return { status: 200, corp: { ok: true, backup: d, acum: Date.now() } };
    } catch (e) {
      return { status: 502, corp: { ok: false, eroare: 'Nu am putut citi backupul' } };
    }
  }

  if (c.actiune === 'scrie') {
    if (!c.backup || typeof c.backup !== 'object') {
      return { status: 400, corp: { ok: false, eroare: 'Lipsesc datele' } };
    }
    // [15.07] numărul blocat (sau telefonul blocat definitiv) nu mai salvează nimic în cloud
    try {
      const bN = await getJSON(urlBroadcast(env, `blocati/${nr}.json`));
      const bD = bN ? null : await _dispBlocat(env, dev);
      if ((bN && !(bN.aprobat && bN.aprobat.dev === dev)) || bD) return { status: 403, corp: { ok: false, blocat: true, eroare: 'Numărul e blocat.' } };
    } catch (e) {}

    // [v18.0] ÎMBINARE, NU ÎNLOCUIRE.
    // Până acum, salvarea punea peste tot ce era în cloud exact ce avea
    // telefonul. Un telefon nou, cu două zile completate, ștergea două luni de
    // program. S-a întâmplat de două ori și nu se mai putea recupera.
    // Acum zilele se adună: ce trimite telefonul are întâietate pentru zilele
    // lui, dar zilele care există doar în cloud rămân acolo.
    // Urmarea de care trebuie să știi: o zi ștearsă intenționat de pe telefon
    // nu mai dispare din cloud — se poate doar schimba. Am ales asta pentru că
    // ștergerea din greșeală costă mult mai mult decât o zi rămasă în plus.
    let deScris = c.backup;
    const acumMs = Date.now();
    let vechiBackup = null;
    // [FIX v4.5] PIERDERE DE DATE. Dacă citirea backupului existent eșua (o
    // sughițare a Firebase), `catch`-ul de mai jos lăsa scrierea să plece
    // fără îmbinare — adică exact înlocuirea pe care îmbinarea trebuia s-o
    // împiedice: un telefon cu două zile putea acoperi luni întregi. Acum,
    // fără citire reușită nu scriem nimic; aplicația reîncearcă singură.
    let vechiCitit, _etag = null;
    // [7.4] Cu ETag: dacă alt telefon pe același număr scrie între citire și scriere,
    // Firebase refuză scrierea (412) și telefonul reîncearcă peste 15 s, peste datele noi.
    // Înainte ultima scriere le acoperea pe zilele celuilalt telefon.
    try {
      const rg = await fetch(cale, { headers: { 'X-Firebase-ETag': 'true', 'Cache-Control': 'no-cache' } });
      if (!rg.ok) throw new Error('HTTP ' + rg.status);
      _etag = rg.headers.get('ETag');
      vechiCitit = await rg.json();
    }
    catch (e) {
      return { status: 503, corp: { ok: false, eroare: 'Nu am putut citi backupul existent. Reîncerc mai târziu.' } };
    }
    // [2.7] Un pachet fără `data` ar fi înlocuit tot backupul.
    if (vechiCitit && vechiCitit.data && (!c.backup.data || typeof c.backup.data !== 'object')) {
      return { status: 400, corp: { ok: false, eroare: 'Salvare fără program — refuzată ca să nu șteargă ce e în cloud.' } };
    }
    // [2.7] Pachet uriaș = ceva nu e în regulă (și ar umple baza).
    if (JSON.stringify(c.backup).length > 3000000) return { status: 413, corp: { ok: false, eroare: 'Backup prea mare.' } };
    try {
      const vechi = vechiCitit;
      vechiBackup = vechi;
      if (vechi && vechi.data && c.backup.data) {
        const dataNoua = Object.assign({}, vechi.data, c.backup.data);
        let pastrate = 0;
        // [2.7] Telefonul a trimis pentru un depou ceva ce nu e program (null, gol,
        // text stricat), dar în cloud e un program bun: îl păstrăm pe cel din cloud.
        const _deScosAcum = Array.isArray(c.backup.stergeChei) ? c.backup.stergeChei : [];
        for (const k of Object.keys(c.backup.data)) {
          if (!k.startsWith('p2026_') || _deScosAcum.includes(k)) continue;
          const nouOk = _bkZile(c.backup.data[k]), vechiOk = _bkZile(vechi.data[k]);
          if (!nouOk && vechiOk) { dataNoua[k] = vechi.data[k]; pastrate++; }
        }

        for (const k of Object.keys(vechi.data)) {
          if (!k.startsWith('p2026_')) continue;
          const aVechi = vechi.data[k], aNou = c.backup.data[k];
          if (typeof aVechi !== 'string' || !aVechi.startsWith('{')) continue;
          if (typeof aNou !== 'string' || !aNou.startsWith('{')) continue;
          try {
            const zileVechi = JSON.parse(aVechi);
            const zileNoi   = JSON.parse(aNou);
            const cand = z => (z && typeof z === 'object' && Number(z._m)) || 0;
            // [W-ceas] Un telefon cu ceasul dat înainte ar câștiga mereu la
            // îmbinare, iar zilele lui n-ar mai putea fi schimbate de nimeni.
            // Nicio zi nu poate fi modificată „în viitor": o aducem la ora serverului.
            for (const zi of Object.keys(zileNoi)) {
              const z = zileNoi[zi];
              if (z && typeof z === 'object' && Number(z._m) > acumMs + 10 * 60 * 1000) z._m = acumMs;
            }

            for (const zi of Object.keys(zileVechi)) {
              if (!(zi in zileNoi)) {
                // Ziua există doar în cloud: rămâne. Așa nu se mai pierd luni
                // întregi când intră un telefon nou, aproape gol.
                zileNoi[zi] = zileVechi[zi];
                pastrate++;
                continue;
              }
              // [v18.2] Ziua există în amândouă. Câștigă cea modificată mai
              // recent, nu automat cea de pe telefon: un telefon rămas în urmă
              // trimitea versiunea veche și o punea peste cea bună, iar omul
              // își găsea ziua schimbată înapoi cum fusese.
              // [13.6] Ziua scrisă de om bate mereu ziua pusă singură din
              // repartizare (`_auto`, neatinsă). Zilele vechi fără `_m` (0)
              // pierdeau în fața foii (`_m` = 1) când urca un telefon reinstalat.
              const autoV = _ziAuto(zileVechi[zi]), autoN = _ziAuto(zileNoi[zi]);
              if (autoV !== autoN ? autoN : cand(zileVechi[zi]) > cand(zileNoi[zi])) {
                zileNoi[zi] = zileVechi[zi];
                pastrate++;
              }
            }
            dataNoua[k] = JSON.stringify(zileNoi);
          } catch (e) { /* text stricat: lăsăm ce a trimis telefonul */ }
        }

        // Numărăm zilele din rezultat, ca `zile` să rămână adevărat.
        let zile = 0;
        for (const v of Object.values(dataNoua)) {
          if (typeof v !== 'string' || !v.startsWith('{')) continue;
          try { zile += Object.keys(JSON.parse(v)).length; } catch (e) {}
        }

        // [W-separare] Programele colegilor urmăriți ajunseseră, din greșeală,
        // în backupul celui care urmărea. Aplicația cere acum explicit scoaterea
        // lor. Doar chei de depou, nimic altceva.
        const deScos = Array.isArray(c.backup.stergeChei) ? c.backup.stergeChei : [];
        for (const k of deScos) {
          if (typeof k === 'string' && DEPOURI.some(d => k === 'p2026_' + d)) delete dataNoua[k];
        }
        zile = 0;
        for (const v of Object.values(dataNoua)) {
          if (typeof v !== 'string' || !v.startsWith('{')) continue;
          try { zile += Object.keys(JSON.parse(v)).length; } catch (e) {}
        }

        deScris = Object.assign({}, c.backup, { data: dataNoua, zile });
        delete deScris.stergeChei;
        if (Array.isArray(deScris.depots)) deScris.depots = deScris.depots.filter(d => dataNoua['p2026_' + d]);
        if (pastrate) deScris.pastrateDinCloud = pastrate;
      }
    } catch (e) { /* dacă nu putem citi ce era, scriem ca înainte */ }
    if (deScris && deScris.stergeChei) delete deScris.stergeChei;

    // [2.5] Depourile șterse de admin nu se mai întorc în cloud.
    let sterse = vechiBackup && vechiBackup.sterse && typeof vechiBackup.sterse === 'object' ? vechiBackup.sterse : null;
    if (sterse) { sterse = Object.fromEntries(Object.entries(sterse).filter(([, ts]) => Date.now() - Number(ts) <= 60 * 864e5)); if (!Object.keys(sterse).length) sterse = null; }
    if (deScris && deScris.sterse) { deScris = Object.assign({}, deScris); delete deScris.sterse; }
    if (sterse && deScris && deScris.data) {
      deScris = Object.assign({}, deScris, { data: Object.assign({}, deScris.data) });
      if (_bkAplicaSterse(deScris.data, sterse)) _bkRecalc(deScris);
      deScris.sterse = sterse;
    }

    // [W-copii] O copie pe zi a backupului, înainte de prima scriere a zilei.
    // Se păstrează ultimele 7 zile, în /backupIstoric/<nr>/<AAAA-LL-ZZ>.
    // Dacă programul cuiva se strică, adminul îl readuce la ziua de ieri.
    if (vechiBackup && vechiBackup.data) {
      try { await _copieZilnica(env, nr, vechiBackup); } catch (e) {}
    }

    const r = await fetch(cale, {
      method: 'PUT', headers: { 'Content-Type': 'application/json', ...(_etag ? { 'if-match': _etag } : {}) },
      body: JSON.stringify(deScris)
    });
    if (r.status === 412) return { status: 409, corp: { ok: false, reincearca: true, eroare: 'Alt telefon de pe numărul tău a salvat chiar acum. Reîncerc singur.' } };   // [7.4]
    if (!r.ok) {
      const d = await r.text().catch(() => '');
      return { status: 502, corp: { ok: false, eroare: `Firebase ${r.status} ${d.slice(0, 120)}` } };
    }
    return { status: 200, corp: { ok: true,
      zile: deScris.zile, pastrate: deScris.pastrateDinCloud || 0, acum: Date.now(),
      ...(sterse ? { curata: sterse } : {}) } };
  }

  if (c.actiune === 'sterge') {
    const r = await fetch(cale, { method: 'DELETE' });
    if (!r.ok) return { status: 502, corp: { ok: false, eroare: 'Nu am putut șterge' } };
    return { status: 200, corp: { ok: true } };
  }

  return { status: 400, corp: { ok: false, eroare: 'Acțiune necunoscută: ' + c.actiune } };
}

// ══════════════════════════════════════════════════════════════
// [v14.5] PERMISIUNEA DE A VEDEA PROGRAMUL CUIVA
//
// Până acum, oricine îți știa numărul de serviciu îți vedea programul complet:
// unde ești, la ce oră, în fiecare zi. Numerele au patru-cinci cifre și sunt
// scrise în agenda din aplicație, deci nu erau un secret. Acum programul se dă,
// nu se ia: cine vrea trimite o cerere, tu primești o notificare și răspunzi.
//
// Cine cere e identificat de worker, nu crezut pe cuvânt:
//   - dacă telefonul lui e înregistrat pe un număr de serviciu, cheia e numărul
//   - dacă nu (soția care vrea programul soțului), cheia e id-ul telefonului,
//     iar tu vezi „un telefon fără număr de serviciu"
// Numele scris în cerere e doar un text pe care îl trimite el: ajută să
// recunoști omul, dar nu dovedește nimic. Ecranul spune asta limpede.
//
// Datele stau în /acces/<numărul tău>/<cheia celui care cere>:
//   { cine, tip, nume, stare: 'asteapta' | 'da' | 'nu', creat, raspuns }
// Nodul se scrie DOAR de aici, cu cheia de serviciu. Regula Firebase trebuie
// să fie „.read": false, „.write": false.
// ══════════════════════════════════════════════════════════════

const ACCES_CERERI_PE_ZI = 5;          // câte cereri poate trimite un telefon în 24h
const ACCES_REFUZURI_PERMISE = 3;      // după al câtelea refuz se oprește
const ACCES_PAUZA_DUPA_NU = 24 * 3600 * 1000;   // și cât timp nu mai poate cere

function _accesCheie(s) {
  // Cheile Firebase nu suportă . $ # [ ] /
  return String(s || '').replace(/[.$#[\]/\s]/g, '_').slice(0, 64);
}

// Cine e cel care cere? Întoarce {cheie, tip, cine} — verificat, nu declarat.
async function _accesSolicitant(env, c) {
  const dev = String(c.dev || '').replace(/[^a-zA-Z0-9-]/g, '').slice(0, 64);
  if (!dev) return null;
  const nrPropriu = nrCurat(c.nrPropriu);
  if (nrPropriu && await _dispInregistrat(env, nrPropriu, dev)) {   // [7.3]
    return { cheie: _accesCheie(nrPropriu), tip: 'nr', cine: nrPropriu, dev };
  }
  // Fără număr dovedit, rămâne telefonul. Tot o identitate: stabilă, dar anonimă.
  return { cheie: _accesCheie('tel_' + dev), tip: 'dev', cine: dev, dev };
}

// [2.7] Cheia unei cereri de la un telefon fără număr conține identificatorul
// telefonului (tel_<dev>) — adică exact ce dovedește „eu sunt telefonul ăsta”.
// Omul căruia i se cere programul o primea în listă. Acum vede un alias.
async function _accesAlias(cheie) { return cheie.startsWith('tel_') ? 'h_' + (await hashJeton('acc:' + cheie)).slice(0, 24) : cheie; }
async function _accesDinAlias(env, nr, cheie) {
  if (!cheie.startsWith('h_')) return cheie;
  let d = null; try { d = await getJSON(urlBroadcast(env, `acces/${nr}.json`)); } catch (e) {}
  for (const k of Object.keys(d || {})) if (await _accesAlias(k) === cheie) return k;
  return null;
}
async function _accesStare(env, nrTinta, cheie) {
  try {
    const r = await fetch(urlBroadcast(env, `acces/${nrTinta}/${cheie}.json`),
      { headers: { 'Cache-Control': 'no-cache' } });
    if (!r.ok) return null;
    return await r.json();
  } catch (e) { return null; }
}

// Are voie să citească programul lui `nrTinta`? Proprietarul, mereu.
async function _areVoieLaProgram(env, nrTinta, c) {
  const dev = String(c.dev || '').replace(/[^a-zA-Z0-9-]/g, '').slice(0, 64);
  if (dev && await _dispInregistrat(env, nrTinta, dev)) return { ok: true, motiv: 'proprietar' };   // [7.3] număr fără telefon ≠ al oricui
  const s = await _accesSolicitant(env, c);
  if (!s) return { ok: false, motiv: 'necunoscut' };
  let inreg = await _accesStare(env, nrTinta, s.cheie);
  // [FIX v15.2] Permisiunea poate fi înregistrată sub cealaltă cheie: omul a
  // cerut înainte să-și pună numărul (sau invers). Ne uităm și acolo, altfel
  // un „da" primit ieri nu mai e găsit azi.
  if (!inreg || inreg.stare !== 'da') {
    const alta = s.tip === 'nr' ? _accesCheie('tel_' + s.dev) : null;
    if (alta) {
      const b2 = await _accesStare(env, nrTinta, alta);
      if (b2 && b2.stare === 'da') inreg = b2;
    }
  }
  if (inreg && inreg.stare === 'da') return { ok: true, motiv: 'permis' };
  if (inreg && inreg.stare === 'asteapta') return { ok: false, motiv: 'asteapta' };
  if (inreg && inreg.stare === 'nu') return { ok: false, motiv: 'refuzat' };
  return { ok: false, motiv: 'fara' };
}

async function acces(request, env) {
  if (request.method !== 'POST') return { status: 405, corp: { ok: false, eroare: 'Doar POST' } };

  let c;
  try { c = await request.json(); } catch (e) { return { status: 400, corp: { ok: false, eroare: 'JSON invalid' } }; }

  const dev = String(c.dev || '').replace(/[^a-zA-Z0-9-]/g, '').slice(0, 64);
  if (!dev) return { status: 400, corp: { ok: false, eroare: 'Lipsește telefonul' } };

  // ── Cer acces la programul cuiva ──────────────────────────────────
  if (c.actiune === 'cere') {
    const tinta = nrCurat(c.nr);
    if (!tinta) return { status: 400, corp: { ok: false, eroare: 'Lipsește numărul' } };
    if (!(await _limitaZi(env, 'acces-ip', _ipCheie(request), 30))) return { status: 429, corp: { ok: false, eroare: 'Prea multe cereri azi. Mai încearcă mâine.' } };

    const s = await _accesSolicitant(env, c);
    if (!s) return { status: 400, corp: { ok: false, eroare: 'Nu te pot identifica' } };
    if (s.tip === 'nr' && String(s.cine) === String(tinta)) {
      return { status: 400, corp: { ok: false, eroare: 'Ăsta e numărul tău.' } };
    }

    const acum = Date.now();
    const vechi = await _accesStare(env, tinta, s.cheie);
    if (vechi && vechi.stare === 'da') {
      return { status: 200, corp: { ok: true, stare: 'da' } };   // deja are voie
    }
    if (vechi && vechi.stare === 'asteapta') {
      return { status: 200, corp: { ok: true, stare: 'asteapta', deja: true } };
    }
    // [v15.0] Un „nu" poate fi și o apăsare greșită — butoanele sunt lipite, iar
    // omul se uită la telefon în mers. Așa că lăsăm să se mai ceară de câteva
    // ori. Abia după al treilea refuz cererea devine bătaie la ușă și se oprește
    // 24 de ore: la a treia oară nu mai e greșeală, e răspuns.
    const refuzuri = Number(vechi && vechi.refuzuri || 0);
    if (vechi && vechi.stare === 'nu' && refuzuri >= ACCES_REFUZURI_PERMISE
        && (acum - (vechi.raspuns || 0)) < ACCES_PAUZA_DUPA_NU) {
      return { status: 429, corp: { ok: false, stare: 'nu',
        eroare: `Te-a refuzat de ${refuzuri} ori. Poți cere din nou peste 24 de ore.` } };
    }

    // Limită zilnică, ca nimeni să nu poată cere la tot depoul într-o seară.
    try {
      const toate = await _accesToateAle(env, s.cheie);
      const azi = toate.filter(x => (acum - (x.creat || 0)) < 24 * 3600 * 1000).length;
      if (azi >= ACCES_CERERI_PE_ZI) {
        return { status: 429, corp: { ok: false,
          eroare: `Ai trimis deja ${ACCES_CERERI_PE_ZI} cereri azi. Mai încearcă mâine.` } };
      }
    } catch (e) { /* dacă nu putem număra, nu blocăm omul */ }

    const inreg = {
      cine: s.cine, tip: s.tip, dev: s.dev,
      nume: String(c.nume || '').trim().slice(0, 40),
      mesaj: String(c.mesaj || '').trim().slice(0, 120),
      stare: 'asteapta', creat: acum,
      refuzuri            // câte „nu" a primit până acum de la omul ăsta
    };
    const w = await fetch(urlBroadcast(env, `acces/${tinta}/${s.cheie}.json`), {
      method: 'PUT', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(inreg)
    });
    if (!w.ok) return { status: 502, corp: { ok: false, eroare: 'Nu am putut trimite cererea' } };

    // Îl anunțăm pe loc. Fără asta, cererea zace până deschide el aplicația.
    let anuntat = 0;
    try { anuntat = await _accesAnunta(env, tinta, inreg); } catch (e) { }

    return { status: 200, corp: { ok: true, stare: 'asteapta', anuntat } };
  }

  // ── Ce cereri am eu de aprobat ────────────────────────────────────
  if (c.actiune === 'cereri') {
    const nr = nrCurat(c.nr);
    if (!nr) return { status: 400, corp: { ok: false, eroare: 'Lipsește numărul' } };
    if (!(await _dispInregistrat(env, nr, dev))) {   // [7.3]
      return { status: 403, corp: { ok: false, eroare: 'Telefonul ăsta nu e înregistrat pe numărul ' + nr } };
    }
    try {
      const r = await fetch(urlBroadcast(env, `acces/${nr}.json`), { headers: { 'Cache-Control': 'no-cache' } });
      const d = r.ok ? (await r.json()) : null;
      const lista = [];
      for (const [cheie, v] of Object.entries(d || {})) {
        const x = Object.assign({}, v, { cheie: await _accesAlias(cheie) });
        delete x.dev;
        if (x.tip === 'dev') x.cine = '';
        lista.push(x);
      }
      return { status: 200, corp: { ok: true,
        asteapta: lista.filter(x => x.stare === 'asteapta').sort((a, b) => (b.creat || 0) - (a.creat || 0)),
        permise:  lista.filter(x => x.stare === 'da').sort((a, b) => (b.raspuns || 0) - (a.raspuns || 0)) } };
    } catch (e) {
      return { status: 502, corp: { ok: false, eroare: 'Nu am putut citi cererile' } };
    }
  }

  // ── Răspund: da sau nu ────────────────────────────────────────────
  if (c.actiune === 'raspunde') {
    const nr = nrCurat(c.nr);
    let cheie = _accesCheie(c.cheie);
    const da = c.raspuns === 'da';
    if (!nr || !cheie) return { status: 400, corp: { ok: false, eroare: 'Cerere incompletă' } };
    if (!(await _dispInregistrat(env, nr, dev))) {   // [7.3]
      return { status: 403, corp: { ok: false, eroare: 'Telefonul ăsta nu e înregistrat pe numărul ' + nr } };
    }
    cheie = await _accesDinAlias(env, nr, cheie);
    if (!cheie) return { status: 404, corp: { ok: false, eroare: 'Cererea nu mai există' } };
    const vechi = await _accesStare(env, nr, cheie);
    if (!vechi) return { status: 404, corp: { ok: false, eroare: 'Cererea nu mai există' } };
    const w = await fetch(urlBroadcast(env, `acces/${nr}/${cheie}.json`), {
      method: 'PATCH', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(da
        ? { stare: 'da', raspuns: Date.now(), refuzuri: 0 }
        : { stare: 'nu', raspuns: Date.now(), refuzuri: Number(vechi.refuzuri || 0) + 1 })
    });
    if (!w.ok) return { status: 502, corp: { ok: false, eroare: 'Nu am putut salva răspunsul' } };
    let anuntat = 0;
    try { if (vechi.tip === 'nr') anuntat = await _accesAnuntaRaspuns(env, vechi.cine, nr, da); } catch (e) {}
    return { status: 200, corp: { ok: true, stare: da ? 'da' : 'nu', anuntat } };
  }

  // ── Tai accesul cuiva ─────────────────────────────────────────────
  if (c.actiune === 'taie') {
    const nr = nrCurat(c.nr);
    let cheie = _accesCheie(c.cheie);
    if (!nr || !cheie) return { status: 400, corp: { ok: false, eroare: 'Cerere incompletă' } };
    if (!(await _dispInregistrat(env, nr, dev))) {   // [7.3]
      return { status: 403, corp: { ok: false, eroare: 'Telefonul ăsta nu e înregistrat pe numărul ' + nr } };
    }
    cheie = await _accesDinAlias(env, nr, cheie);
    if (!cheie) return { status: 404, corp: { ok: false, eroare: 'Cererea nu mai există' } };
    const cui = await _accesStare(env, nr, cheie);
    const w = await fetch(urlBroadcast(env, `acces/${nr}/${cheie}.json`), { method: 'DELETE' });
    if (!w.ok) return { status: 502, corp: { ok: false, eroare: 'Nu am putut tăia accesul' } };
    // Îl anunțăm. Altfel află abia când încearcă să deschidă și primește refuz,
    // și crede că s-a stricat aplicația.
    try { if (cui && cui.tip === 'nr') await _accesAnuntaTaiere(env, cui.cine, nr); } catch (e) {}
    return { status: 200, corp: { ok: true } };
  }

  // ── Îmi retrag cererea ────────────────────────────────────────────
  // Am scris greșit numărul, sau m-am răzgândit. Se șterge doar dacă e încă în
  // așteptare: un „da" sau un „nu" deja dat nu se șterge de către cel care a cerut.
  if (c.actiune === 'anuleaza') {
    const tinta = nrCurat(c.nr);
    if (!tinta) return { status: 400, corp: { ok: false, eroare: 'Lipsește numărul' } };
    const s = await _accesSolicitant(env, c);
    if (!s) return { status: 400, corp: { ok: false, eroare: 'Nu te pot identifica' } };
    const vechi = await _accesStare(env, tinta, s.cheie);
    if (!vechi) return { status: 200, corp: { ok: true } };
    if (vechi.stare !== 'asteapta') {
      return { status: 400, corp: { ok: false, eroare: 'Ți-a răspuns deja la cerere.' } };
    }
    await fetch(urlBroadcast(env, `acces/${tinta}/${s.cheie}.json`), { method: 'DELETE' });
    return { status: 200, corp: { ok: true } };
  }

  // ── Unde am eu voie (ce cereri am trimis și cum au fost rezolvate) ─
  if (c.actiune === 'aleMele') {
    const s = await _accesSolicitant(env, c);
    if (!s) return { status: 400, corp: { ok: false, eroare: 'Nu te pot identifica' } };
    try {
      const lista = await _accesToateAle(env, s.cheie);
      return { status: 200, corp: { ok: true, cereri: lista } };
    } catch (e) {
      return { status: 502, corp: { ok: false, eroare: 'Nu am putut citi cererile' } };
    }
  }

  return { status: 400, corp: { ok: false, eroare: 'Acțiune necunoscută: ' + c.actiune } };
}

// Toate cererile trimise de o anumită cheie, către oricine. Firebase n-are
// index invers, deci citim tot nodul `acces` — e mic (o intrare per pereche).
async function _accesToateAle(env, cheie) {
  const r = await fetch(urlBroadcast(env, 'acces.json'), { headers: { 'Cache-Control': 'no-cache' } });
  if (!r.ok) throw new Error('HTTP ' + r.status);
  const tot = await r.json();
  const rez = [];
  for (const [nrTinta, intrari] of Object.entries(tot || {})) {
    if (intrari && intrari[cheie]) rez.push(Object.assign({ nr: nrTinta }, intrari[cheie]));
  }
  return rez.sort((a, b) => (b.creat || 0) - (a.creat || 0));
}

// Notificare către cel căruia i s-a tăiat accesul. Merge doar dacă are număr
// de serviciu — un telefon fără număr n-are unde primi notificări.
async function _accesAnuntaTaiere(env, catreNr, deLaNr) {
  if (!env.VAPID_PUBLIC || !env.VAPID_PRIVATE) return 0;
  const u = await getJSON(urlBroadcast(env, `push/${catreNr}.json`)).catch(() => null);
  if (!u) return 0;
  const payload = JSON.stringify({
    title: 'Acces oprit',
    body: `${deLaNr} nu îți mai partajează programul. Poți să-i ceri din nou.`,
    tag: 'acces-taiat-' + deLaNr,
    url: './'
  });
  const vapid = {
    subject: 'mailto:programstb@example.com',
    publicKey: env.VAPID_PUBLIC,
    privateKey: env.VAPID_PRIVATE
  };
  const r = await trimiteToate(env, catreNr, u, payload, { TTL: 86400, urgency: 'normal' }, vapid);
  return r.trimise || 0;
}

// [v15.5] Notificare către cel care a cerut, când primește răspuns. Fără ea,
// omul cere, pune telefonul în buzunar și nu mai află nimic până redeschide
// aplicația. Merge doar către cei cu număr de serviciu: abonamentul la
// notificări e legat de număr, iar un telefon fără număr n-are unde primi —
// ăla rămâne cu rândul de pe ecran.
async function _accesAnuntaRaspuns(env, catreNr, deLaNr, da) {
  if (!env.VAPID_PUBLIC || !env.VAPID_PRIVATE) return 0;
  const u = await getJSON(urlBroadcast(env, `push/${catreNr}.json`)).catch(() => null);
  if (!u) return 0;
  const payload = JSON.stringify({
    title: da ? '✓ Cerere acceptată' : 'Cerere refuzată',
    body: da
      ? `${deLaNr} ți-a dat voie la programul lui. Deschide aplicația ca să-l iei.`
      : `${deLaNr} nu ți-a dat voie la programul lui.`,
    tag: 'acces-raspuns-' + deLaNr,
    url: './'
  });
  const vapid = {
    subject: 'mailto:programstb@example.com',
    publicKey: env.VAPID_PUBLIC,
    privateKey: env.VAPID_PRIVATE
  };
  const r = await trimiteToate(env, catreNr, u, payload, { TTL: 86400, urgency: 'normal' }, vapid);
  return r.trimise || 0;
}

// Notificare către cel căruia i se cere programul.
async function _accesAnunta(env, nrTinta, inreg) {
  if (!env.VAPID_PUBLIC || !env.VAPID_PRIVATE) return 0;
  const u = await getJSON(urlBroadcast(env, `push/${nrTinta}.json`)).catch(() => null);
  if (!u) return 0;
  const cine = inreg.tip === 'nr' ? ('Nr. ' + inreg.cine) : 'Un telefon fără număr';
  const nume = inreg.nume ? ` (${inreg.nume})` : '';
  const mes  = inreg.mesaj ? ` — „${inreg.mesaj}"` : '';
  const payload = JSON.stringify({
    title: '👀 Cerere de acces la programul tău',
    body: `${cine}${nume} vrea să îți vadă programul${mes}. Deschide aplicația ca să răspunzi.`,
    tag: 'acces-' + inreg.cine,
    url: './'
  });
  // [FIX v15.4] Aici scria 'mailto:admin@programstb' — nu e o adresă validă,
  // n-are domeniu, iar serviciul de push respinge cererea. De asta cererile de
  // acces nu ajungeau ca notificare, deși omul avea notificările pornite.
  // Restul worker-ului folosea de la început adresa de mai jos.
  const vapid = {
    subject: 'mailto:programstb@example.com',
    publicKey: env.VAPID_PUBLIC,
    privateKey: env.VAPID_PRIVATE
  };
  const r = await trimiteToate(env, nrTinta, u, payload, { TTL: 86400, urgency: 'normal' }, vapid);
  return r.trimise || 0;
}

function _adresaCerere(request) {
  try {
    const o = request.headers.get('Origin') || request.headers.get('Referer') || '';
    return o ? new URL(o).host.slice(0, 80) : '';
  } catch (e) { return ''; }
}

// ══════════════════════════════════════════════════════════════
// [15.04] VERIFICAREA NUMĂRULUI DE SERVICIU, PE SERVER
//
// Până acum telefonul verifica singur dacă numărul e pe foaie, iar omul putea apăsa „e corect”
// și intra cu orice număr; worker-ul îl primea. Acum, la prima înregistrare a unui număr pe un
// telefon, worker-ul caută numărul pe repartizarea depoului ales (luna trecută, asta, următoarea):
//   • e pe foaie și schimbul ales e cel de pe foaie           → intră
//   • nu e pe foaie / alt schimb                               → „în așteptare”: nu devine proprietar,
//     deci backupul e refuzat; aplicația oprește și notificările și chatul. Se aprobă singur când
//     apare pe foaie, sau îl aprobă adminul.
//   • depoul / autobaza nu are nicio foaie urcată              → intră (nu avem cu ce compara)
// Cei în așteptare stau în nodul lor (asteptare/<nr>/<dev>), NU în proprietar/<nr>/disp — restul
// worker-ului (backup, dispozitive, fișă) rămâne neatins. Aplicațiile vechi (fără depou în cerere)
// merg ca înainte.
// ══════════════════════════════════════════════════════════════
const AST = 'asteptare', NRA = 'nrAprobat';
const _astTxt = (x, n) => String(x == null ? '' : x).replace(/[^\w .\-]/g, '').slice(0, n);
function _luniVerif() {
  const [a, l] = acumRo().data.split('-').map(Number);
  return [-1, 0, 1].map(d => new Date(Date.UTC(a, l - 1 + d, 1)).toISOString().slice(0, 7));
}
async function _foaieVerifica(env, nr, dep, baza, sch) {
  const bus = dep === 'autobuze' || dep === 'troleibuze';
  const deps = bus ? ['autobuze', 'troleibuze'] : [dep], luni = _luniVerif();
  const g = c => getJSON(urlBroadcast(env, c + '.json')).catch(() => undefined);
  const cereri = [];
  for (const d of deps) for (const l of luni) {
    const b = `repartizare/${d}/${l}`;
    cereri.push(Promise.all([g(`${b}/urcat`), g(`${b}/lunara/${nr}`), g(`${b}/schimb/${nr}`), (bus && d === 'autobuze' && baza) ? g(`${b}/baze/${baza}`) : Promise.resolve(null)])
      .then(([urcat, rand, s, bz]) => ({ d, l, urcat, rand, s, bz })));
  }
  const R = await Promise.all(cereri);
  if (R.some(x => x.urcat === undefined || x.rand === undefined)) return { necitit: true };
  const peFoaie = R.some(x => x.rand !== null && x.rand !== undefined);
  // are depoul lui vreo foaie? la autobuze contează autobaza aleasă (sub „Autobuze” stau 12 autobaze)
  const areFoaie = bus ? R.some(x => x.d === 'autobuze' && x.bz) : R.some(x => x.urcat);
  const schFoaie = [...new Set(R.map(x => Number(x.s)).filter(v => v === 1 || v === 2))];
  let stare = 'ok', motiv = '';
  // [16.66] schimbul ales de om e cel adevărat (foile pot fi greșite, iar schimbul se schimbă de la o lună la alta):
  // pe foaie, oricare schimb ar fi ales, numărul e primit — nu mai așteaptă adminul pentru „alt schimb decât pe foaie”
  if (peFoaie) { /* ok */ }
  else if (areFoaie) { stare = 'astept'; motiv = 'foaie'; }
  else motiv = 'farafoaie';
  return { stare, motiv, peFoaie, areFoaie, schFoaie };
}
// [15.08] Telefonul care își șterge singur datele (browser cu „șterge la ieșire”, mod incognito,
// aplicație de curățare): la fiecare deschidere are alt cod, deci numărul pare „pe alt telefon”
// și adminul îl tot mută. Semnul: numărul a fost mutat de admin de cel puțin 2 ori în ultimele
// 14 zile, sau o dată, dar cere tot același tip de telefon. Întoarce câte mutări (0 = nimic).
async function _seStergeDate(env, nr, T, disp) {
  const sc = await getJSON(urlBroadcast(env, `scosi/${nr}.json`)).catch(() => null);
  const acum = Date.now();
  const mutari = new Set(Object.values(sc || {}).map(Number).filter(t => t && acum - t < 14 * 864e5).map(t => Math.round(t / 60000))).size;
  const acelasi = !!(T && T.amp && Object.values(disp || {}).some(d => d && d.amp === T.amp && (!T.plat || !d.plat || d.plat === T.plat)));
  return (mutari >= 2 || (mutari >= 1 && acelasi)) ? mutari : 0;
}
// Ce trimite telefonul despre el la înregistrare
function _astCeTrimite(c, request) {
  const dep = String(c.dep || '').toLowerCase().replace(/[^a-z_]/g, '').slice(0, 20);
  return { dep: DEPOURI.includes(dep) ? dep : '', baza: BAZA_RE.test(String(c.baza || '')) ? String(c.baza) : '', sch: Number(c.sch) === 1 ? 1 : Number(c.sch) === 2 ? 2 : 0,
    plat: _astTxt(c.plat, 12), inst: c.inst === true, amp: _astTxt(c.amp, 40), v: _astTxt(c.v, 10),
    ip: request.headers.get('CF-Connecting-IP') ? _ipCheie(request) : '' };
}
const _astDispozitiv = (T, acum, adresa) => ({ la: acum, ultima: acum, ...(adresa ? { adresa } : {}), ...(T.ip ? { ip: T.ip } : {}), ...(T.plat ? { plat: T.plat } : {}), ...(T.amp ? { amp: T.amp } : {}), inst: !!T.inst });

// [15.07] Învelișul: după fiecare încercare notăm numărul în istoricul telefonului (vezi _istNoteaza)
async function revendica(request, env) {
  const ctx = {};
  const r = await _revendica(request, env, ctx);
  try {   // [16.56] răspunsurile adminului către telefonul în așteptare; după aprobare, discuția trece în conversație
    const st = r && r.corp && r.corp.stare;
    if (st === 'asteptare' && ctx.nrA) { const fir = await _astcFir(env, ctx.nrA, ctx.devA); if (fir.length) r.corp.fir = fir; }
    else if ((st === 'al tau' || st === 'revendicat') && ctx.ast && ctx.nrA) await _astcMuta(env, ctx.nrA, ctx.devA);
  } catch (e) {}
  try {
    if (ctx.IST && r && r.corp) {
      const st = r.corp.stare, s = (st === 'al tau' || st === 'revendicat') ? 'intrat' : st;
      if (['intrat', 'asteptare', 'ocupat', 'respins', 'limita'].includes(s) && !ctx.notat) await _istNoteaza(env, ctx.nr, ctx.IST, s, ctx.T);
    }
  } catch (e) {}
  return r;
}
async function _revendica(request, env, ctx) {
  if (request.method !== 'POST') return { status: 405, corp: { ok: false, eroare: 'Doar POST' } };

  let c;
  try { c = await request.json(); } catch (e) { return { status: 400, corp: { ok: false, eroare: 'JSON invalid' } }; }

  const nr  = nrCurat(c.nr);
  const dev = String(c.dev || '').replace(/[^a-zA-Z0-9-]/g, '').slice(0, 64);
  if (!nr || !dev) return { status: 400, corp: { ok: false, eroare: 'Lipsește numărul sau dispozitivul' } };
  ctx.nrA = nr; ctx.devA = dev; ctx.ast = !!c.ast;   // [16.56]

  let brut = null;
  try {
    brut = await getJSON(urlBroadcast(env, `proprietar/${nr}.json`));
  } catch (e) {
    return { status: 200, corp: { ok: true, stare: 'necunoscut' } };
  }

  const { locuri, disp } = _normalizeaza(brut);
  const acum = Date.now();
  const adresa = _adresaCerere(request);
  const T = _astCeTrimite(c, request);
  const nou1504 = !!T.dep;                     // aplicație cu verificarea nouă
  // [15.07] istoricul numerelor folosite de telefonul ăsta (și de cele identice, de pe aceeași conexiune)
  if (nou1504) { try { ctx.IST = await _istCiteste(env, dev, T); ctx.nr = nr; ctx.T = T; } catch (e) {} }

  // ── telefonul e deja al numărului ──
  if (disp[dev]) {
    const ultima = Number(disp[dev].ultima) || 0;
    const d0 = disp[dev];
    const deScris = {};
    if (acum - ultima > 24 * 3600 * 1000 || (adresa && d0.adresa !== adresa)) { deScris.ultima = acum; if (adresa) deScris.adresa = adresa; }
    if (nou1504) {   // amprenta telefonului, pentru „același om pe alt browser”
      if (T.ip && d0.ip !== T.ip) { deScris.ip = T.ip; deScris.ultima = acum; }
      if (T.amp && d0.amp !== T.amp) deScris.amp = T.amp;
      if (T.plat && d0.plat !== T.plat) deScris.plat = T.plat;
      if (d0.inst !== T.inst) deScris.inst = T.inst;
    }
    if (Object.keys(deScris).length) {
      await fetch(urlBroadcast(env, `proprietar/${nr}/disp/${dev}.json`), {
        method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(deScris)
      }).catch(() => {});
    }
    const curatat = await _curataNumarVechi(env, nrCurat(c.vechi), nr, dev);
    // [15.08] adminul l-a aprobat cu „Mută-l la …”: telefonul trece singur pe depoul de pe foaie
    let muta = null;
    if (c.ast) {
      muta = await getJSON(urlBroadcast(env, `mutaDep/${nr}/${dev}.json`)).catch(() => null);
      if (muta) await _fbPut(env, `mutaDep/${nr}/${dev}`, null).catch(() => {});
    }
    return { status: 200, corp: { ok: true, stare: 'al tau', ...(curatat ? { curatat } : {}), ...(muta && muta.dep ? { muta: { dep: muta.dep, baza: muta.baza || '' } } : {}) } };
  }

  // ── adminul l-a respins pe telefonul ăsta ──
  let ast = null;
  if (nou1504) {
    ast = await getJSON(urlBroadcast(env, `${AST}/${nr}/${dev}.json`)).catch(() => null);
    if (ast && ast.respins) return { status: 200, corp: { ok: false, stare: 'respins', ...(ast.mesaj ? { mesaj: String(ast.mesaj) } : {}) } };   // [16.60] + mesajul adminului
    // [15.07] telefonul blocat (sau unul identic, de pe aceeași conexiune) încearcă alt număr → așteaptă adminul
    const bl = await _blocatLegat(env, nr, dev, ctx.IST).catch(() => null);
    if (bl) {
      const acumB = Date.now();
      await _fbPut(env, `${AST}/${nr}/${dev}`, { la: (ast && ast.la) || acumB, vazut: acumB, motiv: 'blocat', nrBlocat: bl.nr, prin: bl.prin, dep: T.dep, baza: T.baza, sch: T.sch, plat: T.plat, inst: T.inst, v: T.v }).catch(() => {});
      if (ctx.IST) { await _istNoteaza(env, nr, ctx.IST, 'blocat', T, { nr: bl.nr, incearca: nr, prin: bl.prin, dev, la: acumB }).catch(() => {}); ctx.notat = true; }
      return { status: 200, corp: { ok: true, stare: 'asteptare', motiv: 'blocat' } };
    }
  }

  // ── numărul e ținut de alt telefon ──
  const ocupate = Object.keys(disp).length;
  if (ocupate >= locuri && ocupate > 0) {
    // [15.04] Același om, alt „telefon”: aplicația deschisă întâi din Facebook și apoi din Chrome, din
    // Safari și apoi de pe ecran, sau după ce i s-a curățat memoria. Aceeași conexiune de internet +
    // aceeași amprentă de telefon (ecran, procesor, memorie) ca un telefon al numărului văzut în
    // ultimele 3 zile → îl adăugăm singuri (cel mult de 3 ori pe lună, până la 4 telefoane).
    // [16.31] cu legitimația pornită nu mai intră nimeni singur pe un număr ocupat (soț / soție cu același telefon
    // pe același Wi-Fi, colegi cu același model la depou): doar cu codul de pe telefonul lui sau cu legitimația
    const legitPornit = nou1504 && T.ip && T.amp && ocupate < 4 ? !!_legitPentru(await _legitCfg(env).catch(() => null), nr) : true;
    if (nou1504 && T.ip && T.amp && ocupate < 4 && !legitPornit) {
      const frate = Object.values(disp).find(d => d && d.ip === T.ip && d.amp === T.amp && acum - (Number(d.ultima) || Number(d.la) || 0) < 3 * 864e5);
      const cheieA = `limite/autoadd/${nr}/${acumRo().data.slice(0, 7)}`;
      const nA = frate ? (Number(await getJSON(urlBroadcast(env, cheieA + '.json')).catch(() => 99)) || 0) : 99;
      // un telefon scos de admin de pe numărul ăsta (Mută / Scoate telefonul) nu se readaugă singur
      const scos = frate ? await getJSON(urlBroadcast(env, `scosi/${nr}/${dev}.json`)).catch(() => 1) : null;
      if (frate && nA < 3 && !(scos && acum - Number(scos) < 30 * 864e5)) {
        await _fbPut(env, cheieA, nA + 1).catch(() => {});
        disp[dev] = _astDispozitiv(T, acum, adresa);
        const r = await fetch(urlBroadcast(env, `proprietar/${nr}.json`), { method: 'PUT', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ locuri: Math.min(5, Math.max(locuri, Object.keys(disp).length)), disp }) });
        if (r.ok) {
          if (ast) await _fbPut(env, `${AST}/${nr}/${dev}`, null).catch(() => {});
          await _istTelNoteaza(env, nr, { fa: 'auto', plat: T.plat || '' });   // [15.11]
          await _rezScrie(env, { fel: 'ok', nr, cine: 'automat', ce: 'adăugat singur și pe telefonul nou',
            citat: `același telefon (${T.plat || '?'}${T.inst ? ', instalată' : ', din browser'}), aceeași conexiune de internet` }).catch(() => {});
          return { status: 200, corp: { ok: true, stare: 'revendicat', automat: true } };
        }
      }
    }
    let tel = '';
    try { tel = (await getJSON(urlBroadcast(env, 'config/contact.json'))) || ''; } catch (e) {}   // [15.05]
    const seSterge = nou1504 ? await _seStergeDate(env, nr, T, disp).catch(() => 0) : 0;   // [15.08]
    const dispPornit = !!_legitPentru(await _legitCfg(env).catch(() => null), nr);   // [16.21] cod / aprobare / legitimație doar unde e pornită legitimația
    return { status: 200, corp: { ok: false, stare: 'ocupat', tel: String(tel || ''), locuri, ocupate, disp: dispPornit, ...(seSterge ? { seSterge } : {}) } };
  }

  // ── număr liber: îl verificăm cu foaia ──
  if (nou1504) {
    // cel mult 3 numere diferite încercate pe zi de pe un telefon
    const zi = acumRo().data, cheieI = `limite/nrincerc/${dev.slice(0, 40)}/${zi}`;
    const inc = (await getJSON(urlBroadcast(env, cheieI + '.json')).catch(() => null)) || {};
    if (!inc[nr]) {
      if (Object.keys(inc).length >= 3) return { status: 200, corp: { ok: false, stare: 'limita' } };
      await _fbPut(env, `${cheieI}/${nr}`, 1).catch(() => {});
    }
    const aprobat = await getJSON(urlBroadcast(env, `${NRA}/${nr}.json`)).catch(() => null);
    let V = { stare: 'ok', motiv: aprobat ? 'aprobat' : '' };
    if (!aprobat) {
      V = await _foaieVerifica(env, nr, T.dep, T.baza, T.sch);
      if (V.necitit) return { status: 200, corp: { ok: true, stare: 'necunoscut' } };
      // peste 2 numere înregistrate luna asta de pe același telefon → așteaptă adminul
      if (V.stare === 'ok') {
        const cheieS = `limite/nrschimb/${dev.slice(0, 40)}/${zi.slice(0, 7)}`;
        const sc = (await getJSON(urlBroadcast(env, cheieS + '.json')).catch(() => null)) || {};
        if (!sc[nr] && Object.keys(sc).length >= 2) V = { stare: 'astept', motiv: 'schimbari', peFoaie: V.peFoaie, schFoaie: V.schFoaie };
      }
    }
    if (V.stare === 'astept') {
      const vechi = ast || {};
      await _fbPut(env, `${AST}/${nr}/${dev}`, { la: vechi.la || acum, vazut: acum, motiv: V.motiv, dep: T.dep, baza: T.baza, sch: T.sch, plat: T.plat, inst: T.inst, v: T.v,
        ...(V.schFoaie && V.schFoaie.length ? { schFoaie: V.schFoaie.join('/') } : {}) }).catch(() => {});
      return { status: 200, corp: { ok: true, stare: 'asteptare', motiv: V.motiv, ...(V.schFoaie && V.schFoaie.length ? { schFoaie: V.schFoaie } : {}) } };
    }
    if (ast) await _fbPut(env, `${AST}/${nr}/${dev}`, null).catch(() => {});
    await _fbPut(env, `limite/nrschimb/${dev.slice(0, 40)}/${zi.slice(0, 7)}/${nr}`, 1).catch(() => {});
  }

  disp[dev] = nou1504 ? _astDispozitiv(T, acum, adresa) : (adresa ? { la: acum, ultima: acum, adresa } : { la: acum, ultima: acum });
  const r = await fetch(urlBroadcast(env, `proprietar/${nr}.json`), {
    method: 'PUT', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ locuri: Math.max(locuri, Object.keys(disp).length), disp })
  });
  if (!r.ok) return { status: 200, corp: { ok: true, stare: 'nesalvat' } };
  const curatat = await _curataNumarVechi(env, nrCurat(c.vechi), nr, dev);
  return { status: 200, corp: { ok: true, stare: 'revendicat', locuri, ocupate: Object.keys(disp).length, ...(curatat ? { curatat } : {}) } };
}
// ══════════════════════════════════════════════════════════════
// [15.05] NOTIFICĂRILE ȘI STATISTICA PRIN WORKER
// Până acum telefonul scria singur în /push și /stats, deci regulile Firebase le lăsau deschise
// pentru oricine: turele, abonamentele și setările oricui se puteau citi, șterge sau înlocui.
// Acum scrie doar worker-ul, după ce verifică telefonul (înregistrat pe număr; nu „în așteptare”).
// ══════════════════════════════════════════════════════════════
const _ORA_RE = /^\d{2}:\d{2}$/, _DATA_RE = /^\d{4}-\d{2}-\d{2}$/;
const _pt = (x, n) => String(x == null ? '' : x).replace(/[\u0000-\u001f<>]/g, ' ').slice(0, n);
function _subCurat(x) {
  if (!x || typeof x !== 'object' || typeof x.endpoint !== 'string' || !/^https:\/\/[^\s]{8,700}$/.test(x.endpoint)) return null;
  const k = x.keys || {};
  if (typeof k.p256dh !== 'string' || typeof k.auth !== 'string' || k.p256dh.length > 200 || k.auth.length > 60) return null;
  return { endpoint: x.endpoint, keys: { p256dh: k.p256dh, auth: k.auth } };
}
function _tureCurate(a) {
  if (!Array.isArray(a)) return [];
  return a.slice(0, 60).filter(t => t && _DATA_RE.test(t.data) && _ORA_RE.test(t.start)).map(t => ({
    data: t.data, start: t.start, end: _ORA_RE.test(t.end) ? t.end : '', text: _pt(t.text, 80),
    minBefore: Math.max(0, Math.min(1440, Number(t.minBefore) || 0)),
    mins: (Array.isArray(t.mins) ? t.mins : []).map(Number).filter(m => m > 0 && m <= 1440).slice(0, 6) }));
}
function _zileCurate(a) {
  if (!Array.isArray(a)) return [];
  return a.slice(0, 60).filter(z => z && _DATA_RE.test(z.data)).map(z => ({ data: z.data, txt: _pt(z.txt, 140), lucrata: !!z.lucrata }));
}
async function _citesteCerereTel(request) {
  if (request.method !== 'POST') return { e: { status: 405, corp: { ok: false, eroare: 'Doar POST' } } };
  let c; try { c = await request.json(); } catch (e) { return { e: { status: 400, corp: { ok: false, eroare: 'JSON invalid' } } }; }
  const nr = nrCurat(c && c.nr), dev = String((c && c.dev) || '').replace(/[^a-zA-Z0-9-]/g, '').slice(0, 64);
  if (!nr || !dev) return { e: { status: 400, corp: { ok: false, eroare: 'Lipsește numărul sau telefonul' } } };
  return { c, nr, dev };
}
async function pushTelefon(request, env) {
  const { e, c, nr, dev } = await _citesteCerereTel(request); if (e) return e;
  const op = String(c.op || '');
  const nu = { status: 403, corp: { ok: false, eroare: 'Telefonul nu e înregistrat pe numărul ăsta.' } };
  // oprirea: un telefon își poate scoate oricând propriul abonament (doar al lui)
  if (op === 'off') {
    await fetch(urlBroadcast(env, `push/${nr}/subs/${dev}.json`), { method: 'DELETE' }).catch(() => {});
    if (await _dispInregistrat(env, nr, dev)) {
      await fetch(urlBroadcast(env, `push/${nr}/sub.json`), { method: 'DELETE' }).catch(() => {});
      const ram = await getJSON(_urlShallow(env, `push/${nr}/subs.json`)).catch(() => ({}));
      if (!ram || !Object.keys(ram).length) await fetch(urlBroadcast(env, `push/${nr}.json`), { method: 'DELETE' }).catch(() => {});
    }
    return { status: 200, corp: { ok: true } };
  }
  if (!(await _dispInregistrat(env, nr, dev))) return nu;
  if (op === 'sync') {
    const d = (c.date && typeof c.date === 'object') ? c.date : {};
    const sub = _subCurat(c.sub);
    if (c.sub && !sub) return { status: 400, corp: { ok: false, eroare: 'Abonament greșit' } };
    let pushDin = Number(await getJSON(urlBroadcast(env, `push/${nr}/pushDin.json`)).catch(() => 0)) || 0;
    if (!pushDin) pushDin = Math.min(Date.now(), Number(d.pushDin) || Date.now());   // se scrie o singură dată, la prima activare
    const p = { pushDin, ture: _tureCurate(d.ture), zile: _zileCurate(d.zile), depot: DEPOURI.includes(d.depot) ? d.depot : '',
      notifSeara: !!d.notifSeara, alerteTura: d.alerteTura !== false, oraSeara: Math.max(0, Math.min(1439, Number(d.oraSeara) || 1200)),
      chatMute: !!d.chatMute, chatSeen: Math.min(Date.now() + 60000, Number(d.chatSeen) || 0), tz: 'Europe/Bucharest', updat: new Date().toISOString() };
    const r = await fetch(urlBroadcast(env, `push/${nr}.json`), { method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(p) });
    if (!r.ok) return { status: 502, corp: { ok: false, eroare: 'cloud ' + r.status } };
    if (sub) {
      const r2 = await fetch(urlBroadcast(env, `push/${nr}/subs/${dev}.json`), { method: 'PUT', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ sub, nume: _pt(c.nume || 'telefon', 30), updat: Date.now() }) });
      if (!r2.ok) return { status: 502, corp: { ok: false, eroare: 'abonament ' + r2.status } };
      await fetch(urlBroadcast(env, `push/${nr}/sub.json`), { method: 'DELETE' }).catch(() => {});
    }
    return { status: 200, corp: { ok: true, pushDin } };
  }
  if (op === 'sub') {   // service worker-ul, când telefonul schimbă singur abonamentul (aplicația închisă)
    const sub = _subCurat(c.sub); if (!sub) return { status: 400, corp: { ok: false, eroare: 'Abonament greșit' } };
    await _fbPut(env, `push/${nr}/subs/${dev}`, { sub, nume: 'telefon', updat: Date.now() });
    return { status: 200, corp: { ok: true } };
  }
  if (op === 'subExista') {
    const v = await getJSON(urlBroadcast(env, `push/${nr}/subs/${dev}.json`)).catch(() => undefined);
    return { status: 200, corp: { ok: v !== undefined, exista: !!v } };
  }
  if (op === 'chatSeen') { await _fbPut(env, `push/${nr}/chatSeen`, Math.min(Date.now() + 60000, Number(c.t) || 0)); return { status: 200, corp: { ok: true } }; }
  if (op === 'chatMute') { await _fbPut(env, `push/${nr}/chatMute`, !!c.v); return { status: 200, corp: { ok: true } }; }
  if (op === 'propunere') {
    const pp = await getJSON(urlBroadcast(env, `push/${nr}/propunere.json`)).catch(() => null);
    return { status: 200, corp: { ok: true, propunere: pp ? { nou: pp.nou, scor: pp.scor || '', raspuns: pp.raspuns || '', la: pp.la || 0 } : null } };
  }
  if (op === 'propunereRaspuns') {
    const pp = await getJSON(urlBroadcast(env, `push/${nr}/propunere.json`)).catch(() => null);
    if (!pp) return { status: 404, corp: { ok: false, eroare: 'Nu mai e nicio propunere.' } };
    await fetch(urlBroadcast(env, `push/${nr}/propunere.json`), { method: 'PATCH', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ raspuns: c.da ? 'da' : 'nu', raspunsLa: Date.now() }) });
    return { status: 200, corp: { ok: true } };
  }
  return { status: 400, corp: { ok: false, eroare: 'Operație necunoscută' } };
}
async function statTelefon(request, env) {
  const { e, c, nr, dev } = await _citesteCerereTel(request); if (e) return e;
  if (!(await _dispInregistrat(env, nr, dev))) return { status: 403, corp: { ok: false, eroare: 'Telefonul nu e înregistrat pe numărul ăsta.' } };
  if (c.doarBaza) {
    await _fbPut(env, `stats/${nr}/baza`, (typeof c.baza === 'string' && BAZA_RE.test(c.baza)) ? c.baza : null);
    return { status: 200, corp: { ok: true } };
  }
  const r0 = (c.rand && typeof c.rand === 'object') ? c.rand : {};
  const rand = { instalat: !!r0.instalat, platforma: _pt(r0.platforma, 12), depot: DEPOURI.includes(r0.depot) ? r0.depot : '', versiune: _pt(r0.versiune, 10),
    push: !!r0.push, ultimaVizita: _DATA_RE.test(r0.ultimaVizita) ? r0.ultimaVizita : acumRo().data };
  const corp = Object.assign({}, rand, { dev });
  if ('baza' in c) corp.baza = (typeof c.baza === 'string' && BAZA_RE.test(c.baza)) ? c.baza : null;
  corp.sch = (Number(c.sch) === 1 || Number(c.sch) === 2) ? Number(c.sch) : null;
  corp['disp/' + dev] = Object.assign({}, rand, { ts: Date.now() });
  const r = await fetch(urlBroadcast(env, `stats/${nr}.json`), { method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(corp) });
  return r.ok ? { status: 200, corp: { ok: true } } : { status: 502, corp: { ok: false, eroare: 'Firebase ' + r.status } };
}
// [15.06] cel mult 120 de cereri pe minut de pe aceeași conexiune (în memoria worker-ului, fără scrieri în Firebase)
const _blocLimM = new Map();
function _blocLim(k) {
  const m = Math.floor(Date.now() / 60000), x = _blocLimM.get(k);
  if (!x || x.m !== m) { if (_blocLimM.size > 5000) _blocLimM.clear(); _blocLimM.set(k, { m, n: 1 }); return false; }
  return ++x.n > 120;
}
async function blocatStare(request, env) {
  if (request.method !== 'POST') return { status: 405, corp: { ok: false } };
  let c; try { c = await request.json(); } catch (e) { return { status: 400, corp: { ok: false } }; }
  const nr = nrCurat(c && c.nr); if (!nr) return { status: 400, corp: { ok: false } };
  // [15.06] limita stă în memoria worker-ului, nu în Firebase: o cerere = o singură citire în baza de date
  if (_blocLim(_ipCheie(request))) return { status: 429, corp: { ok: false } };
  // [15.15] și mutarea făcută de admin (depoul / autobaza de pe foaie), dacă există
  const [b, m] = await Promise.all([getJSON(urlBroadcast(env, `blocati/${nr}.json`)).catch(() => undefined), getJSON(urlBroadcast(env, `mutaNr/${nr}.json`)).catch(() => null)]);
  if (b === undefined) return { status: 503, corp: { ok: false } };
  let muta = null;
  if (m && m.dep && m.id) {
    if (Date.now() - (Number(m.la) || 0) > 30 * 864e5) await _fbPut(env, `mutaNr/${nr}`, null).catch(() => {});
    else muta = { dep: m.dep, baza: m.baza || '', id: m.id };
  }
  return { status: 200, corp: { ok: true, b: b || null, ...(muta ? { muta } : {}) } };
}
// ══════════════════════════════════════════════════════════════
// [16.12] 🪪 VERIFICAREA CU LEGITIMAȚIA
//   config/legitimatie   { stare: 'oprit' | 'test', testeri: { nr: 1 } }   (adminul o schimbă din panou)
//   legitAsteapta/<nr>   { la, dev, poza (base64 JPEG), citit: { numere, card } }   poza ștearsă la decizie
//   legitRefuz/<nr>      { la, motiv: 'alta' | 'nu' }   (colegul vede „trimite altă poză”)
//   adminJetoane/_verif/<nr>   bifa „✅ Verificat” (aceeași ca în 16.10), cu de: 'automat' sau numele adminului
// Citirea legitimației se face pe telefon (poza nu pleacă nicăieri pentru citire). La „automat” serverul
// primește doar rezultatul; poza ajunge aici numai când omul o trimite la admin, și se șterge la decizie.
// ══════════════════════════════════════════════════════════════
const LEGIT_CFG = 'config/legitimatie', LEGIT_AST = 'legitAsteapta', LEGIT_REF = 'legitRefuz';
// [16.29] setările se țin 30 s în memoria worker-ului: cu verificarea pornită pentru toți, fiecare deschidere a aplicației le cerea din Firebase
let _legitCfgMem = null, _legitCfgLa = 0;
async function _legitCfg(env) {
  if (_legitCfgMem && Date.now() - _legitCfgLa < 30000) return JSON.parse(JSON.stringify(_legitCfgMem));
  const cfg = await getJSON(urlBroadcast(env, `${LEGIT_CFG}.json`)).catch(() => undefined);
  if (cfg === undefined) return { stare: 'oprit', testeri: {} };   // citirea n-a mers: nu ținem minte nimic
  _legitCfgMem = cfg || { stare: 'oprit', testeri: {} }; _legitCfgLa = Date.now();
  return JSON.parse(JSON.stringify(_legitCfgMem));
}
// [16.18] numele de pe legitimație: doar litere, spații, cratimă; „NABOLEANU MIHAI” → „Naboleanu Mihai”
function _legitNumeCurat(x) { return String(x || '').replace(/[^A-Za-zĂÂÎȘȚăâîșțŞşŢţ \-]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 60); }
function _legitNumeFrumos(x) { return _legitNumeCurat(x).toLowerCase().replace(/(^|[ \-])(\S)/g, (m, a, b) => a + b.toUpperCase()); }
// pune numele confirmat la bifa de verificat și, dacă agenda n-are nume, și în agendă
// [16.24] numele citit de aplicație (pe care s-ar putea ca omul să nu-l confirme): doar dacă arată a nume și prenume
const _legitNumeBun = x => { const w = _legitNumeCurat(x).split(/[ \-]+/).filter(t => t.length >= 2); return w.length >= 2 && w.join('').length >= 6; };
async function _legitPuneNume(env, nr, nume, citit, de) {
  const n = _legitNumeFrumos(nume); if (n.length < 3) return null;
  const vechi = de === 'citit' ? null : await getJSON(urlBroadcast(env, `${VERIF}/${nr}/numeCard.json`)).catch(() => null);   // [16.62] numele de dinainte (poate citit greșit)
  await _fbPatch(env, `${VERIF}/${nr}`, { numeCard: n, numeCitit: _legitNumeCurat(citit).slice(0, 60), numeDe: String(de || '').slice(0, 40), numeLa: Date.now() });
  if (de === 'citit') return n;   // [16.24] citit de aplicație, neconfirmat: nu intră în agendă
  const ag = await getJSON(urlBroadcast(env, `agenda/${nr}/nume.json`)).catch(() => null);
  // [16.62] agenda se schimbă și când avea chiar numele greșit de pe legitimație; un nume scris altfel de admin rămâne
  const _fn = t => String(t || '').toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '').replace(/[^a-z]/g, '');
  if (!ag || (vechi && _fn(ag) === _fn(vechi))) await _fbPatch(env, `agenda/${nr}`, { nume: n });
  return n;
}
// [16.30] termenul: de la data asta (ora României), cine are verificarea pornită și nu e verificat nu mai poate folosi aplicația
const LEGIT_VER_MIN = '16.30';
function _legitObligatoriu(cfg) { return !!(cfg && cfg.termen && /^\d{4}-\d{2}-\d{2}$/.test(cfg.termen) && acumRo().data >= cfg.termen); }
const _verMai = (a, b) => { const x = String(a).split('.').map(Number), y = String(b).split('.').map(Number); return (x[0] - y[0]) || ((x[1] || 0) - (y[1] || 0)); };
function _legitPentru(cfg, nr) { return cfg && (cfg.stare === 'toti' || (cfg.stare === 'test' && cfg.testeri && cfg.testeri[nr])); }
// [16.38] 👋 ZILE DE GRAȚIE PENTRU CEI NOI: cine intră prima dată în aplicație (numărul lui, nu telefonul) are câteva zile
// să-și verifice legitimația, chiar dacă termenul general a trecut. Ziua primei intrări se ține minte o dată pentru totdeauna
// (adminJetoane/_legitPrima/<nr>), ca schimbatul telefonului să nu dea zile din nou.
const LEGIT_PRIMA = 'adminJetoane/_legitPrima';
function _legitZileNoi(cfg) { const z = cfg && cfg.zileNoi !== undefined ? Number(cfg.zileNoi) : 3; return Number.isFinite(z) ? Math.max(0, Math.min(14, Math.round(z))) : 3; }   // nesetat = 3 zile
const _dataRoDin = ts => new Intl.DateTimeFormat('sv-SE', { timeZone: 'Europe/Bucharest', year: 'numeric', month: '2-digit', day: '2-digit' }).format(new Date(ts));
const _dataPlusZile = (d, z) => { const [a, l, n] = d.split('-').map(Number); return new Date(Date.UTC(a, l - 1, n) + z * 864e5).toISOString().slice(0, 10); };
async function _legitTermenPers(env, cfg, nr) {
  const t = cfg && cfg.termen && /^\d{4}-\d{2}-\d{2}$/.test(cfg.termen) ? cfg.termen : null;
  const z = _legitZileNoi(cfg);
  if (!t || !z) return { termen: t, nou: false };
  let prima = Number(await getJSON(urlBroadcast(env, `${LEGIT_PRIMA}/${nr}.json`)).catch(() => 0)) || 0;
  if (!prima) {   // prima dată: cel mai vechi telefon de pe număr
    const { disp } = _normalizeaza(await getJSON(urlBroadcast(env, `proprietar/${nr}.json`)).catch(() => null));
    const la = Object.values(disp).map(d => Number(d && (d.la || d.ultima)) || 0).filter(x => x > 0);
    prima = la.length ? Math.min(...la) : Date.now();
    await _fbPut(env, `${LEGIT_PRIMA}/${nr}`, prima).catch(() => {});
  }
  const t2 = _dataPlusZile(_dataRoDin(prima), z);
  return t2 > t ? { termen: t2, nou: true, zile: z } : { termen: t, nou: false };
}
// ══════════════════════════════════════════════════════════════
// [21.6] ❗ CEI NEVERIFICAȚI: după termen + câteva zile (cfg.scoateDupa: 5 / 10 / 15), adminul îi poate scoate pe toți odată.
// Programul lor se mai ține 30 de zile; cine se întoarce și își verifică legitimația îl găsește la loc.
//   adminJetoane/_scosi/<nr>     { la }   cine a fost scos și când (mic: adminJetoane se citește des)
//   backupIstoric/_scosi/<nr>    { la, backup, agenda, obs }   copia (nod închis; niciun număr de serviciu nu se cheamă „_scosi”)
// Nimic nu se șterge singur înainte: adminul apasă, iar serverul verifică din nou fiecare număr.
// ══════════════════════════════════════════════════════════════
const SCOSI = 'adminJetoane/_scosi', SCOSI_D = 'backupIstoric/_scosi', SCOSI_ZILE = 30;
const _legitScoateDupa = cfg => { const z = Number(cfg && cfg.scoateDupa); return [5, 10, 15].includes(z) ? z : 5; };
// Cine nu e verificat și cine poate fi scos azi. Orice citire esențială care nu merge aruncă eroare: atunci nu se scoate nimeni.
async function _legitNever(env, eu) {
  const ia = c => getJSON(urlBroadcast(env, c + '.json')), chei = c => getJSON(_urlShallow(env, c + '.json')).then(x => Object.keys(x || {}));
  const [cfg, V, ast, leg, pr, prima, adm1, adm2, bl, kSt, kPu, kBk] = await Promise.all([ia(LEGIT_CFG), ia(VERIF), chei(LEGIT_AST), chei(DISP_LEG), ia('proprietar'), ia(LEGIT_PRIMA),
    ia('config/adminNotif'), chei(ADM2_CALE), citesteBlocati(env), chei('stats'), chei('push'), chei('backup')]);
  const azi = acumRo().data, dupa = _legitScoateDupa(cfg), z = _legitZileNoi(cfg);
  const t = cfg && cfg.stare === 'toti' && /^\d{4}-\d{2}-\d{2}$/.test(String(cfg.termen || '')) ? String(cfg.termen) : null;
  const vf = Object.keys(V || {}).filter(n => V[n] && V[n].la);
  if (!vf.length && t) throw new Error('lista verificaților e goală');   // o citire goală n-are voie să-i facă pe toți „neverificați”
  const adminii = new Set([...Object.keys(adm1 || {}).filter(n => adm1[n]), ...adm2, nrCurat(eu)].filter(Boolean)), verif = new Set(vf), laAdmin = new Set(ast);
  const toti = [...new Set([...Object.keys(pr || {}), ...kSt, ...kPu, ...kBk])].filter(n => nrSauCheie(n) === n);
  // poza trimisă de pe un dispozitiv nou, încă nevăzută de admin
  await Promise.all(leg.filter(n => !verif.has(n)).map(async n => {
    const devs = await chei(`${DISP_LEG}/${n}`).catch(() => null);
    if (!devs) { laAdmin.add(n); return; }
    for (const d of devs) if (await ia(`${DISP_LEG}/${n}/${d}/la`).catch(() => 1) && !(await ia(`${DISP_LEG}/${n}/${d}/auto`).catch(() => null))) { laAdmin.add(n); return; }
  }));
  const nev = {};
  for (const n of toti) {
    if (verif.has(n) || laAdmin.has(n) || adminii.has(n)) continue;
    const P = (pr || {})[n], D = P && P.dev && !P.la ? [{}] : Object.values(_normalizeaza(P).disp || {});   // înregistrare veche, fără dată: nu e „nou”
    const intrari = D.map(d => Number(d && (d.la || d.ultima)) || 0).filter(x => x > 0);
    const p = Number((prima || {})[n]) || (intrari.length ? Math.min(...intrari) : 0);   // la fel ca _legitTermenPers
    const t2 = t && z && p ? _dataPlusZile(_dataRoDin(p), z) : null, lui = t2 && t2 > t ? t2 : t;
    nev[n] = { nou: !!(lui && lui > t && azi < lui), elig: !!(lui && azi >= _dataPlusZile(lui, dupa)), tel: D.length,
      ult: Math.max(0, ...D.map(d => Number(d && (d.ultima || d.la)) || 0)), p, blocat: !!(bl && bl[n]) };
  }
  return { cfg, pornit: !!t, azi, dupa, deLa: t ? _dataPlusZile(t, dupa) : null, nev, toti: toti.length };
}
// Un singur coleg scos: copia lui și ștergerea merg în ACEEAȘI scriere (ori amândouă, ori niciuna).
async function _scoateNeverificat(env, nr, x, eraScos, col) {
  const ia = c => getJSON(urlBroadcast(env, c + '.json'));
  const [bk, ag, obs, ist, cn, prima, vechi, v, la1] = await Promise.all([ia(`backup/${nr}`), ia(`agenda/${nr}`), ia(`${OBS}/${nr}`), ia(`istNr/${nr}`), ia(`${CHATN}/${nr}`), ia(`${LEGIT_PRIMA}/${nr}`), eraScos ? ia(`${SCOSI_D}/${nr}`) : null, ia(`${VERIF}/${nr}/la`), ia(`${LEGIT_AST}/${nr}/la`)]);
  if (v || la1) throw new Error('tocmai a trimis legitimația');
  const la = Date.now(), backup = _bkUneste(bk, vechi && vechi.backup), agenda = ag || (vechi && vechi.agenda) || null, ob = obs || (vechi && vechi.obs) || null;
  const m = { [`${SCOSI_D}/${nr}`]: { la, ...(backup ? { backup } : {}), ...(agenda ? { agenda } : {}), ...(ob ? { obs: ob } : {}) }, [`${SCOSI}/${nr}`]: { la } };
  if (!prima) m[`${LEGIT_PRIMA}/${nr}`] = x.p || la - 40 * 864e5;   // dacă revine, nu primește din nou „zile pentru cei noi”
  // „blocati” și „telBlocNr” NU se ating: cine e blocat de admin rămâne blocat
  for (const c of [...CAI_NR, CONV, CONVF, 'acces', 'agenda', 'istNr', 'istTel', 'mutaNr', AST, NRA, 'scosi', 'mutaDep', CHATN, OBS, LEGIT_REF, DISP_LEG, STERSE, 'limite/autoadd']) m[`${c}/${nr}`] = null;
  if (cn && cn.uid) m[`${CHATU}/${cn.uid}`] = null;
  for (const k of Object.keys(ist || {}).slice(0, 40)) {
    if (!/^[a-zA-Z0-9_-]{4,40}$/.test(k)) continue;
    if (k[0] === 'd') { m[`istDev/${k.slice(1)}/${nr}`] = null; m[`alerteNr/${k}/numere/${nr}`] = null; } else m[`istAmp/${k}/${nr}`] = null;
  }
  for (const [c, d] of Object.entries(col)) for (const [id, y] of Object.entries(d || {})) if (y && String(y.nr) === nr) {
    m[`${c}/${id}`] = null; if (c === 'trimiteri') m[`trimiteriFisiere/${id}`] = null; if (c === 'raportOre') m[`raportOrePoza/${id}`] = null;
  }
  await _fbPatch(env, '', m);   // copia e prima în listă; sub 300 de căi = o singură cerere
}
// Două programe ale aceluiași om, zi cu zi: ziua scrisă de el bate ziua pusă din foaie, apoi cea mai nouă
function _bkUneste(a, b) {
  if (!b || !b.data) return a || b || null;
  if (!a || !a.data) return b;
  const data = Object.assign({}, b.data, a.data), sterse = Object.assign({}, b.sterse, a.sterse), cand = z => (z && typeof z === 'object' && Number(z._m)) || 0;
  for (const k of Object.keys(b.data)) {
    if (!k.startsWith('p2026_') || a.data[k] == null) continue;
    const A = _bkZile(a.data[k]), B = _bkZile(b.data[k]); if (!B) continue; if (!A) { data[k] = b.data[k]; continue; }
    const o = Object.assign({}, B, A);
    for (const zi of Object.keys(B)) if (zi in A) { const x = _ziAuto(A[zi]), y = _ziAuto(B[zi]); if (x !== y ? x : cand(B[zi]) > cand(A[zi])) o[zi] = B[zi]; }
    data[k] = JSON.stringify(o);
  }
  const r = Object.assign({}, b, a, { data }, Array.isArray(a.depots) || Array.isArray(b.depots) ? { depots: [...new Set([...(a.depots || []), ...(b.depots || [])])] } : {});
  if (Object.keys(sterse).length) { r.sterse = sterse; _bkAplicaSterse(r.data, sterse); }
  _bkRecalc(r); return r;
}
// Colegul scos s-a întors și și-a verificat legitimația: programul lui vine la loc. Întoarce momentul (0 = n-avea nimic păstrat).
async function _scosReadu(env, nr) {
  const ia = c => getJSON(urlBroadcast(env, c + '.json')), c = await ia(`${SCOSI_D}/${nr}`);
  if (!c || !c.la || Date.now() - Number(c.la) > SCOSI_ZILE * 864e5) return 0;
  if (c.backup) {
    let gata = false; const u = urlBroadcast(env, `backup/${nr}.json`);
    for (let i = 0; i < 3 && !gata; i++) {   // cu ETag: dacă telefonul salvează chiar acum, se reia peste ce a scris el
      const g = await fetch(u, { headers: { 'X-Firebase-ETag': 'true', 'Cache-Control': 'no-cache' } }); if (!g.ok) continue;
      const et = g.headers.get('ETag'), acum = await g.json();
      const w = await fetch(u, { method: 'PUT', headers: { 'Content-Type': 'application/json', ...(et ? { 'if-match': et } : {}) }, body: JSON.stringify(_bkUneste(acum, c.backup)) });
      gata = w.ok;
    }
    if (!gata) return 0;   // copia rămâne; adminul o poate aduce la o nouă verificare
  }
  const la = Date.now(), m = { [`${SCOSI_D}/${nr}`]: null, [`${SCOSI}/${nr}`]: null, [`${VERIF}/${nr}/readus`]: la };
  if (c.agenda && !(await ia(`agenda/${nr}`))) m[`agenda/${nr}`] = c.agenda;
  if (c.obs && !(await ia(`${OBS}/${nr}`))) m[`${OBS}/${nr}`] = c.obs;
  await _fbPatch(env, '', m);
  return la;
}
// O dată pe zi: copiile mai vechi de 30 de zile se șterg de tot.
async function _curataScosi(env, log) {
  try {
    const azi = _aziRo(); if ((await getJSON(urlBroadcast(env, 'config/scosiCurat.json'))) === azi) return;
    const L = await getJSON(urlBroadcast(env, `${SCOSI}.json`)) || {}, m = {};
    const vechi = Object.keys(L).filter(n => Date.now() - (Number(L[n] && L[n].la) || 0) > SCOSI_ZILE * 864e5);
    for (const n of vechi) { m[`${SCOSI_D}/${n}`] = null; m[`${SCOSI}/${n}`] = null; }
    await _fbPatch(env, '', m); await _fbPut(env, 'config/scosiCurat', azi);
    if (vechi.length) log(`Neverificați scoși acum peste ${SCOSI_ZILE} de zile: ${vechi.length} copii șterse`);
  } catch (e) { log('Copiile celor scoși: ' + e.message); }
}
// [22.2] numărul e pe ecranul de blocare (termenul a trecut, neverificat, fără poză la admin)? Atunci își vede conversația cu adminul și îi poate scrie,
// chiar dacă adminul nu i-a scris încă. Conversația deschisă întreabă la 4 secunde: răspunsul „da” se ține minte un minut.
const _legitBlocMem = new Map();
async function _legitEBlocat(env, nr) {
  const m = _legitBlocMem.get(nr); if (m && Date.now() - m < 60000) return true;
  const cfg = await _legitCfg(env); if (!_legitPentru(cfg, nr) || !cfg.termen) return false;
  const ia = c => getJSON(urlBroadcast(env, `${c}/${nr}/la.json`)), [v, ast] = await Promise.all([ia(VERIF), ia(LEGIT_AST)]);
  if (v || ast) return false;
  const { termen } = await _legitTermenPers(env, cfg, nr);
  if (!termen || acumRo().data < termen) return false;
  if (_legitBlocMem.size > 500) _legitBlocMem.clear();
  _legitBlocMem.set(nr, Date.now()); return true;
}
async function legitimatieTel(request, env) {
  const { e, c, nr, dev } = await _citesteCerereTel(request); if (e) return e;
  if (!(await _dispInregistrat(env, nr, dev))) return { status: 403, corp: { ok: false, eroare: 'Telefonul nu e înregistrat pe numărul ăsta.' } };
  const op = String(c.op || 'stare');
  const [cfg, v, ast, ref] = await Promise.all([_legitCfg(env), getJSON(urlBroadcast(env, `${VERIF}/${nr}.json`)).catch(() => null),
    getJSON(urlBroadcast(env, `${LEGIT_AST}/${nr}/la.json`)).catch(() => null), getJSON(urlBroadcast(env, `${LEGIT_REF}/${nr}.json`)).catch(() => null)]);
  // [16.38] termenul LUI: cel general sau, dacă e nou în aplicație, ziua primei intrări + zilele de grație
  const TP = _legitPentru(cfg, nr) && !(v && v.la) && cfg.termen ? await _legitTermenPers(env, cfg, nr).catch(() => ({ termen: cfg.termen, nou: false })) : { termen: (cfg && cfg.termen) || null, nou: false };
  const stare = () => ({ ok: true, activ: !!_legitPentru(cfg, nr), verificat: !!(v && v.la), asteapta: !!ast, refuz: ref && ref.motiv ? ref.motiv : null, ...(ref && ref.mesaj ? { refuzMesaj: String(ref.mesaj) } : {}),   // [16.60]
    termen: TP.termen || null, obligatoriu: !!_legitPentru(cfg, nr) && !!TP.termen && acumRo().data >= TP.termen,   // [16.30]
    ...(TP.termen && cfg && cfg.stare === 'toti' ? { scoateDin: _dataPlusZile(TP.termen, _legitScoateDupa(cfg)) } : {}),   // [21.7] din ce zi poate fi scos din aplicație (scrie pe ecranul de blocare)
    ...(TP.nou ? { nou: true, zileNoi: TP.zile } : {}), ...(v && v.readus ? { readus: Number(v.readus) } : {}) });   // [21.6] readus = programul păstrat a fost pus la loc
  if (op === 'stare') return { status: 200, corp: stare() };
  if (op === 'nume') {   // [16.18] colegul confirmă numele citit de pe legitimație
    if (!(v && v.la)) return { status: 403, corp: { ok: false, eroare: 'Întâi verifică legitimația.' } };
    const n = await _legitPuneNume(env, nr, c.nume, c.citit, 'el');
    return n ? { status: 200, corp: { ...stare(), nume: n } } : { status: 400, corp: { ok: false, eroare: 'Scrie numele ca pe legitimație.' } };
  }
  if (!_legitPentru(cfg, nr)) return { status: 403, corp: { ok: false, eroare: 'Verificarea nu e pornită pentru tine.' } };
  if (v && v.la) return { status: 200, corp: stare() };
  if (!(await _limitaZi(env, 'legit', nr, 12))) return { status: 429, corp: { ok: false, eroare: 'Prea multe încercări azi. Încearcă mâine.' } };
  const citit = { numere: (Array.isArray(c.numere) ? c.numere : []).map(x => String(x).replace(/\D/g, '').slice(0, 8)).filter(Boolean).slice(0, 12), card: c.card === true, nume: _legitNumeCurat(c.numeCitit), ...(op === 'trimite' && c.fluturas === true ? { fluturas: true } : {}) };   // [22.2] fluturas = poza e a fluturașului · [16.18] + numele citit
  if (op === 'automat') {
    // telefonul a găsit numărul exact pe card (și textul „card de identitate” / STB)
    if (!citit.numere.includes(nr) || !citit.card) return { status: 400, corp: { ok: false, eroare: 'Citirea nu se potrivește.' } };
    await _fbPut(env, `${VERIF}/${nr}`, { la: Date.now(), de: 'automat', nota: 'citit automat de pe legitimație' });
    const readus = await _scosReadu(env, nr).catch(() => 0);   // [21.6]
    await Promise.all([_fbPut(env, `${LEGIT_AST}/${nr}`, null).catch(() => {}), _fbPut(env, `${LEGIT_REF}/${nr}`, null).catch(() => {})]);
    await _legitCurataNr(env, nr, dev).catch(() => 0);   // [16.31] celelalte telefoane de pe număr, neverificate, ies
    // [16.24] numele citit se salvează pe loc; dacă îl confirmă / corectează după, îl înlocuiește
    if (_legitNumeBun(citit.nume)) await _legitPuneNume(env, nr, citit.nume, citit.nume, 'citit').catch(() => {});
    return { status: 200, corp: { ...stare(), verificat: true, asteapta: false, refuz: null, ...(readus ? { readus } : {}) } };
  }
  if (op === 'trimite') {
    const p = String(c.poza || '');
    if (!/^[A-Za-z0-9+/]+={0,2}$/.test(p) || p.length < 2000) return { status: 400, corp: { ok: false, eroare: 'Poza lipsește sau e stricată.' } };
    if (p.length > 3000000) return { status: 413, corp: { ok: false, eroare: 'Poza e prea mare.' } };
    await _fbPut(env, `${LEGIT_AST}/${nr}`, { la: Date.now(), dev: dev.slice(0, 12), d: dev, poza: p, citit, plat: _pt(c.plat || '', 20) });
    await _fbPut(env, `${LEGIT_REF}/${nr}`, null).catch(() => {});
    // [16.32] adminul află pe loc
    await _anuntaAdminii(env, citit.fluturas ? '🧾 Fluturaș de verificat' : '🪪 Legitimație de verificat', `${nr} a trimis poza ${citit.fluturas ? 'fluturașului' : 'legitimației'}. Atinge ca s-o vezi.`, 'legit', './?deschide=legit').catch(() => 0);
    return { status: 200, corp: { ...stare(), asteapta: true, refuz: null } };
  }
  return { status: 400, corp: { ok: false, eroare: 'Operație necunoscută' } };
}
// ══════════════════════════════════════════════════════════════
// [16.20] DISPOZITIV NOU PE UN NUMĂR (telefon, tabletă, laptop) — doar dacă e chiar omul:
//   1. cod de 4 cifre de pe telefonul lui (10 minute, o singură folosire, 5 greșeli → anulat)
//   2. „cer aprobarea de pe telefonul meu” (Da / Nu pe telefonul lui)
//   3. legitimația pozată pe dispozitivul nou (numărul citit → intră; altfel poza ajunge la admin)
//   dispCod/<nr>           { h, exp, gres }  doar amprenta codului, nu codul
//   dispCereri/<nr>/<dev>  { la, plat, inst, amp, ip, raspuns }
//   legitDisp/<nr>/<dev>   { la, poza, citit, auto, numeVerif, plat, ... }  pentru admin
// Cel mult 4 dispozitive pe număr. Proprietarul primește notificare la fiecare dispozitiv nou.
// ══════════════════════════════════════════════════════════════
const DISP_COD = 'dispCod', DISP_CER = 'dispCereri', DISP_LEG = 'legitDisp', DISP_MAX = 4;
const _dispK = async dev => (await hashJeton('disp:' + dev)).slice(0, 12);
const _dispCodH = async (nr, cod) => (await hashJeton('cod:' + nr + ':' + cod)).slice(0, 32);
const _DISP_CUM = { cod: 'cu codul de 4 cifre', aprobat: 'aprobat de pe telefonul tău', legit: 'cu legitimația', legitAdmin: 'cu legitimația, aprobat de admin', reintrat: 'cu legitimația, după ce și-a șters datele' };
// numele de pe legitimație seamănă cu cel știut? (cel puțin un nume de 4+ litere, cu cel mult o literă greșită)
function _numeSeamana(a, b) {
  const t = x => _legitNumeCurat(x).normalize('NFD').replace(/[̀-ͯ]/g, '').toUpperCase().split(/[ \-]+/).filter(w => w.length >= 4);
  const dist = (x, y) => {
    if (Math.abs(x.length - y.length) > 1) return 9;
    const d = Array.from({ length: x.length + 1 }, (_, i) => [i]);
    for (let j = 1; j <= y.length; j++) d[0][j] = j;
    for (let i = 1; i <= x.length; i++) for (let j = 1; j <= y.length; j++) d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + (x[i - 1] === y[j - 1] ? 0 : 1));
    return d[x.length][y.length];
  };
  const A = t(a), B = t(b);
  return A.some(x => B.some(y => dist(x, y) <= 1));
}
// [21.9] numele știut, căutat printre TOATE cuvintele citite de pe card (telefonul alegea uneori rândul greșit, iar numele era citit bine
// pe altul). Mai strict decât sus, că sunt multe cuvinte: sub 6 litere doar exact, de la 6 litere cel mult o literă greșită
function _numeIntreCuvinte(nume, cuvinte) {
  const f = x => _legitNumeCurat(x).normalize('NFD').replace(/[\u0300-\u036f]/g, '').toUpperCase().split(/[ \-]+/).filter(w => w.length >= 4);
  const C = (Array.isArray(cuvinte) ? cuvinte : []).slice(0, 40).flatMap(x => f(String(x).slice(0, 24)));
  return f(nume).some(n => C.some(c => c === n || (n.length >= 6 && _numeSeamana(n, c))));
}
// [16.40] câte alte dispozitive mai sunt pe număr (după ce a intrat): omul află că telefonul vechi e încă acolo
async function _dispAlti(env, nr, dev) {
  const { disp } = _normalizeaza(await getJSON(urlBroadcast(env, `proprietar/${nr}.json`)).catch(() => null));
  return Object.keys(disp).filter(d => d !== dev).length;
}
async function _dispNouBlocat(env, nr, dev) {   // telefonul blocat / respins de admin, sau numărul blocat
  const [b, ast, bn] = await Promise.all([_dispBlocat(env, dev).catch(() => null), getJSON(urlBroadcast(env, `${AST}/${nr}/${dev}.json`)).catch(() => null),
    getJSON(urlBroadcast(env, `blocati/${nr}.json`)).catch(() => null)]);
  return !!(b || (ast && ast.respins) || bn);
}
// Adaugă dispozitivul pe număr. faraLoc: plin (4) → iese cel nefolosit de cel mai mult timp (telefonul pierdut).
async function _dispAdauga(env, nr, dev, T, adresa, cum, faraLoc, inlocuieste) {
  const { locuri, disp } = _normalizeaza(await getJSON(urlBroadcast(env, `proprietar/${nr}.json`)).catch(() => null));
  if (disp[dev]) return { ok: true, deja: true };
  let scos = '';
  if (inlocuieste && disp[inlocuieste]) { delete disp[inlocuieste]; scos = inlocuieste; }   // [16.22] același telefon, cu datele șterse
  if (Object.keys(disp).length >= DISP_MAX) {
    if (!faraLoc) return { ok: false, plin: true };
    const u = x => Number(x && x.ultima) || Number(x && x.la) || 0;
    scos = Object.entries(disp).sort((a, b) => u(a[1]) - u(b[1]))[0][0];
    delete disp[scos];
  }
  const acum = Date.now();
  disp[dev] = Object.assign(_astDispozitiv(T || {}, acum, adresa), { cum });
  const r = await fetch(urlBroadcast(env, `proprietar/${nr}.json`), { method: 'PUT', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ locuri: Math.max(Math.min(locuri, DISP_MAX), Object.keys(disp).length), disp }) });
  if (!r.ok) return { ok: false, eroare: 'Firebase ' + r.status };
  await Promise.all([_fbPut(env, `scosi/${nr}/${dev}`, null), _fbPut(env, `${AST}/${nr}/${dev}`, null), _fbPut(env, `${DISP_CER}/${nr}/${dev}`, null),
    scos ? _fbPut(env, `scosi/${nr}/${scos}`, acum) : null, scos ? _fbPut(env, `push/${nr}/subs/${scos}`, null) : null].map(p => p && p.catch(() => {})));
  const plat = (T && T.plat) || 'Un dispozitiv';
  await _istTelNoteaza(env, nr, { fa: 'disp', fel: cum, plat: (T && T.plat) || '' });
  await _rezScrie(env, { fel: 'ok', nr, cine: 'automat', ce: 'dispozitiv nou pe număr', citat: `${plat}, ${_DISP_CUM[cum] || cum}` }).catch(() => {});
  if (!(cum === 'reintrat' && !Object.keys(disp).some(d => d !== dev))) await _pushLa(env, nr, cum === 'reintrat' ? '🔁 Telefonul tău a reintrat pe număr' : '📱 Dispozitiv nou pe numărul tău', `${plat} a intrat pe numărul ${nr} (${_DISP_CUM[cum] || cum}). Nu ești tu? Scoate-l: ☁️ Programul meu → 📱 Dispozitivele mele.`, 'disp', './?disp=1');
  return { ok: true, scos: !!scos };
}
// [16.31] Numărul tocmai verificat cu legitimația: telefoanele de dinainte de pe el (neverificate) ies.
// Rămâne doar cel cu care s-a verificat; celelalte ale lui (tabletă, alt browser) le adaugă din nou cu codul.
async function _legitCurataNr(env, nr, pastrez, cine) {
  const { disp } = _normalizeaza(await getJSON(urlBroadcast(env, `proprietar/${nr}.json`)).catch(() => null));
  if (!pastrez || !disp[pastrez]) return 0;
  const scoase = Object.keys(disp).filter(d => d !== pastrez);
  if (!scoase.length) return 0;
  const r = await fetch(urlBroadcast(env, `proprietar/${nr}.json`), { method: 'PUT', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ locuri: 1, disp: { [pastrez]: disp[pastrez] } }) }).catch(() => null);
  if (!r || !r.ok) return 0;
  const acum = Date.now();
  await Promise.all(scoase.flatMap(d => [_fbPut(env, `scosi/${nr}/${d}`, acum), _fbPut(env, `push/${nr}/subs/${d}`, null)]).map(p => p.catch(() => {})));
  await _istTelNoteaza(env, nr, { fa: 'legitCurat', fel: String(scoase.length), cine: String(cine || 'automat').slice(0, 40) });
  await _rezScrie(env, { fel: 'ok', nr, cine: cine || 'automat', ce: `verificat cu legitimația: ${scoase.length === 1 ? 'celălalt telefon a fost scos' : scoase.length + ' telefoane scoase'} de pe număr` }).catch(() => {});
  return scoase.length;
}
// [16.31] telefonul care a trimis poza legitimației (în așteptare se ține și codul întreg; la cele vechi, doar începutul)
function _legitDevDin(disp, x) {
  if (!x) return '';
  if (x.d && disp[x.d]) return x.d;
  const p = String(x.dev || ''); if (p.length < 8) return '';
  const g = Object.keys(disp).filter(d => d.slice(0, 12) === p);
  return g.length === 1 ? g[0] : '';
}
async function _dispListaPentru(env, nr, dev) {
  const [{ locuri, disp }, cer, cod] = await Promise.all([
    getJSON(urlBroadcast(env, `proprietar/${nr}.json`)).catch(() => null).then(_normalizeaza),
    getJSON(urlBroadcast(env, `${DISP_CER}/${nr}.json`)).catch(() => null),
    getJSON(urlBroadcast(env, `${DISP_COD}/${nr}.json`)).catch(() => null)]);
  const acum = Date.now();
  const L = await Promise.all(Object.entries(disp).map(async ([d, x]) => ({ k: await _dispK(d), eu: d === dev, plat: String((x && x.plat) || ''), inst: !!(x && x.inst),
    la: Number(x && x.la) || 0, ultima: Number(x && x.ultima) || Number(x && x.la) || 0, cum: String((x && x.cum) || '') })));
  const C = [];
  for (const [d, x] of Object.entries(cer || {})) {
    // [16.29] și cele cu răspuns se șterg după 30 de minute (rămâneau pentru totdeauna, iar telefonul lui citea lista la fiecare deschidere)
    if (!x || acum - (Number(x.la) || 0) > 30 * 60000) { await _fbPut(env, `${DISP_CER}/${nr}/${d}`, null).catch(() => {}); continue; }
    if (x.raspuns) continue;
    if (x.cod) {   // [16.26] cerere de cod: se arată doar cât timp codul ăla e cel activ
      if (!(cod && cod.pt === d && Number(cod.exp) > acum)) continue;
      C.push({ k: await _dispK(d), la: Number(x.la) || 0, plat: String(x.plat || ''), inst: !!x.inst, cod: String(x.cod), exp: Number(cod.exp) });
      continue;
    }
    C.push({ k: await _dispK(d), la: Number(x.la) || 0, plat: String(x.plat || ''), inst: !!x.inst });
  }
  return { ok: true, max: DISP_MAX, locuri, disp: L.sort((a, b) => a.la - b.la), cereri: C,
    cod: cod && Number(cod.exp) > acum && !cod.pt ? { exp: Number(cod.exp) } : null, acum };   // [16.26] codul cerut de pe dispozitivul nou se vede la cereri
}
async function dispozitivTel(request, env) {
  const { e, c, nr, dev } = await _citesteCerereTel(request); if (e) return e;
  const op = String(c.op || ''), acum = Date.now();
  const R = (corp, status) => ({ status: status || 200, corp });
  // [16.21] dispozitivele noi (cod, aprobare, legitimație) merg doar unde e pornită verificarea cu legitimația
  if (['codNou', 'intraCod', 'cereAprobare', 'cereCod', 'legit'].includes(op) && !_legitPentru(await _legitCfg(env).catch(() => null), nr))
    return R({ ok: false, stare: 'oprit', eroare: 'Adăugarea de dispozitive nu e pornită încă pentru numărul ăsta.' });

  // ── de pe telefonul tău (cel înregistrat pe număr) ──
  if (['codNou', 'codAnuleaza', 'lista', 'scoate', 'raspunde', 'cereri'].includes(op)) {
    if (op === 'cereri') {   // verificarea de la deschiderea aplicației: o citire, dacă n-are nimic
      const ch = await getJSON(_urlShallow(env, `${DISP_CER}/${nr}.json`)).catch(() => null);
      if (!ch || !Object.keys(ch).length) return R({ ok: true, cereri: [] });
    }
    if (!(await _dispInregistrat(env, nr, dev))) return R({ ok: false, eroare: 'Telefonul nu e înregistrat pe numărul ăsta.' }, 403);
    if (op === 'codNou') {
      if (!(await _limitaZi(env, 'dispcod', nr, 12))) return R({ ok: false, eroare: 'Prea multe coduri azi. Încearcă mâine.' }, 429);
      const cod = String(crypto.getRandomValues(new Uint32Array(1))[0] % 10000).padStart(4, '0');
      const exp = acum + 10 * 60000;
      await _fbPut(env, `${DISP_COD}/${nr}`, { h: await _dispCodH(nr, cod), exp, gres: 0 });
      return R({ ok: true, cod, exp, acum });
    }
    if (op === 'codAnuleaza') { await _fbPut(env, `${DISP_COD}/${nr}`, null).catch(() => {}); return R(await _dispListaPentru(env, nr, dev)); }
    if (op === 'scoate') {
      const { disp } = _normalizeaza(await getJSON(urlBroadcast(env, `proprietar/${nr}.json`)).catch(() => null));
      let tinta = '';
      for (const d of Object.keys(disp)) if ((await _dispK(d)) === String(c.k || '')) tinta = d;
      if (!tinta) return R({ ok: false, eroare: 'Dispozitivul nu mai e pe număr.' }, 404);
      if (tinta === dev) return R({ ok: false, eroare: 'Ăsta e chiar telefonul pe care ești acum.' }, 400);
      delete disp[tinta];
      await fetch(urlBroadcast(env, `proprietar/${nr}.json`), { method: 'PUT', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ locuri: Math.max(1, Object.keys(disp).length), disp }) });   // locul rămas liber nu-l mai ia nimeni singur
      await Promise.all([_fbPut(env, `scosi/${nr}/${tinta}`, acum), _fbPut(env, `push/${nr}/subs/${tinta}`, null)].map(p => p.catch(() => {})));
      await _istTelNoteaza(env, nr, { fa: 'dispScos', plat: String((c.plat || '')).slice(0, 20) });
      return R(await _dispListaPentru(env, nr, dev));
    }
    if (op === 'raspunde') {
      const cer = await getJSON(urlBroadcast(env, `${DISP_CER}/${nr}.json`)).catch(() => null) || {};
      let tinta = '';
      for (const d of Object.keys(cer)) if ((await _dispK(d)) === String(c.k || '')) tinta = d;
      if (!tinta || !cer[tinta] || cer[tinta].raspuns) return R({ ok: false, eroare: 'Cererea nu mai e valabilă.' }, 404);
      if (c.da === true) {
        const x = cer[tinta];
        const a = await _dispAdauga(env, nr, tinta, { plat: x.plat || '', inst: !!x.inst, amp: x.amp || '', ip: x.ip || '' }, x.adresa || '', 'aprobat');
        if (!a.ok) return R({ ok: false, plin: !!a.plin, eroare: a.plin ? `Ai deja ${DISP_MAX} dispozitive. Scoate unul și apasă din nou „Da”.` : 'Nu s-a putut salva.' });
      } else {
        await _fbPut(env, `${DISP_CER}/${nr}/${tinta}`, { la: Number(cer[tinta].la) || acum, raspuns: 'nu' });
        if (cer[tinta].cod) {   // [16.26] „Nu sunt eu”: codul trimis pentru dispozitivul ăla se anulează
          const C = await getJSON(urlBroadcast(env, `${DISP_COD}/${nr}.json`)).catch(() => null);
          if (C && C.pt === tinta) await _fbPut(env, `${DISP_COD}/${nr}`, null).catch(() => {});
        }
      }
      return R(await _dispListaPentru(env, nr, dev));
    }
    return R(await _dispListaPentru(env, nr, dev));   // lista / cereri
  }

  // ── de pe dispozitivul nou ──
  if (await _dispInregistrat(env, nr, dev)) return R({ ok: true, stare: 'intrat', alti: await _dispAlti(env, nr, dev) });   // [16.40] + câte alte dispozitive are numărul
  if (await _dispNouBlocat(env, nr, dev)) return R({ ok: false, stare: 'blocat' });
  const T = _astCeTrimite(c, request), adresa = _adresaCerere(request);
  const plin = () => R({ ok: false, stare: 'plin', max: DISP_MAX });

  if (op === 'intraCod') {
    if (!(await _limitaZi(env, 'dispcodinc', dev.slice(0, 40), 15))) return R({ ok: false, stare: 'limita' }, 429);
    const cod = String(c.cod || '').replace(/\D/g, '');
    const C = await getJSON(urlBroadcast(env, `${DISP_COD}/${nr}.json`)).catch(() => null);
    if (!C || !C.h) return R({ ok: false, stare: 'fara' });
    const stergeCer = () => C.pt ? _fbPut(env, `${DISP_CER}/${nr}/${C.pt}`, null).catch(() => {}) : null;   // [16.26]
    if (acum > Number(C.exp)) { await _fbPut(env, `${DISP_COD}/${nr}`, null).catch(() => {}); await stergeCer(); return R({ ok: false, stare: 'expirat' }); }
    // [16.39] 5 încercări pe cod, și când vin multe deodată: fiecare încercare își ia întâi un loc la rând în Firebase
    // (POST → cheie nouă, în ordinea sosirii); doar primele 5 de la rând se verifică. Înainte, încercările trimise
    // în același timp citeau toate „0 greșeli” și treceau toate, deci codul de 4 cifre se putea ghici.
    const inc = await fetch(urlBroadcast(env, `${DISP_COD}/${nr}/inc.json`), { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(acum) })
      .then(r => r.ok ? r.json() : null).catch(() => null);
    if (!inc || !inc.name) return R({ ok: false, eroare: 'Nu s-a putut verifica acum. Încearcă din nou.' }, 502);
    const rand = Object.keys(await getJSON(_urlShallow(env, `${DISP_COD}/${nr}/inc.json`)).catch(() => null) || {}).sort();
    const loc = rand.indexOf(inc.name);
    if (loc < 0 || loc >= 5) { await _fbPut(env, `${DISP_COD}/${nr}`, null).catch(() => {}); await stergeCer(); return R({ ok: false, stare: 'anulat' }); }
    if (cod.length !== 4 || (await _dispCodH(nr, cod)) !== C.h) {
      if (loc >= 4) { await _fbPut(env, `${DISP_COD}/${nr}`, null).catch(() => {}); await stergeCer(); return R({ ok: false, stare: 'anulat' }); }
      return R({ ok: false, stare: 'gresit', raman: 4 - loc });
    }
    await _fbPut(env, `${DISP_COD}/${nr}`, null);
    const a = await _dispAdauga(env, nr, dev, T, adresa, 'cod');
    return a.ok ? R({ ok: true, stare: 'intrat' }) : (a.plin ? plin() : R({ ok: false, eroare: a.eroare }, 502));
  }
  // [16.26] 🔢 codul cerut de pe dispozitivul nou: serverul îl face și îl trimite pe telefonul verificat (notificare + fereastră)
  if (op === 'cereCod') {
    const ex = await getJSON(urlBroadcast(env, `${DISP_CER}/${nr}/${dev}.json`)).catch(() => null);
    const C0 = await getJSON(urlBroadcast(env, `${DISP_COD}/${nr}.json`)).catch(() => null);
    if (ex && ex.cod && !ex.raspuns && C0 && C0.pt === dev && Number(C0.exp) > acum && acum - (Number(ex.la) || 0) < 60000)
      return R({ ok: true, stare: 'trimis', exp: Number(C0.exp), acum });   // tocmai l-a cerut: nu-l mai trimitem o dată
    if (!(await _limitaZi(env, 'dispcer', nr, 6))) return R({ ok: false, stare: 'limita' }, 429);
    const cod = String(crypto.getRandomValues(new Uint32Array(1))[0] % 10000).padStart(4, '0');
    const exp = acum + 10 * 60000;
    await _fbPut(env, `${DISP_COD}/${nr}`, { h: await _dispCodH(nr, cod), exp, gres: 0, pt: dev });
    await _fbPut(env, `${DISP_CER}/${nr}/${dev}`, { la: acum, plat: T.plat, inst: T.inst, amp: T.amp, ip: T.ip, cod, ...(adresa ? { adresa } : {}) });
    const tr = await _pushLa(env, nr, `📱 Codul pentru dispozitivul nou: ${cod}`, `${T.plat || 'Un dispozitiv'} cere să intre pe numărul ${nr}. Dacă ești tu, scrie codul pe el. Dacă nu ești tu, nu-l da nimănui.`, 'dispcod', './?disp=1');
    return R({ ok: true, stare: 'trimis', exp, acum, notif: !!tr });
  }
  if (op === 'cereAprobare') {
    const ex = await getJSON(urlBroadcast(env, `${DISP_CER}/${nr}/${dev}.json`)).catch(() => null);
    if (ex && !ex.raspuns && !ex.cod && acum - (Number(ex.la) || 0) < 30 * 60000) return R({ ok: true, stare: 'asteapta', la: Number(ex.la) });
    if (!(await _limitaZi(env, 'dispcer', nr, 6))) return R({ ok: false, stare: 'limita' }, 429);
    await _fbPut(env, `${DISP_CER}/${nr}/${dev}`, { la: acum, plat: T.plat, inst: T.inst, amp: T.amp, ip: T.ip, ...(adresa ? { adresa } : {}) });
    await _pushLa(env, nr, '📲 Cineva vrea să intre pe numărul tău', `${T.plat || 'Un dispozitiv'} cere să intre pe numărul ${nr}. Deschide aplicația și răspunde Da sau Nu.`, 'dispcer', './?disp=1');
    return R({ ok: true, stare: 'asteapta', la: acum });
  }
  if (op === 'stareCerere') {
    const ex = await getJSON(urlBroadcast(env, `${DISP_CER}/${nr}/${dev}.json`)).catch(() => null);
    if (!ex) return R({ ok: true, stare: 'nimic' });
    if (ex.raspuns === 'nu') { await _fbPut(env, `${DISP_CER}/${nr}/${dev}`, null).catch(() => {}); return R({ ok: true, stare: 'refuzat' }); }
    if (acum - (Number(ex.la) || 0) > 30 * 60000) { await _fbPut(env, `${DISP_CER}/${nr}/${dev}`, null).catch(() => {}); return R({ ok: true, stare: 'expirat' }); }
    return R({ ok: true, stare: 'asteapta', la: Number(ex.la) });
  }
  if (op === 'stareLegit') {
    const ex = await getJSON(urlBroadcast(env, `${DISP_LEG}/${nr}/${dev}/refuz.json`)).catch(() => null);
    if (ex) { await _fbPut(env, `${DISP_LEG}/${nr}/${dev}`, null).catch(() => {}); return R({ ok: true, stare: 'refuzat' }); }
    const la = await getJSON(urlBroadcast(env, `${DISP_LEG}/${nr}/${dev}/la.json`)).catch(() => null);
    return R({ ok: true, stare: la ? 'admin' : 'nimic' });
  }
  if (op === 'legit') {
    const p = String(c.poza || '');
    if (!/^[A-Za-z0-9+/]+={0,2}$/.test(p) || p.length < 2000) return R({ ok: false, eroare: 'Poza lipsește sau e stricată.' }, 400);
    if (p.length > 3000000) return R({ ok: false, eroare: 'Poza e prea mare.' }, 413);
    if (!(await _limitaZi(env, 'displegit', nr, 8))) return R({ ok: false, stare: 'limita' }, 429);
    const citit = { numere: (Array.isArray(c.numere) ? c.numere : []).map(x => String(x).replace(/\D/g, '').slice(0, 8)).filter(Boolean).slice(0, 12),
      card: c.card === true, nume: _legitNumeCurat(c.numeCitit) };
    const v = await getJSON(urlBroadcast(env, `${VERIF}/${nr}.json`)).catch(() => null);
    const numeVerif = String((v && v.numeCard) || '') || String(await getJSON(urlBroadcast(env, `agenda/${nr}/nume.json`)).catch(() => '') || '');
    const numeOk = numeVerif && _numeIntreCuvinte(numeVerif, c.cuvinte) ? true : numeVerif && citit.nume ? _numeSeamana(numeVerif, citit.nume) : null;   // [21.9]
    const cheieAuto = `limite/displegitauto/${nr}`;
    const ultimaAuto = Number(await getJSON(urlBroadcast(env, cheieAuto + '.json')).catch(() => 0)) || 0;
    // intră singur doar dacă: numărul citit e al lui, e card STB, numele (dacă îl știm din verificare) se potrivește
    // și n-a mai intrat cineva așa pe numărul ăsta în ultimele 30 de zile
    const citireOk = citit.numere.includes(nr) && citit.card && (v && v.numeCard ? numeOk === true : numeOk !== false);
    // [16.22] același telefon (același model și fel) care și-a șters datele: îl înlocuim pe cel vechi, fără limita de 30 de zile,
    // dacă numărul e deja verificat cu legitimația; cel mult 6 reintrări pe lună pe un număr
    let pesteReintrari = false;
    if (citireOk && v && v.la && T.amp && T.plat) {
      const { disp: D } = _normalizeaza(await getJSON(urlBroadcast(env, `proprietar/${nr}.json`)).catch(() => null));
      const vechi = Object.keys(D).find(d => D[d] && D[d].amp === T.amp && D[d].plat === T.plat);
      const cheieR = `limite/dispreintra/${nr}/${acumRo().data.slice(0, 7)}`;
      const nR = vechi ? Number(await getJSON(urlBroadcast(env, cheieR + '.json')).catch(() => 99)) || 0 : 99;
      if (vechi && nR < 6) {
        const a = await _dispAdauga(env, nr, dev, T, adresa, 'reintrat', true, vechi);
        if (!a.ok) return R({ ok: false, eroare: a.eroare || 'Nu s-a putut salva.' }, 502);
        await _fbPut(env, cheieR, nR + 1).catch(() => {});
        await _fbPut(env, `${DISP_LEG}/${nr}/${vechi}`, null).catch(() => {});   // în panou rămâne doar ultima reintrare
        await _fbPut(env, `${DISP_LEG}/${nr}/${dev}`, { la: acum, citit, numeVerif: numeVerif.slice(0, 60), ...(numeOk !== null ? { numeOk } : {}),
          plat: T.plat, auto: 1, reintrat: nR + 1 }).catch(() => {});   // fără poză: e același telefon; adminul vede doar că s-a întâmplat
        return R({ ok: true, stare: 'intrat', reintrat: nR + 1 });
      }
      pesteReintrari = !!vechi;   // peste 6 pe lună → la admin
    }
    const auto = citireOk && !pesteReintrari && acum - ultimaAuto > 30 * 864e5;
    const rec = { la: acum, poza: p, citit, numeVerif: numeVerif.slice(0, 60), ...(numeOk !== null ? { numeOk } : {}),
      plat: T.plat, inst: T.inst, amp: T.amp, ip: T.ip, ...(adresa ? { adresa } : {}) };
    if (auto) {
      const a = await _dispAdauga(env, nr, dev, T, adresa, 'legit', true);
      if (!a.ok) return R({ ok: false, eroare: a.eroare || 'Nu s-a putut salva.' }, 502);
      await _fbPut(env, cheieAuto, acum).catch(() => {});
      await _fbPut(env, `${DISP_LEG}/${nr}/${dev}`, Object.assign(rec, { auto: 1 }));   // adminul vede poza după (✓ Văzut / 🗑 Scoate-l)
      if (!(v && v.la)) {
        await _fbPut(env, `${VERIF}/${nr}`, { la: acum, de: 'automat', nota: 'citit automat de pe legitimație (dispozitiv nou)' }).catch(() => {});
        await _scosReadu(env, nr).catch(() => 0);   // [21.6]
        await _legitCurataNr(env, nr, dev).catch(() => 0);   // [16.31] numărul nu era verificat: cei de dinainte de pe el ies
      }
      if (!(v && v.numeCard) && _legitNumeBun(citit.nume)) await _legitPuneNume(env, nr, citit.nume, citit.nume, 'citit').catch(() => {});   // [16.24]
      return R({ ok: true, stare: 'intrat', alti: await _dispAlti(env, nr, dev) });   // [16.40]
    }
    await _fbPut(env, `${DISP_LEG}/${nr}/${dev}`, rec);
    await _anuntaAdminii(env, '📱 Dispozitiv nou de verificat', `${nr} vrea să intre de pe alt telefon cu legitimația. Atinge ca s-o vezi.`, 'legit-disp', './?deschide=legit').catch(() => 0);   // [16.32]
    return R({ ok: true, stare: 'admin' });
  }
  return R({ ok: false, eroare: 'Operație necunoscută' }, 400);
}
async function chatRecent(request, env) {
  const { e, c, nr, dev } = await _citesteCerereTel(request); if (e) return e;
  if (!(await _dispInregistrat(env, nr, dev))) return { status: 403, corp: { ok: false } };
  if (!(await _limitaZi(env, 'chatrecent', nr, 200))) return { status: 429, corp: { ok: false } };
  const t = Math.min(Date.now(), Number(c.t) || Date.now());
  await _fbPut(env, `push/${nr}/chatSeen`, t).catch(() => {});
  await fetch(urlBroadcast(env, 'chat/recent.json'), { method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ t, n: _pt(c.n || 'Coleg', 30), d: DEPOURI.includes(c.d) ? c.d : '', nr }) });
  return { status: 200, corp: { ok: true } };
}
// [15.05] „🔒 Verifică securitatea”: ce poate citi / scrie cineva FĂRĂ cheie (cum ar face oricine de pe internet)
async function verificaSecuritate(env) {
  const noduri = ['push', 'stats', 'chat', 'config', 'blocati', 'broadcast', 'backup', 'backupIstoric', 'proprietar', 'repartizare', 'anunturi', 'indicatori', 'mesajeAdmin', 'adminJetoane', 'asteptare', 'agenda', 'erori'];
  const rez = {};
  await Promise.all(noduri.map(async n => {
    try { const r = await fetch(`${env.FB_URL}/${n}.json?shallow=true`); rez[n] = { citire: r.status === 200 }; }
    catch (e) { rez[n] = { citire: null }; }
  }));
  for (const n of ['push', 'stats', 'chat']) {   // scriere: o cheie de probă, ștearsă imediat cu cheia de serviciu
    try {
      const r = await fetch(`${env.FB_URL}/${n}/_probaSecuritate.json`, { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: '1' });
      rez[n].scriere = r.status === 200;
      if (r.status === 200) await fetch(urlBroadcast(env, `${n}/_probaSecuritate.json`), { method: 'DELETE' }).catch(() => {});
    } catch (e) { rez[n].scriere = null; }
  }
  let cheie = false;
  try { const r = await fetch(_urlShallow(env, 'adminJetoane.json')); cheie = !!env.FB_SECRET && r.status === 200; } catch (e) {}
  return { cheie, noduri: rez };
}
// ══════════════════════════════════════════════════════════════
// [15.07] CINE SCHIMBĂ NUMERE: istoricul fiecărui telefon
//   istDev/<telefon>      numerele încercate / folosite de telefonul ăsta
//   istAmp/<amprentă+IP>  la fel, pentru telefoanele identice de pe aceeași conexiune (datele șterse, alt browser)
//   istNr/<nr>            invers: ce telefoane / amprente au folosit numărul (pentru fișă)
//   alerteNr/<telefon>    avertismentul pentru admin, când un telefon are 2+ numere în 30 de zile
// ══════════════════════════════════════════════════════════════
const _IST_ZILE = 30 * 864e5;
async function _istCiteste(env, dev, T) {
  const hD = await _dispAmprenta(dev);
  const hA = (T && T.ip && T.amp) ? 'a' + (await hashJeton('amp:' + T.amp + '|' + T.ip)).slice(0, 22) : '';
  const [D, A] = await Promise.all([getJSON(urlBroadcast(env, `istDev/${hD}.json`)).catch(() => null), hA ? getJSON(urlBroadcast(env, `istAmp/${hA}.json`)).catch(() => null) : null]);
  return { hD, hA, D: D || {}, A: A || {} };
}
const _istRecente = g => Object.entries(g || {}).filter(([n, x]) => /^\d{3,6}$/.test(n) && x && Date.now() - (Number(x.u) || 0) < _IST_ZILE);
async function _istNoteaza(env, nr, IST, s, T, blocat) {
  if (!IST || !nr) return;
  const acum = Date.now(); let schimbat = false;
  const scrie = async (grup, cale, cheieNr) => {
    const r = grup[nr];
    if (r && acum - (Number(r.u) || 0) < 864e5 && r.s === s) return;
    grup[nr] = { p: (r && r.p) || acum, u: acum, s };
    await _fbPut(env, `${cale}/${nr}`, grup[nr]).catch(() => {});
    await _fbPut(env, `istNr/${nr}/${cheieNr}`, acum).catch(() => {});
    schimbat = true;
  };
  await scrie(IST.D, `istDev/${IST.hD}`, 'd' + IST.hD);
  if (IST.hA) await scrie(IST.A, `istAmp/${IST.hA}`, IST.hA);
  if (!schimbat && !blocat) return;
  // numerele din ultimele 30 de zile ale telefonului (și ale celor identice de pe aceeași conexiune)
  const toate = {};
  for (const [n, x] of _istRecente(IST.D)) toate[n] = Object.assign({}, x, { prin: 'tel' });
  for (const [n, x] of _istRecente(IST.A)) if (!toate[n]) toate[n] = Object.assign({}, x, { prin: 'amp' });
  if (Object.keys(toate).length < 2 && !blocat) return;
  const cheie = 'd' + IST.hD;
  const ex = await getJSON(urlBroadcast(env, `alerteNr/${cheie}.json`)).catch(() => null) || {};
  // [15.31] 2+ numere intrate pe același telefon → telefonul se blochează singur
  let okN = ex.okNumere || [];
  if (!blocat) { try { const ab = await _telAutoBloc(env, IST, toate, okN, T); if (ab) okN = [...new Set([...okN, ...ab])]; } catch (e) {} }
  const nou = { la: acum, numere: toate, plat: (T && T.plat) || ex.plat || '', inst: !!(T && T.inst), okNumere: okN, ...(IST.hA ? { hA: IST.hA } : (ex.hA ? { hA: ex.hA } : {})), ...(ex.ok ? { ok: ex.ok } : {}),
    ...(blocat ? { blocat } : (ex.blocat ? { blocat: ex.blocat } : {})) };
  await _fbPut(env, `alerteNr/${cheie}`, nou).catch(() => {});
}
// ══════════════════════════════════════════════════════════════
// [15.31] TELEFON BLOCAT (fără numere) — automat sau de admin
//   blocatiDisp/<telefon>  { tel:1, nr, numere, la, motiv, plat, de, auto, hA }
//   telBlocNr/<nr>/<tel>   numerele folosite de telefonul blocat: alt telefon nou pe ele → așteaptă adminul
//   blocatiAmp/<amprentă+IP> același telefon cu datele șterse / alt browser, de pe aceeași conexiune
// Rămâne blocat până îl deblochează adminul. Ștergerea datelor din browser îi dă alt id,
// dar numerele lui și amprenta de pe aceeași conexiune îl duc tot la admin.
// ══════════════════════════════════════════════════════════════
async function _telBlocheaza(env, hD, o) {
  const numere = (o.numere || []).map(nrCurat).filter(Boolean).slice(0, 10), la = Date.now();
  await _fbPut(env, `blocatiDisp/${hD}`, { tel: 1, nr: nrCurat(o.nr) || numere[numere.length - 1] || '', numere, la, motiv: _txt(o.motiv || '', 200),
    plat: _txt(o.plat || '', 20), de: _txt(o.de || 'admin', 40), ...(o.auto ? { auto: 1 } : {}), ...(o.hA ? { hA: o.hA } : {}) });
  for (const n of [...new Set([...numere, ...(o.toateNumerele || []).map(nrCurat).filter(Boolean)])].slice(0, 12)) await _fbPut(env, `telBlocNr/${n}/${hD}`, la).catch(() => {});
  if (o.hA && /^[a-zA-Z0-9_-]{4,40}$/.test(o.hA)) await _fbPut(env, `blocatiAmp/${o.hA}`, { h: hD, nr: numere[numere.length - 1] || '', la }).catch(() => {});
  return numere;
}
async function _telDeblocheaza(env, hD) {
  const v = await getJSON(urlBroadcast(env, `blocatiDisp/${hD}.json`)).catch(() => null);
  if (!v || !v.tel) return null;
  await _fbPut(env, `blocatiDisp/${hD}`, null);
  const numere = Array.isArray(v.numere) ? v.numere.map(nrCurat).filter(Boolean) : [];
  for (const n of [...new Set([...numere, nrCurat(v.nr)].filter(Boolean))]) await _fbPut(env, `telBlocNr/${n}/${hD}`, null).catch(() => {});
  if (v.hA) { const a = await getJSON(urlBroadcast(env, `blocatiAmp/${v.hA}.json`)).catch(() => null); if (a && a.h === hD) await _fbPut(env, `blocatiAmp/${v.hA}`, null).catch(() => {}); }
  // numerele de până acum sunt „în regulă”: nu se mai blochează singur pentru ele
  if (numere.length) {
    const ok = await getJSON(urlBroadcast(env, `alerteNr/d${hD}/okNumere.json`)).catch(() => null);
    await _fbPut(env, `alerteNr/d${hD}/okNumere`, [...new Set([...(Array.isArray(ok) ? ok : []), ...numere])]).catch(() => {});
  }
  return v;
}
// Telefonul a intrat pe 2+ numere în 30 de zile (doar el, nu și cele identice de pe aceeași conexiune)
async function _telAutoBloc(env, IST, toate, okNumere, T) {
  const intrate = Object.entries(toate).filter(([n, x]) => x.prin === 'tel' && x.s === 'intrat' && !okNumere.includes(n)).sort((a, b) => (a[1].u || 0) - (b[1].u || 0));
  if (intrate.length < 2) return null;
  const ex = await getJSON(urlBroadcast(env, `blocatiDisp/${IST.hD}.json`)).catch(() => null);
  if (ex) return null;
  const nums = intrate.map(([n]) => n);
  // adminii nu se blochează (își încearcă numerele, se uită la colegi)
  const an = await getJSON(urlBroadcast(env, 'config/adminNotif.json')).catch(() => null) || {};
  if (nums.some(n => an[n])) return null;
  const jet = await getJSON(urlBroadcast(env, 'adminJetoane.json')).catch(() => null) || {};
  const adm2 = new Set(Object.entries(jet).filter(([k, v]) => !k.startsWith('_') && v && v.adm2).map(([, v]) => String(v.adm2)));
  if (nums.some(n => adm2.has(n))) return null;
  // schimbarea de număr aprobată de admin nu e o încercare
  for (const n of nums) { const b = await getJSON(urlBroadcast(env, `blocati/${n}.json`)).catch(() => null); if (b && b.aprobat && nums.includes(nrCurat(b.aprobat.nr))) return null; }
  await _telBlocheaza(env, IST.hD, { numere: nums, toateNumerele: Object.keys(toate).filter(n => toate[n].prin === 'tel'), nr: nums[nums.length - 1], auto: 1, de: 'automat', hA: IST.hA,
    plat: (T && T.plat) || '', motiv: 'Pe telefonul ăsta s-au folosit mai multe numere de serviciu. Scrie-i adminului dacă e o greșeală.' });
  await _rezScrie(env, { fel: 'nu', nr: nums[nums.length - 1], cine: 'automat', ce: `telefon blocat automat (a folosit ${nums.join(', ')})`, citat: _txt((T && T.plat) || '', 40) }, null).catch(() => {});
  await _anuntaAdminii(env, '📵 Telefon blocat automat', `A folosit ${nums.join(', ')}. Îl deblochezi din Colegi blocați → Telefoane blocate.`, 'tel-blocat').catch(() => 0);
  return nums;
}
// Telefonul ăsta (sau unul identic, de pe aceeași conexiune) e legat de un număr blocat definitiv?
async function _blocatLegat(env, nr, dev, IST) {
  const ex = IST ? await getJSON(urlBroadcast(env, `alerteNr/d${IST.hD}/okBlocat.json`)).catch(() => null) : null;
  if (Array.isArray(ex) && ex.includes(nr)) return null;            // adminul a zis „e altcineva”
  const bt = await _dispBlocat(env, dev).catch(() => null);
  if (bt && bt.nr && String(bt.nr) !== nr) return { nr: String(bt.nr), prin: 'tel' };
  if (!IST) return null;
  // [15.31] un telefon nou pe un număr folosit de un telefon blocat / același telefon (amprentă + conexiune) ca unul blocat
  const tb = await getJSON(urlBroadcast(env, `telBlocNr/${nr}.json`)).catch(() => null);
  for (const h of Object.keys(tb || {}).slice(0, 5)) {
    if (h === IST.hD) continue;
    const v = await getJSON(urlBroadcast(env, `blocatiDisp/${h}.json`)).catch(() => null);
    if (v && v.tel) return { nr: String(v.nr || nr), prin: 'nr' };
  }
  if (IST.hA) {
    const ba = await getJSON(urlBroadcast(env, `blocatiAmp/${IST.hA}.json`)).catch(() => null);
    if (ba && ba.h && ba.h !== IST.hD) { const v = await getJSON(urlBroadcast(env, `blocatiDisp/${ba.h}.json`)).catch(() => null); if (v && v.tel) return { nr: String(v.nr || ba.nr || ''), prin: 'amp' }; }
  }
  const cand = [..._istRecente(IST.D).map(([n]) => [n, 'tel']), ..._istRecente(IST.A).map(([n]) => [n, 'amp'])].filter(([n]) => n !== nr).slice(0, 8);
  for (const [n, prin] of cand) {
    const b = await getJSON(urlBroadcast(env, `blocati/${n}.json`)).catch(() => null);
    if (b && b.fel === 'definitiv') return { nr: n, prin };
  }
  return null;
}
// [15.11] ISTORICUL TELEFOANELOR UNUI NUMĂR: fiecare cerere de telefon nou / încă un telefon și
// fiecare mutare / adăugare (de admin sau singură). Se păstrează un an, ca adminul să vadă dacă
// numărul a mai cerut de câteva ori. Pentru ce s-a întâmplat înainte de 15.11 se adaugă și ce e
// în „Rezolvate recent” (30 de zile).
async function _istTelNoteaza(env, nr, e) {
  nr = nrCurat(nr); if (!nr) return;
  const la = Date.now(), id = la.toString(36) + Math.random().toString(36).slice(2, 5);
  await _fbPut(env, `istTel/${nr}/${id}`, Object.assign({ la }, e)).catch(() => {});
}
async function istTelLista(env, nr) {
  const d = await getJSON(urlBroadcast(env, `istTel/${nr}.json`)).catch(() => null) || {};
  const an = Date.now() - 365 * 864e5, L = [];
  for (const [id, x] of Object.entries(d)) {
    if (!x || !(Number(x.la) > an)) { await _fbPut(env, `istTel/${nr}/${id}`, null).catch(() => {}); continue; }
    L.push({ la: Number(x.la), fa: String(x.fa || ''), fel: String(x.fel || ''), plat: String(x.plat || ''), cine: String(x.cine || '') });
  }
  const rz = await getJSON(urlBroadcast(env, `${REZ_CALE}.json`)).catch(() => null) || {};
  for (const x of Object.values(rz)) {
    if (!x || x.nr !== nr || !/telefonul nou/.test(String(x.ce || ''))) continue;
    if (L.some(y => Math.abs(y.la - Number(x.la)) < 5 * 60000 && y.fa !== 'cerere')) continue;
    const fa = /adăugat singur/.test(x.ce) ? 'auto' : /adăugat/.test(x.ce) ? 'adauga' : 'muta';
    L.push({ la: Number(x.la) || 0, fa, fel: '', plat: '', cine: String(x.cine || '') });
  }
  L.sort((a, b) => b.la - a.la);
  return L.slice(0, 40);
}
// [15.10] Ce știm despre un număr de pe un avertisment, ca adminul să nu blocheze un coleg nevinovat:
//   alte = câte telefoane are numărul în afara celor din hEu (telefonul / telefoanele cercetate)
//   eu   = numărul e înregistrat și pe telefonul cercetat
//   peFoaie = e pe repartizarea depoului lui (luna asta sau trecută); null = nu știm depoul
async function _nrProfil(env, n, hEu) {
  const [pr, st, vf] = await Promise.all([getJSON(urlBroadcast(env, `proprietar/${n}.json`)).catch(() => null), getJSON(urlBroadcast(env, `stats/${n}.json`)).catch(() => null),
    getJSON(urlBroadcast(env, `${VERIF}/${n}.json`)).catch(() => null)]);   // [16.57] + verificat cu legitimația
  const hs = await Promise.all(Object.keys(_normalizeaza(pr).disp).map(d => _dispAmprenta(d)));
  const alte = hs.filter(h => !hEu.has(h)).length, eu = hs.some(h => hEu.has(h));
  const dep = st && DEPOURI.includes(st.depot) ? st.depot : '';
  let peFoaie = null;
  if (dep) {
    const deps = (dep === 'autobuze' || dep === 'troleibuze') ? ['autobuze', 'troleibuze'] : [dep];
    const luni = _luniVerif().slice(0, 2);
    const g = await Promise.all(deps.flatMap(d => luni.map(l => getJSON(urlBroadcast(env, `repartizare/${d}/${l}/lunara/${n}.json`)).catch(() => undefined))));
    peFoaie = g.some(v => v) ? true : (g.some(v => v === undefined) ? null : false);
  }
  return { alte, eu, peFoaie, ...(vf ? { verif: true } : {}) };
}
async function alerteNrLista(env) {
  const [d, bl] = await Promise.all([getJSON(urlBroadcast(env, 'alerteNr.json')).catch(() => undefined), citesteBlocati(env)]);
  if (d === undefined) return null;
  const lista = [];
  for (const [id, a] of Object.entries(d || {})) {
    if (!a) continue;
    const numere = Object.entries(a.numere || {}).map(([n, x]) => ({ nr: n, p: x.p || 0, u: x.u || 0, s: x.s || '', prin: x.prin || 'tel', blocat: !!(bl && bl[n]) }))
      .sort((x, y) => x.p - y.p);
    const ok = Array.isArray(a.okNumere) ? a.okNumere : [];
    const nouNr = numere.filter(x => !ok.includes(x.nr));
    const blocatNou = a.blocat && !a.blocat.ok ? { nr: a.blocat.nr, incearca: a.blocat.incearca, prin: a.blocat.prin, la: a.blocat.la } : null;
    if ((numere.length < 2 || !nouNr.length) && !blocatNou) continue;
    lista.push({ id, la: a.la || 0, plat: a.plat || '', inst: !!a.inst, numere, blocat: blocatNou, okNumere: ok });
  }
  lista.sort((x, y) => y.la - x.la);
  // [16.57] „telefon identic” = același model + aceeași rețea (iPhone-urile de același model arată la fel, iar rețelele
  // mobile pun mulți clienți pe aceeași adresă). Un număr legat doar așa, care are telefonul LUI pe număr, e alt om:
  // nu mai e alertă. Rămân la Rezolvă doar telefoanele care chiar au folosit 2+ numere (sau numere doar încercate).
  const cache = new Map();
  const alteEu = async (n, hEu) => {
    if (!cache.has(n)) cache.set(n, getJSON(urlBroadcast(env, `proprietar/${n}.json`)).catch(() => null).then(pr => Promise.all(Object.keys(_normalizeaza(pr).disp).map(d => _dispAmprenta(d)))));
    const hs = await cache.get(n);
    return { alte: hs.filter(h => !hEu.has(h)).length, eu: hs.some(h => hEu.has(h)) };
  };
  const toate = lista.slice(0, 40), reale = [], seamana = [];
  await Promise.all(toate.map(a => Promise.all(a.numere.slice(0, 6).filter(x => x.prin === 'amp').map(async x => {
    try { const r = await alteEu(x.nr, new Set([String(a.id).slice(1)])); x.seamana = r.alte > 0 && !r.eu; } catch (e) {}
  }))));
  for (const a of toate) {
    const r = a.numere.filter(x => !x.seamana);
    if (!a.blocat && a.numere.some(x => x.seamana) && (r.length < 2 || !r.some(x => !(a.okNumere || []).includes(x.nr)))) seamana.push(a); else reale.push(a);
  }
  // [15.10] la primele 10: fiecare număr e al altui telefon? e pe foaie?
  await Promise.all([...reale.slice(0, 10), ...seamana.slice(0, 5)].map(a => Promise.all(a.numere.slice(0, 6).map(async x => {
    try { Object.assign(x, await _nrProfil(env, x.nr, new Set([String(a.id).slice(1)]))); } catch (e) {}
  }))));
  const L = reale.slice(0, 30); L.seamana = seamana.slice(0, 20);
  return L;
}
async function nrLegate(env, nr) {
  const chei = await getJSON(urlBroadcast(env, `istNr/${nr}.json`)).catch(() => null) || {};
  const bl = await citesteBlocati(env) || {};
  // [15.10] telefoanele numărului: un telefon străin care doar a ÎNCERCAT numărul nu e „al lui”
  const hEu = new Set(await Promise.all(Object.keys(_normalizeaza(await getJSON(urlBroadcast(env, `proprietar/${nr}.json`)).catch(() => null)).disp).map(d => _dispAmprenta(d))));
  const rez = {};
  for (const k of Object.keys(chei).slice(0, 10)) {
    const g = await getJSON(urlBroadcast(env, (k[0] === 'd' ? `istDev/${k.slice(1)}` : `istAmp/${k}`) + '.json')).catch(() => null) || {};
    const strain = k[0] === 'd' && !hEu.has(k.slice(1));
    for (const [n, x] of Object.entries(g)) {
      if (n === nr || !x) continue;
      const prin = k[0] === 'd' ? 'tel' : 'amp';
      if (!rez[n] || (rez[n].prin === 'amp' && prin === 'tel')) rez[n] = { nr: n, p: x.p || 0, u: x.u || 0, s: x.s || '', prin, strain, blocat: bl[n] ? (bl[n].fel || 'numar') : '' };
      else if (rez[n].strain && !strain) rez[n].strain = false;
    }
  }
  const L = Object.values(rez).sort((x, y) => x.p - y.p).slice(0, 12);
  await Promise.all(L.map(async x => { try { Object.assign(x, await _nrProfil(env, x.nr, hEu)); } catch (e) {} }));
  return L;
}
// Telefonul e în așteptare pe numărul ăsta (nerespins)?
async function _dispAsteapta(env, nr, dev) {
  if (!nr || !dev) return false;
  const a = await getJSON(urlBroadcast(env, `${AST}/${nr}/${dev}.json`)).catch(() => null);
  return !!(a && !a.respins);
}

// [14.6] TELEFONUL A TRECUT PE ALT NUMĂR — numărul vechi nu mai rămâne „coleg” în panou.
// Până acum, după ce omul își corecta numărul (singur, sau cu „Da” la numărul propus de admin),
// cel vechi rămânea în statistică, la notificări și la telefoane, iar adminul trebuia să-l șteargă
// de mână („Șterge complet”). Acum telefonul spune de pe ce număr vine, iar aici:
//   • îl scoatem de pe numărul vechi (doar dacă ERA înregistrat pe el — altfel nu atingem nimic);
//   • dacă pe numărul vechi mai e alt telefon, ne oprim aici: e al altcuiva;
//   • dacă nu mai e nimeni, ștergem statistica, notificările și telefoanele lui;
//   • programul din cloud al numărului vechi se șterge DOAR când sigur nu e al altui coleg:
//     număr care nu poate exista (nu are 4–5 cifre) sau mutare propusă / aprobată de admin.
//     Altfel rămâne (poate fi numărul adevărat al cuiva care n-are încă aplicația). Copia zilnică
//     din arhivă îl păstrează oricum încă 10 zile.
async function _curataNumarVechi(env, vechi, nou, dev) {
  if (!vechi || !nou || vechi === nou || !dev) return '';
  let brut;
  try { brut = await getJSON(urlBroadcast(env, `proprietar/${vechi}.json`)); } catch (e) { return 'necitit'; }
  const { disp } = _normalizeaza(brut);
  if (!disp[dev]) return 'strain';
  const del = cale => fetch(urlBroadcast(env, cale + '.json'), { method: 'DELETE' }).catch(() => {});
  let prop = null, blk = null;
  try { prop = await getJSON(urlBroadcast(env, `push/${vechi}/propunere.json`)); } catch (e) {}
  try { blk = await getJSON(urlBroadcast(env, `blocati/${vechi}/aprobat.json`)); } catch (e) {}
  const propus = !!(prop && nrCurat(prop.nou) === nou) || !!(blk && nrCurat(blk.nr) === nou && blk.dev === dev);
  await del(`proprietar/${vechi}/disp/${dev}`);
  await del(`push/${vechi}/subs/${dev}`);
  if (Object.keys(disp).length > 1) return 'impartit';
  await Promise.all(['proprietar', 'push', 'stats'].map(c => del(`${c}/${vechi}`)));
  const complet = propus || !/^\d{4,5}$/.test(vechi);
  if (complet) await Promise.all(['backup', 'backupIstoric'].map(c => del(`${c}/${vechi}`)));
  await _rezScrie(env, { fel: 'ok', nr: nou, cine: 'coleg', ce: `a trecut de pe ${vechi} pe ${nou}${propus ? ' (numărul propus / aprobat de admin)' : ''}`,
    citat: complet ? `${vechi} a fost șters de tot` : `${vechi}: i-a rămas doar programul salvat în cloud` }).catch(() => {});
  return complet ? 'sters' : 'eliberat';
}

// ══════════════════════════════════════════════════════════════
// [v11.17] CEREREA DE NUMĂR NOU, DE PE ECRANUL DE BLOCARE
//
// Cel blocat pentru că și-a scris alt număr (0000) cere să treacă pe numărul
// lui real. NU se deblochează singur — altfel oricine, blocat pentru orice,
// putea scăpa luând numărul unui coleg care nu folosește aplicația. Cererea
// stă în /blocati/<vechi>/cerere până o aprobă adminul; atunci telefonul își
// mută singur numărul și anunță („gata"), iar blocarea vechiului număr se
// șterge, cu tot cu abonamentul de notificări de pe el.
// ══════════════════════════════════════════════════════════════
// [v11.29] Ce poate face un responsabil cu cod: urca repartizarea și/sau
// modifica indicatorii de ore. Codurile vechi (fără câmp) = doar repartizare.
// [v11.31] Autobazele de sub „Autobuze" (titan, giurgiului_ferentari, berceni…).
// Doar forma numelui se verifică aici; lista cu nume e în db.json.
const BAZA_RE = /^[a-z][a-z_]{1,29}$/;
function _autobaze(a) {
  return (Array.isArray(a) ? a : []).map(x => String(x).toLowerCase()).filter(x => BAZA_RE.test(x)).slice(0, 10);
}
function _drepturi(d) {
  if (!d || typeof d !== 'object') return { rep: true, ind: false };
  return { rep: !!d.rep, ind: !!d.ind };
}

// ══════════════════════════════════════════════════════════════
// [v11.29] INDICATORII DE ORE, MODIFICAȚI DIN APLICAȚIE
//
// Responsabilul de depou (cod cu dreptul „ind") sau adminul trimite o
// MODIFICARE (doar turele schimbate / noi / scoase) cu data de la care intră
// în vigoare. A responsabilului stă „în așteptare" până o aprobă adminul;
// a adminului intră direct. Aplicațiile citesc modificările aprobate de la
// GET /indicatori și le pun peste db.json, cu tabelul vechi păstrat pentru
// zilele dinainte de dată. Totul stă în /indicatori/<id>.
// ══════════════════════════════════════════════════════════════
const IND_ORA = /^([01]\d|2[0-3]):[0-5]\d$/;
const IND_CHEIE = /^\d{1,3}\/[A-Za-z0-9]{1,6}$/;
function _indCurataTabel(t, tip) {
  const out = { set: {}, del: [] };
  if (!t || typeof t !== 'object') return out;
  const set = (t.set && typeof t.set === 'object') ? t.set : {};
  for (const [k, v] of Object.entries(set).slice(0, 900)) {
    if (!IND_CHEIE.test(k) || !v || typeof v !== 'object') continue;
    if (tip === 'tram') {
      const sch = x => (x && IND_ORA.test(x.i) && IND_ORA.test(x.r)) ? { i: x.i, r: x.r, c: String(x.c || '').slice(0, 40), ...(x.dep ? { dep: String(x.dep).slice(0, 30) } : {}) } : null;   // [11.4] iese din alt depou
      const s1 = sch(v.s1), s2 = sch(v.s2);
      if (!s1 && !s2) continue;
      const o = { linie: String(v.linie || k.split('/')[1]).slice(0, 6) };
      if (s1) { o.s1 = s1; if (v.s1 && v.s1.d) o.s1.d = true; }
      if (s2) { o.s2 = s2; o.s2.d = !!(v.s2 && v.s2.d); }
      out.set[k] = o;
    } else {
      const o = {};
      for (const sc of ['1', '2', '0']) {
        const x = v[sc];
        if (Array.isArray(x) && x.length === 2 && IND_ORA.test(x[0]) && IND_ORA.test(x[1])) o[sc] = [x[0], x[1]];
      }
      if (o['2'] && v.g2) o.g2 = 1;   // [v11.44] schimbul 2 iese din garaj
      if (Object.keys(o).length) out.set[k] = o;
    }
  }
  out.del = (Array.isArray(t.del) ? t.del : []).filter(k => IND_CHEIE.test(String(k))).slice(0, 900).map(String);
  return out;
}
function _indNumar(p) {
  let n = 0;
  for (const t of ['zl', 'we', 'l', 's', 'd']) if (p[t]) n += Object.keys(p[t].set || {}).length + (p[t].del || []).length;
  return n;
}
function _indDataRo(iso) { const [a, l, z] = String(iso).split('-'); return `${z}.${l}.${a}`; }
const IND_NUME = { dudesti: 'Depoul Dudești', giurgiu: 'Depoul Giurgiu', victoria: 'Depoul Victoria', titan: 'Depoul Titan',
  alexandria: 'Depoul Alexandria', colentina: 'Depoul Colentina', militari: 'Depoul Militari', budesti: 'Depoul București Noi',
  autobuze: 'Autobuze', troleibuze: 'Troleibuze' };
// [v11.33] Firebase nu primește chei cu „/" (iar „15/1" e cheia unui tur) și
// transformă obiectele cu chei 0/1/2 în liste. De aceea tabelele modificării
// se țin într-un singur câmp text (`tabele`, JSON) și se desfac la citire.
function _indDesface(p) {
  if (p && typeof p.tabele === 'string') {
    try { Object.assign(p, JSON.parse(p.tabele)); } catch (e) {}
    delete p.tabele;
  }
  return p;
}
function _indDeScris(p) {
  const o = Object.assign({}, p), t = {};
  for (const k of ['zl', 'we', 'l', 's', 'd']) if (o[k]) { t[k] = o[k]; delete o[k]; }
  o.tabele = JSON.stringify(t);
  return o;
}
async function _indCiteste(env) {
  try {
    const d = (await getJSON(urlBroadcast(env, 'indicatori.json'))) || {};
    for (const k of Object.keys(d)) _indDesface(d[k]);
    return d;
  } catch (e) { return null; }
}
async function _indAnuntaColegii(env, p) {
  const doc = p.panaLa ? {   // [9.8] temporari (lucrări)
    titlu: '🚧 Indicatori temporari (lucrări)',
    text: `${IND_NUME[p.dep] || p.dep}: ${p.panaLa === '9999-12-31' ? 'din ' + _indDataRo(p.valabilDin) + ', până la nou ordin,' : 'între ' + _indDataRo(p.valabilDin) + ' și ' + _indDataRo(p.panaLa)} sunt indicatori de ore temporari (${_indNumar(p)} ture). Orele din aplicație se schimbă singure în zilele astea, apoi revin cele obișnuite. Dacă ai alt tur în zilele astea, schimbă-l din Modifică.`,
    target: [p.dep], tip: 'update', creat: Date.now(), de: 'indicatori',
    expira: p.panaLa === '9999-12-31' ? Date.parse(p.valabilDin + 'T00:00:00Z') + 7 * 86400000 : Date.parse(p.panaLa + 'T23:59:00Z')
  } : {
    titlu: '⏱ Indicatori de ore noi',
    text: `${IND_NUME[p.dep] || p.dep}${p.bazaNume ? ' (' + p.bazaNume + ')' : ''}: indicatorii de ore se schimbă din ${_indDataRo(p.valabilDin)} (${_indNumar(p)} ture). Orele din aplicație se actualizează singure de la data asta.${p.nota ? '\n' + p.nota : ''}`,
    target: [p.dep], tip: 'update', creat: Date.now(), de: 'indicatori',
    expira: Date.parse(p.valabilDin + 'T00:00:00Z') + 7 * 86400000
  };
  // [15.47] la autobuze / troleibuze: doar colegii autobazei respective (cei fără autobază aleasă îl primesc și ei)
  if ((p.dep === 'autobuze' || p.dep === 'troleibuze') && p.baza) { doc.baza = p.baza; if (p.bazaNume) doc.bazaNume = String(p.bazaNume).slice(0, 40); }
  try {
    await fetch(urlBroadcast(env, 'anunturi.json'), { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(doc) });
  } catch (e) {}
}
// [19.4] PARC DE SĂRBĂTOARE — zile lucrătoare cu program de sâmbătă ('s') sau duminică ('d'), puse de admin.
// { de, pana, z: { 'AAAA-LL-ZZ': 's' | 'd' }, la }. undefined = nu s-a putut citi, null = nu e pus.
async function _parcCiteste(env) {
  try { return (await getJSON(urlBroadcast(env, 'parcSarbatoare.json'))) || null; } catch (e) { return undefined; }
}
async function parcPune(env, cerere) {
  const bad = eroare => ({ status: 400, corp: { ok: false, eroare } }), D = /^\d{4}-\d{2}-\d{2}$/;
  const vechi = await _parcCiteste(env); if (vechi === undefined) return { status: 503, corp: { ok: false, eroare: 'Firebase indisponibil' } };
  const azi = acumRo().data, z = {}, de = String(cerere.de || ''), pana = String(cerere.pana || '');
  if (!cerere.scoate) {
    if (!D.test(de) || !D.test(pana) || pana < de) return bad('Perioada nu e bună.');
    if ((Date.parse(pana) - Date.parse(de)) / 864e5 >= 40) return bad('Perioada e prea lungă: cel mult 40 de zile.');
    for (const [iso, t] of Object.entries(cerere.z || {})) {
      if (!D.test(iso) || iso < de || iso > pana || (t !== 's' && t !== 'd')) return bad('O zi nu e bună: ' + String(iso).slice(0, 12));
      const zs = new Date(iso + 'T12:00:00Z').getUTCDay(); if (zs !== 0 && zs !== 6 && !sarbatoareaZilei(iso)) z[iso] = t;
    }
    if (!Object.keys(z).length) return bad('Nicio zi nu e pusă pe sâmbătă sau duminică.');
  }
  // zilele trecute rămân, ca orele deja lucrate să nu se schimbe
  for (const [iso, t] of Object.entries((vechi && vechi.z) || {})) if (iso < azi && (cerere.scoate || iso < de || iso > pana)) z[iso] = t;
  const doc = Object.keys(z).length || !cerere.scoate ? { de: cerere.scoate ? '' : de, pana: cerere.scoate ? '' : pana, z, la: Date.now() } : null;
  try { await _fbPut(env, 'parcSarbatoare', doc); } catch (e) { return { status: 502, corp: { ok: false, eroare: String(e.message || e).slice(0, 160) } }; }
  _tureMem = { t: 0, r: null };   // turele din Mers live se refac cu tabelul bun
  return { status: 200, corp: { ok: true, parc: doc } };
}
// GET /indicatori — public: doar modificările aprobate, cât să le pună aplicația peste db.json.
async function indicatoriPublic(env) {
  const [toate, parc] = await Promise.all([_indCiteste(env), _parcCiteste(env)]);   // [19.4]
  if (toate === null) return { status: 503, corp: { ok: false, eroare: 'Firebase indisponibil' } };
  const aprobate = {};
  for (const [id, p] of Object.entries(toate)) {
    if (!p || p.stare !== 'aprobat') continue;
    const { de, motiv, ...rest } = p;
    aprobate[id] = rest;
  }
  return { status: 200, corp: { ok: true, aprobate, ...(parc === undefined ? {} : { parc }), t: Date.now() } };
}
async function indicatoriActiune(env, cerere, cine) {
  // cine = { admin:true } sau { rep:{id,nr,nume,depouri,drepturi} }
  const a = cerere.actiune;
  if (a === 'indicatoriPropune') {
    const dep = String(cerere.dep || '').toLowerCase();
    if (!DEPOURI.includes(dep)) return { status: 400, corp: { ok: false, eroare: 'Depou necunoscut' } };
    if (cine.rep && !cine.rep.depouri.includes(dep)) return { status: 403, corp: { ok: false, eroare: 'Poți modifica doar indicatorii depoului tău.' } };
    const v = String(cerere.valabilDin || '');
    if (!/^\d{4}-\d{2}-\d{2}$/.test(v)) return { status: 400, corp: { ok: false, eroare: 'Alege data de la care intră în vigoare.' } };
    const azi = acumRo().data;
    if (cine.rep && v < azi) return { status: 400, corp: { ok: false, eroare: 'Data nu poate fi în trecut.' } };
    const tip = (dep === 'autobuze' || dep === 'troleibuze') ? 'ore' : 'tram';
    // [v11.31] la Autobuze, modificarea e a unei autobaze; responsabilul doar a lui
    let baza = '';
    if (dep === 'autobuze') {
      baza = String(cerere.baza || '').toLowerCase();
      if (!BAZA_RE.test(baza)) baza = '';
      if (cine.rep && !baza) return { status: 400, corp: { ok: false, eroare: 'Alege autobaza.' } };
      if (cine.rep && cine.rep.autobaze.length && !cine.rep.autobaze.includes(baza))
        return { status: 403, corp: { ok: false, eroare: 'Poți modifica doar indicatorii autobazei tale.' } };
    }
    const id = Date.now().toString(36) + Math.random().toString(36).slice(2, 6);
    const p = { id, dep, tip, valabilDin: v, cand: Date.now(), nota: String(cerere.nota || '').slice(0, 300) };
    if (baza) { p.baza = baza; p.bazaNume = String(cerere.bazaNume || baza).slice(0, 40); }
    if (tip === 'tram') { p.zl = _indCurataTabel(cerere.zl, 'tram'); p.we = _indCurataTabel(cerere.we, 'tram'); }
    // [9.8] indicatori temporari (lucrări): valabili doar până la „panaLa” (inclusiv), apoi revin cei obișnuiți
    if (cerere.faraSfarsit) cerere.panaLa = '9999-12-31';   // [9.9] până la nou ordin
    if (cerere.mod === 'del') p.mod = 'del';                  // [9.9] doar turele din „del” se scot
    if (cerere.reorg) p.reorg = true;                         // [9.9] urmărirea reorganizării
    if (cerere.sursa) p.sursa = String(cerere.sursa).slice(0, 80);
    if (cerere.panaLa) {
      const P = String(cerere.panaLa);
      if (tip !== 'tram') return { status: 400, corp: { ok: false, eroare: 'Indicatorii temporari sunt doar pentru tramvaie.' } };
      if (!/^\d{4}-\d{2}-\d{2}$/.test(P) || P < v) return { status: 400, corp: { ok: false, eroare: 'Data „până la” e greșită.' } };
      p.panaLa = P; p.temporar = true;
    }
    else if (tip !== 'tram') {
      // [12.2] DOAR la autobuze/troleibuze. Înainte ramura asta rula și la tramvai, la indicatorii
      // DEFINITIVI (fără panaLa): rescria `p.we` ca tabel de „ore” și pierdea turele de weekend
      // (rămâneau doar cele scoase) — de aici „la Dudești la weekend lipsește linia 1”.
      // [v11.36] sâmbăta (s) și duminica (d) separat; aplicațiile vechi trimit un singur `we`
      p.l = _indCurataTabel(cerere.l, 'ore');
      if (cerere.s || cerere.d) { p.s = _indCurataTabel(cerere.s, 'ore'); p.d = _indCurataTabel(cerere.d, 'ore'); }
      else p.we = _indCurataTabel(cerere.we, 'ore');
    }
    const n = _indNumar(p);
    if (!n) return { status: 400, corp: { ok: false, eroare: 'Nicio modificare de trimis.' } };
    if (JSON.stringify(p).length > 250000) return { status: 400, corp: { ok: false, eroare: 'Modificarea e prea mare.' } };
    p.de = cine.admin ? { rol: 'admin', nume: String(cerere.de || 'admin').slice(0, 60) }
                      : { rol: 'responsabil', nr: cine.rep.nr, nume: cine.rep.nume, id: cine.rep.id };
    const direct = cine.admin && !cerere.doarPropune;
    p.stare = direct ? 'aprobat' : 'asteapta';
    if (direct) { p.aprobatLa = Date.now(); p.aprobatDe = p.de.nume; }
    const r = await fetch(urlBroadcast(env, `indicatori/${id}.json`), { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(_indDeScris(p)) });
    if (!r.ok) { const t = await r.text().catch(() => ''); return { status: 502, corp: { ok: false, eroare: 'Firebase ' + r.status + (t ? ' ' + t.slice(0, 120) : '') } }; }
    if (direct) { if (cerere.anunta !== false) await _indAnuntaColegii(env, p); await _daIndicatori(env, p); }
    else {
      try {
        await _anuntaAdminii(env, '⏱ Indicatori de aprobat',
          `${p.de.nume || p.de.nr} a modificat indicatorii la ${IND_NUME[dep] || dep}${p.bazaNume ? ' (' + p.bazaNume + ')' : ''}: ${n} ture, din ${_indDataRo(v)}. Deschide panoul → Repartizare.`, 'ind-' + id);
      } catch (e) {}
    }
    return { status: 200, corp: { ok: true, id, stare: p.stare, n, temporar: !!p.panaLa } };
  }
  if (a === 'indicatoriMele') {
    const toate = await _indCiteste(env) || {};
    const ale = new Set([cine.rep.id].concat(cine.rep.vechi || []));   // [v11.34] și cele trimise cu codurile lui vechi
    const lista = Object.values(toate).filter(p => p && p.de && ale.has(p.de.id))
      .sort((x, y) => (y.cand || 0) - (x.cand || 0)).slice(0, 10)
      .map(p => ({ id: p.id, dep: p.dep, baza: p.baza || '', valabilDin: p.valabilDin, cand: p.cand, stare: p.stare, n: _indNumar(p), motiv: p.motiv || '' }));
    return { status: 200, corp: { ok: true, lista } };
  }
  if (!cine.admin) return { status: 403, corp: { ok: false, eroare: 'Nepermis' } };
  if (a === 'indicatoriLista') {
    const toate = await _indCiteste(env);
    if (toate === null) return { status: 503, corp: { ok: false, eroare: 'Firebase indisponibil' } };
    const lista = Object.values(toate).filter(p => p && !p.ascuns).sort((x, y) => (y.cand || 0) - (x.cand || 0)).slice(0, 60);
    return { status: 200, corp: { ok: true, lista } };
  }
  // [v11.37] Curăță istoricul din panou. Cele aprobate rămân în vigoare (doar nu
  // se mai arată); cele respinse/anulate nu mai folosesc la nimic → se șterg.
  if (a === 'indicatoriAscunde') {
    const toate = await _indCiteste(env);
    if (toate === null) return { status: 503, corp: { ok: false, eroare: 'Firebase indisponibil' } };
    const tinta = cerere.toate ? Object.keys(toate) : [String(cerere.id || '').replace(/[^a-z0-9]/g, '').slice(0, 20)];
    let n = 0;
    for (const id of tinta) {
      const p = toate[id];
      if (!p || p.stare === 'asteapta') continue;
      if (p.stare === 'aprobat') {
        if (p.ascuns) continue;
        await fetch(urlBroadcast(env, `indicatori/${id}/ascuns.json`), { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: 'true' });
      } else await fetch(urlBroadcast(env, `indicatori/${id}.json`), { method: 'DELETE' });
      n++;
    }
    return { status: 200, corp: { ok: true, n } };
  }
  const id = String(cerere.id || '').replace(/[^a-z0-9]/g, '').slice(0, 20);
  if (!id) return { status: 400, corp: { ok: false, eroare: 'Lipsește id-ul' } };
  let p = null;
  try { p = _indDesface(await getJSON(urlBroadcast(env, `indicatori/${id}.json`))); } catch (e) {}
  if (!p) return { status: 404, corp: { ok: false, eroare: 'Nu mai există' } };
  const patch = async o => {
    const r = await fetch(urlBroadcast(env, `indicatori/${id}.json`), { method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(o) });
    return r.ok;
  };
  if (a === 'indicatoriAproba') {
    if (p.stare !== 'asteapta') return { status: 400, corp: { ok: false, eroare: 'Nu e în așteptare' } };
    if (!(await patch({ stare: 'aprobat', aprobatLa: Date.now(), aprobatDe: String(cerere.de || 'admin').slice(0, 60) }))) return { status: 502, corp: { ok: false, eroare: 'Firebase' } };
    if (cerere.anunta !== false) await _indAnuntaColegii(env, p);
    await _daIndicatori(env, p);   // [14.11]
    return { status: 200, corp: { ok: true } };
  }
  if (a === 'indicatoriRespinge') {
    if (p.stare !== 'asteapta') return { status: 400, corp: { ok: false, eroare: 'Nu e în așteptare' } };
    await patch({ stare: 'respins', motiv: String(cerere.motiv || '').slice(0, 200), respinsLa: Date.now() });
    return { status: 200, corp: { ok: true } };
  }
  // [9.9] temporari: data de sfârșit pusă mai târziu / făcuți definitivi
  if (a === 'indicatoriSfarsit') {
    if (p.stare !== 'aprobat' || !p.panaLa) return { status: 400, corp: { ok: false, eroare: 'Nu e o modificare temporară aprobată' } };
    const P = String(cerere.panaLa || '');
    if (!/^\d{4}-\d{2}-\d{2}$/.test(P) || P < p.valabilDin) return { status: 400, corp: { ok: false, eroare: 'Data de sfârșit e înainte de început.' } };
    if (!(await patch({ panaLa: P, sfarsitPusLa: Date.now() }))) return { status: 502, corp: { ok: false, eroare: 'Firebase' } };
    return { status: 200, corp: { ok: true } };
  }
  if (a === 'indicatoriDefinitiv') {
    if (p.stare !== 'aprobat' || !p.panaLa) return { status: 400, corp: { ok: false, eroare: 'Nu e o modificare temporară aprobată' } };
    if (p.mod !== 'del') return { status: 400, corp: { ok: false, eroare: 'Încarc-o din nou ca „Definitivi”.' } };
    if (!(await patch({ panaLa: null, temporar: null, definitivLa: Date.now() }))) return { status: 502, corp: { ok: false, eroare: 'Firebase' } };
    return { status: 200, corp: { ok: true } };
  }
  if (a === 'indicatoriAnuleaza') {
    if (p.stare !== 'aprobat') return { status: 400, corp: { ok: false, eroare: 'Nu e aprobată' } };
    await patch({ stare: 'anulat', anulatLa: Date.now() });
    await fetch(urlBroadcast(env, `${_DA_CALE}/ind/${id}.json`), { method: 'DELETE' }).catch(() => {});   // [14.11] nu mai anunțăm pe nimeni pentru ea
    return { status: 200, corp: { ok: true } };
  }
  return { status: 400, corp: { ok: false, eroare: 'Acțiune necunoscută: ' + a } };
}

// [v11.18] Notificare către admin(i): numerele trecute în /config/adminNotif.
// Folosită când un blocat cere aprobarea unui număr nou (și, mai târziu, la alte cereri).
// ══════════════════════════════════════════════════════════════
// [1.0] FOILE DE REPARTIZARE PE LUNI + REAMINTIRE CĂTRE RESPONSABILI
// ══════════════════════════════════════════════════════════════
const _lunaUrm = (luna) => { const [a, l] = luna.split('-').map(Number); const d = new Date(Date.UTC(a, l, 1)); return `${d.getUTCFullYear()}-${String(d.getUTCMonth() + 1).padStart(2, '0')}`; };
async function _repStareLuna(env, dep, luna, cuNumere, usor) {
  let urcat = null, urcatDe = null, nrs = [];
  try { urcat = await getJSON(urlBroadcast(env, `repartizare/${dep}/${luna}/urcat.json`)); } catch (e) {}
  if (usor) {   // [7.4] pentru reamintirea din cron: doar „e urcată?” (+ autobazele), 1–2 cereri
    let baze = null;
    if (dep === 'autobuze' && urcat) { try { baze = await getJSON(urlBroadcast(env, `repartizare/${dep}/${luna}/baze.json`)); } catch (e) {} }
    return { urcat: urcat || 0, ...(baze ? { baze } : {}) };
  }
  try { urcatDe = await getJSON(urlBroadcast(env, `repartizare/${dep}/${luna}/urcatDe.json`)); } catch (e) {}
  if (urcat || cuNumere) {
    try {
      const u = urlBroadcast(env, `repartizare/${dep}/${luna}/lunara.json`);
      const k = await getJSON(u + (u.includes('?') ? '&' : '?') + 'shallow=true');
      nrs = k && typeof k === 'object' ? Object.keys(k) : [];
    } catch (e) {}
  }
  let baze = null;
  if (dep === 'autobuze') { try { baze = await getJSON(urlBroadcast(env, `repartizare/${dep}/${luna}/baze.json`)); } catch (e) {} }
  return { urcat: urcat || 0, urcatDe: urcatDe || '', n: nrs.length, nrs: cuNumere ? nrs : undefined, ...(baze ? { baze } : {}) };
}
// Trimite notificare responsabililor (cod cu drept de repartizare) ai depourilor date.
// [3.0] `bazeLipsa` (opțional): autobazele care n-au foaia. Responsabilul cu
// autobaze primește amintirea doar dacă lipsește foaia uneia dintre ale lui.
async function _repAminteste(env, depouri, luna, bazeLipsa) {
  if (!env.VAPID_PUBLIC || !env.VAPID_PRIVATE || (!depouri.length && !(bazeLipsa && bazeLipsa.length))) return { trimise: 0, oameni: 0 };
  const rr = await getJSON(urlBroadcast(env, 'repartitori.json')).catch(() => null) || {};
  const vapid = { subject: 'mailto:programstb@example.com', publicKey: env.VAPID_PUBLIC, privateKey: env.VAPID_PRIVATE };
  const [a, l] = luna.split('-');
  const numeLuna = ['ianuarie','februarie','martie','aprilie','mai','iunie','iulie','august','septembrie','octombrie','noiembrie','decembrie'][Number(l) - 1] || luna;
  let trimise = 0, oameni = 0;
  for (const v of Object.values(rr)) {
    if (!v || !v.nr || !_drepturi(v.drepturi).rep) continue;
    const depV = Array.isArray(v.depouri) ? v.depouri : [];
    const bazeV = _autobaze(v.autobaze);
    let ale = depV.filter(d => depouri.includes(d) && !(d === 'autobuze' && bazeV.length && Array.isArray(bazeLipsa)));
    if (depV.includes('autobuze') && bazeV.length && Array.isArray(bazeLipsa) && bazeV.some(b => bazeLipsa.includes(b))) ale.push('autobuze');
    if (!ale.length) continue;
    try {
      const u = await getJSON(urlBroadcast(env, `push/${nrCurat(v.nr)}.json`));
      if (!u) continue;
      const payload = JSON.stringify({ title: '📋 Repartizarea pe ' + numeLuna,
        body: `Nu e urcată încă foaia pe ${numeLuna} ${a}. Când o ai, urc-o din aplicație (ține apăsat pe titlu → codul tău).`, tag: 'rep-' + luna, url: './' });
      const r = await trimiteToate(env, nrCurat(v.nr), u, payload, { TTL: 86400, urgency: 'normal' }, vapid);
      if (r.trimise) { trimise += r.trimise; oameni++; }
    } catch (e) {}
  }
  return { trimise, oameni };
}
// Rulează din cron: pe 28 ale lunii, după 10:00, o singură dată pe lună.
async function _repAmintireAutomata(env, log) {
  try {
    const { data, minute } = acumRo();
    if (Number(data.slice(8, 10)) !== 28 || minute < 600) return;   // [7.7] pe 28: foile încep să apară abia de atunci
    const luna = _lunaUrm(data.slice(0, 7));
    const oprit = await getJSON(urlBroadcast(env, 'config/repAmintireOprita.json')).catch(() => null);
    if (oprit) return;
    const facut = await getJSON(urlBroadcast(env, `config/repAmintit/${luna}.json`)).catch(() => null);
    if (facut) return;
    const lipsa = [];
    let bazeUrcate = {};
    for (const dep of DEPOURI) {
      if (dep === 'troleibuze') continue;                       // troleibuzele stau la Autobuze
      if (env._sr && _srRamase(env) < 8) { log('Reamintire repartizare: continui la rularea următoare'); return; }   // [7.3]
      const st = await _repStareLuna(env, dep, luna, false, true);
      if (!st.urcat) lipsa.push(dep);
      if (dep === 'autobuze') bazeUrcate = st.baze || {};
    }
    // autobazele știute = cele ale responsabililor; lipsă = fără foaie urcată pe luna asta
    const rr = await getJSON(urlBroadcast(env, 'repartitori.json')).catch(() => null) || {};
    const toate = [...new Set(Object.values(rr).flatMap(v => _autobaze(v && v.autobaze)))];
    const bazeLipsa = toate.filter(b => !bazeUrcate[b]);
    // [7.4] marcăm întâi, ca o rulare tăiată la jumătate să nu trimită aceeași reamintire iar și iar
    await _fbPut(env, `config/repAmintit/${luna}`, { la: Date.now(), lipsa });
    const r = await _repAminteste(env, lipsa, luna, bazeLipsa);
    await _fbPut(env, `config/repAmintit/${luna}`, { la: Date.now(), lipsa, ...r }).catch(() => {});
    log(`Reamintire repartizare ${luna}: ${lipsa.length} depouri fără foaie · ${r.oameni} responsabili anunțați`);
  } catch (e) { log('Reamintire repartizare: ' + e.message); }
}


// ══════════════════════════════════════════════════════════════
// [23.1] 🎉 FELICITĂRI — programate de admin (Mesaje → Felicitări): la toți (Paște, Crăciun…) sau doar celor care își serbează numele
//   config/felicitari/<id>  { cui:'toti'|'nume', srb, titlu, text, poza, w, h, de, pana, notif, nume:[…], cu:{nr:1}, fara:{nr:1}, creat, deCine, notifGata }
//   config/felPoze/<id>     { d (base64), tip }     config/felVazut/<id>/<nr> = 1
// Nodul `config` e închis în regulile Firebase. Numele vine de pe legitimație (sau din agendă, doar dacă adminul l-a bifat).
// ══════════════════════════════════════════════════════════════
const FEL = 'config/felicitari', FELP = 'config/felPoze', FELV = 'config/felVazut';
const _felNorm = t => String(t || '').toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '').replace(/[^a-z]/g, '');
const _felId = x => String(x || '').replace(/[^a-zA-Z0-9]/g, '').slice(0, 30);
const _felData = x => /^\d{4}-\d{2}-\d{2}$/.test(String(x || '')) && !isNaN(new Date(x + 'T12:00:00Z')) ? String(x) : '';
// Se potrivește numele? Pe legitimație numele de familie e primul („Popescu Ion”), iar Gheorghe, Andrei, Vasile sunt și nume de familie:
// sigur = găsit la prenume; altfel (primul cuvânt sau numele din agendă) e doar o propunere, pe care o bifează adminul.
function _felPotriveste(lista, card, agenda) {
  const L = new Set(lista), cauta = (t, dela) => { const w = String(t || '').trim().split(/\s+/).slice(dela).flatMap(x => x.split('-')); return w.find(x => L.has(_felNorm(x))) || ''; };
  const frumos = x => x ? _legitNumeFrumos(x) : '', c = _legitNumeCurat(card), maiMulte = c.split(' ').length > 1;
  const pre = cauta(c, maiMulte ? 1 : 0); if (pre) return { prenume: frumos(pre), sigur: true };
  const alt = cauta(c, 0) || cauta(_legitNumeCurat(agenda), 0); return alt ? { prenume: frumos(alt), sigur: false } : null;
}
const _felPrimeste = (f, nr, p) => !!p && (p.sigur ? !(f.fara && f.fara[nr]) : !!(f.cu && f.cu[nr]));
// toți colegii care se potrivesc cu numele date
async function _felCauta(env, lista) {
  const [V, A, P] = await Promise.all([getJSON(urlBroadcast(env, `${VERIF}.json`)), getJSON(urlBroadcast(env, 'agenda.json')), getJSON(_urlShallow(env, 'proprietar.json'))]);
  const rez = [];
  for (const nr of Object.keys(P || {})) {
    const card = String((V && V[nr] && V[nr].numeCard) || ''), ag = String((A && A[nr] && A[nr].nume) || ''), p = _felPotriveste(lista, card, ag);
    if (p) rez.push({ nr, nume: card || ag, prenume: p.prenume, sigur: p.sigur });
  }
  return rez.sort((a, b) => (b.sigur - a.sigur) || a.nume.localeCompare(b.nume, 'ro'));
}
const _felPune = (t, prenume) => String(t || '').replace(/\s*\{nume\}/gi, m => prenume ? (m.startsWith('{') ? '' : ' ') + prenume : '');
// POST /felicitare { nr?, dev?, vazute:[…] } → felicitările de azi pentru telefonul ăsta · { op:'vazut', id } → numărăm câți au văzut-o
let _felMem = null;
async function felicitareTel(request, env) {
  if (request.method !== 'POST') return { status: 405, corp: { ok: false, eroare: 'Doar POST' } };
  let c; try { c = await request.json(); } catch (e) { return { status: 400, corp: { ok: false, eroare: 'JSON invalid' } }; }
  const nr = nrCurat(c && c.nr), dev = String((c && c.dev) || '').replace(/[^a-zA-Z0-9-]/g, '').slice(0, 64);
  if (!_felMem || Date.now() - _felMem.la > 60000) _felMem = { la: Date.now(), d: await getJSON(urlBroadcast(env, FEL + '.json')) || {} };
  const D = _felMem.d;
  if (c.op === 'vazut') {
    const id = _felId(c.id); if (D[id] && await _dispInregistrat(env, nr, dev)) await _fbPut(env, `${FELV}/${id}/${nr}`, 1);
    return { status: 200, corp: { ok: true } };
  }
  const azi = _aziRo(), vaz = new Set((Array.isArray(c.vazute) ? c.vazute : []).map(String));
  const L = Object.entries(D).filter(([id, f]) => f && f.de <= azi && azi <= f.pana && !vaz.has(id)).sort((a, b) => (a[1].creat || 0) - (b[1].creat || 0)), out = [];
  let eu = null;
  for (const [id, f] of L) {
    let prenume = '';
    if (f.cui === 'nume') {
      // numele îl primește doar telefonul înregistrat pe numărul lui
      if (!eu) eu = (nr && dev && await _dispInregistrat(env, nr, dev)) ? { card: await getJSON(urlBroadcast(env, `${VERIF}/${nr}/numeCard.json`)), ag: await getJSON(urlBroadcast(env, `agenda/${nr}/nume.json`)) } : { nu: true };
      const p = eu.nu ? null : _felPotriveste(f.nume || [], eu.card, eu.ag); if (!_felPrimeste(f, nr, p)) continue;
      prenume = p.prenume;
    }
    out.push({ id, cui: f.cui, titlu: _felPune(f.titlu, prenume), text: _felPune(f.text, prenume), poza: f.poza ? '/felicitare/poza?id=' + id : '', w: f.w || 0, h: f.h || 0 });
  }
  return { status: 200, corp: { ok: true, f: out.slice(0, 5) } };
}
async function _felPoza(env, idB) {
  const id = _felId(idB); if (!id) return null;
  const p = await getJSON(urlBroadcast(env, `${FELP}/${id}.json`)); if (!p || !p.d) return null;
  const b = atob(p.d), o = new Uint8Array(b.length); for (let i = 0; i < b.length; i++) o[i] = b.charCodeAt(i);
  return { octeti: o, tip: ['image/jpeg', 'image/png', 'image/webp'].includes(p.tip) ? p.tip : 'image/jpeg' };
}
async function _felSterge(env, id) { await _fbPatch(env, '', { [`${FEL}/${id}`]: null, [`${FELP}/${id}`]: null, [`${FELV}/${id}`]: null }); _felMem = null; }
async function _felAdmin(env, c) {
  const nu = (eroare, status = 400) => ({ status, corp: { ok: false, eroare } });
  const nume = [...new Set((Array.isArray(c.nume) ? c.nume : []).map(_felNorm).filter(x => x.length >= 2))].slice(0, 60);
  if (c.actiune === 'felicitareCauta') return { status: 200, corp: { ok: true, lista: nume.length ? await _felCauta(env, nume) : [] } };
  if (c.actiune === 'felicitareSterge') { const id = _felId(c.id); if (!id) return nu('Lipsește felicitarea.'); await _felSterge(env, id); return { status: 200, corp: { ok: true } }; }
  if (c.actiune === 'felicitariLista') {
    const [D, V] = await Promise.all([getJSON(urlBroadcast(env, FEL + '.json')), getJSON(urlBroadcast(env, FELV + '.json')).catch(() => null)]);
    const azi = _aziRo(), prag = _dataPlusZile(azi, -60), lista = [];
    for (const [id, f] of Object.entries(D || {})) {
      if (!f || !f.pana || f.pana < prag) { await _felSterge(env, id).catch(() => {}); continue; }   // terminate de peste 60 de zile
      lista.push({ id, cui: f.cui, srb: f.srb || '', titlu: f.titlu || '', text: f.text || '', poza: f.poza ? '/felicitare/poza?id=' + id : '', de: f.de, pana: f.pana, notif: !!f.notif, colegi: f.colegi || 0, vazut: Object.keys((V && V[id]) || {}).length });
    }
    return { status: 200, corp: { ok: true, azi, lista: lista.sort((a, b) => (a.pana < azi) - (b.pana < azi) || (a.de < b.de ? -1 : 1)) } };
  }
  // felicitarePune
  const cui = c.cui === 'nume' ? 'nume' : 'toti', titlu = _txt(c.titlu, 80), text = String(c.text || '').replace(/[\u0000-\u0009\u000b-\u001f]/g, ' ').trim().slice(0, 400), de = _felData(c.de), pana = _felData(c.pana), azi = _aziRo();
  if (!de || !pana) return nu('Alege zilele când să apară.');
  if (pana < de) return nu('Ultima zi e înaintea primei zile.');
  if (pana < azi) return nu('Zilele alese au trecut.');
  if (_dataPlusZile(de, 31) < pana) return nu('Cel mult o lună pentru o felicitare.');
  if (cui === 'nume' && !nume.length) return nu('Scrie măcar un nume.');
  let p = null;
  if (c.poza) {
    p = _convFisierValid(c.poza); if (!p || p.eroare || p.tip === 'application/pdf') return nu((p && p.eroare) || 'Poza nu e bună.');
    if (p.d.length > 1600000) return nu('Poza e prea mare.');
  }
  if (!p && !titlu && !text) return nu('Pune o poză sau scrie un text.');
  if (Object.keys(await getJSON(_urlShallow(env, FEL + '.json')).catch(() => null) || {}).length >= 60) return nu('Sunt deja 60 de felicitări. Șterge din cele vechi.');
  const nrs = x => Object.fromEntries((Array.isArray(x) ? x : []).map(nrCurat).filter(Boolean).slice(0, 500).map(n => [n, 1]));
  const id = _felId(_id12()), f = { cui, titlu, text, de, pana, notif: c.notif === true, creat: Date.now(), deCine: _txt(c.eu || c.deCine, 40), srb: _txt(c.srb, 40) };
  if (cui === 'nume') { f.nume = nume; f.cu = nrs(c.cu); f.fara = nrs(c.fara); f.colegi = (await _felCauta(env, nume)).filter(x => _felPrimeste(f, x.nr, x)).length; }
  if (p) { await _fbPut(env, `${FELP}/${id}`, { d: p.d, tip: p.tip }); Object.assign(f, { poza: 1, w: p.w, h: p.h }); }
  await _fbPut(env, `${FEL}/${id}`, f); _felMem = null;
  return { status: 200, corp: { ok: true, id, colegi: f.colegi || 0 } };
}
// Notificarea (doar dacă adminul a pornit-o): în prima zi, între 09:00 și 12:00, o singură dată de om
async function trimiteFelicitari(env, toti, numere, now, vapid) {
  if (now.minute < 9 * 60 || now.minute >= 12 * 60) return { trimise: 0 };
  const D = await getJSON(urlBroadcast(env, FEL + '.json')).catch(() => null) || {};
  let trimise = 0; const erori = [];
  for (const [id, f] of Object.entries(D)) {
    if (!f || !f.notif || f.notifGata || f.de !== now.data) continue;
    const cine = f.cui === 'nume' ? Object.fromEntries((await _felCauta(env, f.nume || [])).filter(x => _felPrimeste(f, x.nr, x)).map(x => [x.nr, x.prenume])) : null;
    const marcaje = {}; let rest = 0;
    await peGrupuri(numere.filter(n => !cine || cine[n]), async nr => {
      const u = toti[nr]; if (!u || !abonamentele(u).length || (u.felTrimise && u.felTrimise[id])) return;
      if (inainteDeAbonare(u, momentulZilei(now.data, 9 * 60))) return;
      const pren = cine ? cine[nr] : '';
      try {
        const rz = await trimiteToate(env, nr, u, JSON.stringify({ title: '🎉 ' + (_felPune(f.titlu, pren) || 'La mulți ani!'), body: _felPune(f.text, pren) || 'Deschide aplicația: ai o felicitare.', tag: 'fel-' + id, url: './' }), { TTL: 43200, urgency: 'normal' }, vapid);
        if (rz.amanat) rest++;
        if (rz.trimise) { marcaje[`${nr}/felTrimise/${id}`] = 1; trimise++; }
      } catch (e) { rest++; if (erori.length < 3) erori.push(`${nr}: ${e.statusCode || '-'} ${e.message || e}`); }
    });
    await _marcajeScrie(env, 'push', marcaje);
    if (!rest) await _fbPut(env, `${FEL}/${id}/notifGata`, 1).catch(() => {});
  }
  return { trimise, erori };
}
// ══════════════════════════════════════════════════════════════
// [1.2] BANDA DE AVERTIZARE · ORE GREȘITE · FOI TRIMISE DE COLEGI · COLEGI NOI
// ══════════════════════════════════════════════════════════════
const _id12 = () => Date.now().toString(36) + [...crypto.getRandomValues(new Uint8Array(5))].map(x => (x % 36).toString(36)).join('');
const _aziRo = () => acumRo().data;   // [2.7] fusul orar real (vara +3, iarna +2)
const _txt = (v, n) => String(v == null ? '' : v).replace(/[\u0000-\u001f]/g, ' ').trim().slice(0, n);
// [5.2] mai multe scrieri/ștergeri într-o singură cerere (cale '' = rădăcina)
async function _fbPatch(env, cale, m) {
  const chei = Object.keys(m || {}); if (!chei.length) return;
  for (let i = 0; i < chei.length; i += 300) {
    const parte = {}; for (const k of chei.slice(i, i + 300)) parte[k] = m[k];
    const r = await fetch(urlBroadcast(env, (cale || '') + '.json'), { method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(parte) });
    if (!r.ok) throw new Error('Firebase ' + r.status);
  }
}
async function _fbPut(env, cale, v) {
  const r = await fetch(urlBroadcast(env, cale + '.json'), { method: v === null ? 'DELETE' : 'PUT', headers: { 'Content-Type': 'application/json' }, body: v === null ? undefined : JSON.stringify(v) });
  if (!r.ok) { const d = await r.text().catch(() => ''); throw new Error(`Firebase ${r.status} ${d.slice(0, 120)}`); }
}
// Notificare către un singur număr de serviciu (toate telefoanele lui).
async function _pushLa(env, nr, titlu, text, tag, url) {
  if (!env.VAPID_PUBLIC || !env.VAPID_PRIVATE || !nr) return 0;
  try {
    const u = await getJSON(urlBroadcast(env, `push/${nrCurat(nr)}.json`));
    if (!u) return 0;
    const vapid = { subject: 'mailto:programstb@example.com', publicKey: env.VAPID_PUBLIC, privateKey: env.VAPID_PRIVATE };
    // [4.3] eticheta primește un sufix unic: două mesaje la rând nu se mai înlocuiesc în bara de notificări
    const r = await trimiteToate(env, nrCurat(nr), u, JSON.stringify({ title: titlu, body: text, tag: (tag || 'info') + '-' + Date.now().toString(36), url: url || './' }), { TTL: 86400, urgency: 'high' }, vapid);
    return r.trimise || 0;
  } catch (e) { return 0; }
}
// Doar telefonul înregistrat pe număr poate trimite în numele lui.
async function _dispInregistrat(env, nr, dev) {
  if (!nr || !dev) return false;
  try { const { disp } = _normalizeaza(await getJSON(urlBroadcast(env, `proprietar/${nr}.json`))); return !!(disp && disp[dev]); }
  catch (e) { return false; }
}
// Câte trimiteri pe zi de la un număr (raport / trimite). Întoarce false peste limită.
async function _limitaZi(env, fel, nr, max) {
  const cale = `limite/${fel}/${nr}/${_aziRo()}`;
  let n = 0; try { n = Number(await getJSON(urlBroadcast(env, cale + '.json'))) || 0; } catch (e) {}
  if (n >= max) return false;
  await _fbPut(env, cale, n + 1).catch(() => {});
  return true;
}

async function raportOre(request, env) {
  if (request.method !== 'POST') return { status: 405, corp: { ok: false, eroare: 'Doar POST' } };
  let c; try { c = await request.json(); } catch (e) { return { status: 400, corp: { ok: false, eroare: 'JSON invalid' } }; }
  const nr = nrCurat(c.nr), dev = String(c.dev || '').replace(/[^a-zA-Z0-9-]/g, '').slice(0, 64);
  if (!(await _dispInregistrat(env, nr, dev))) return { status: 403, corp: { ok: false, eroare: 'Telefonul nu e înregistrat pe numărul ăsta.' } };
  const ora = v => /^\d{1,2}:\d{2}$/.test(String(v || '')) ? String(v).padStart(5, '0') : '';
  const r = {
    nr, la: Date.now(),
    dep: DEPOURI.includes(c.dep) ? c.dep : '',      // [2.7] doar depourile cunoscute (textul ajungea în panou)
    baza: _txt(c.baza, 20).replace(/[^a-z0-9_-]/gi, ''),
    linie: _txt(c.linie, 10).replace(/[^0-9A-Za-z]/g, ''), tur: _txt(c.tur, 10).replace(/[^0-9A-Za-z]/g, ''), sch: ['1', '2', '0'].includes(String(c.sch)) ? String(c.sch) : '',
    data: /^\d{4}-\d{2}-\d{2}$/.test(c.data || '') ? c.data : '',
    i: ora(c.i), r: ora(c.r), iApp: ora(c.iApp), rApp: ora(c.rApp), obs: _txt(c.obs, 300)
  };
  if (!r.dep || !r.linie || !r.tur || (!r.i && !r.r && !r.obs)) return { status: 400, corp: { ok: false, eroare: 'Completează linia, turul și ora de pe indicator.' } };
  if (!(await _limitaZi(env, 'raport', nr, 10))) return { status: 429, corp: { ok: false, eroare: 'Ai trimis deja 10 azi. Mulțumim! Încearcă mâine.' } };
  const id = _id12();
  const poza = typeof c.poza === 'string' && /^data:image\/jpeg;base64,/.test(c.poza) && c.poza.length < 3000000 ? c.poza : '';   // [1.8] poze mai clare (2000 px)
  try { await _fbPut(env, `raportOre/${id}`, Object.assign({}, r, { arePoza: !!poza })); if (poza) await _fbPut(env, `raportOrePoza/${id}`, poza); }
  catch (e) { return { status: 502, corp: { ok: false, eroare: e.message } }; }
  let la = 0;
  try {
    const toate = await getJSON(urlBroadcast(env, 'raportOre.json')) || {};
    la = Object.values(toate).filter(x => x && x.dep === r.dep && x.linie === r.linie && x.tur === r.tur && x.sch === r.sch && x.nr !== nr).length;
  } catch (e) {}
  const loc = (DEPOURI.includes(r.dep) ? r.dep : r.dep) + (r.baza ? ' · ' + r.baza : '');
  await _anuntaAdminii(env, '⏱ Oră de verificat', `${loc} · L${r.linie} T${r.tur}${r.sch ? ' sch ' + r.sch : ''}: ${r.iApp || '?'}–${r.rApp || '?'} → ${r.i || '?'}–${r.r || '?'}`, 'raport-ore').catch(() => 0);
  return { status: 200, corp: { ok: true, id, altii: la } };
}

const TRIMITE_MAX_FISIER = 9900000;            // base64 (~7 MB fișier); Firebase primește cel mult 10 MB într-un șir
const TRIMITE_MAX_TOTAL  = 24 * 1024 * 1024;
async function trimiteFoaie(request, env) {
  if (request.method !== 'POST') return { status: 405, corp: { ok: false, eroare: 'Doar POST' } };
  let c; try { c = await request.json(); } catch (e) { return { status: 400, corp: { ok: false, eroare: 'Fișierele sunt prea mari sau s-au trimis greșit.' } }; }
  const nr = nrCurat(c.nr), dev = String(c.dev || '').replace(/[^a-zA-Z0-9-]/g, '').slice(0, 64);
  if (!(await _dispInregistrat(env, nr, dev))) return { status: 403, corp: { ok: false, eroare: 'Telefonul nu e înregistrat pe numărul ăsta.' } };
  const tip = ['rep', 'ind', 'alt'].includes(c.tip) ? c.tip : '';
  const luna = /^\d{4}-\d{2}$/.test(c.luna || '') ? c.luna : '';
  const baza = _txt(c.baza, 30).replace(/[^a-z0-9_-]/gi, '');
  const bazaNume = _txt(c.bazaNume, 40);
  // [1.8] pe_rand: întâi doar lista fișierelor, apoi fiecare fișier în cererea lui (/trimite-fisier) — poze la rezoluția întreagă
  const peRand = c.pe_rand === true;
  const fis = (Array.isArray(c.fisiere) ? c.fisiere : []).filter(f => f && (peRand ? Number(f.marime) > 0 : (typeof f.date === 'string' && f.date.length > 100)));
  if (!tip || (!baza && !bazaNume)) return { status: 400, corp: { ok: false, eroare: 'Alege ce trimiți și de unde.' } };
  if (!fis.length) return { status: 400, corp: { ok: false, eroare: 'Adaugă măcar o poză sau un PDF.' } };
  if (fis.length > 10) return { status: 400, corp: { ok: false, eroare: 'Cel mult 10 fișiere odată.' } };
  if (!peRand && (fis.some(f => f.date.length > TRIMITE_MAX_FISIER) || fis.reduce((s, f) => s + f.date.length, 0) > TRIMITE_MAX_TOTAL))
    return { status: 413, corp: { ok: false, eroare: 'Fișierele sunt prea mari (cel mult 7 MB fiecare).' } };
  if (peRand && fis.some(f => Number(f.marime) > TRIMITE_MAX_FISIER * 0.75))
    return { status: 413, corp: { ok: false, eroare: 'Un fișier e prea mare (cel mult 7 MB).' } };
  if (!(await _limitaZi(env, 'trimite', nr, 5))) return { status: 429, corp: { ok: false, eroare: 'Ai trimis deja de 5 ori azi. Încearcă mâine.' } };
  const id = _id12();
  const meta = { nr, la: Date.now(), tip, luna, baza, bazaNume, nou: !baza, obs: _txt(c.obs, 300),
    fisiere: fis.map(f => ({ nume: _txt(f.nume, 80) || 'fisier', tip: /^(image\/jpeg|image\/png|application\/pdf)$/.test(f.tip) ? f.tip : 'application/octet-stream', marime: peRand ? Math.round(Number(f.marime)) : Math.round(f.date.length * 0.75) })) };
  if (peRand) {
    meta.incomplet = true;
    meta.tok = [...crypto.getRandomValues(new Uint8Array(12))].map(x => x.toString(16).padStart(2, '0')).join('');
    try { await _fbPut(env, `trimiteri/${id}`, meta); } catch (e) { return { status: 502, corp: { ok: false, eroare: 'Nu s-a putut salva. Încearcă din nou.' } }; }
    return { status: 200, corp: { ok: true, id, tok: meta.tok, n: fis.length } };
  }
  try {
    for (let k = 0; k < fis.length; k++) await _fbPut(env, `trimiteriFisiere/${id}/${k}`, fis[k].date);
    await _fbPut(env, `trimiteri/${id}`, meta);
  } catch (e) {
    await _fbPut(env, `trimiteriFisiere/${id}`, null).catch(() => {});
    return { status: 502, corp: { ok: false, eroare: 'Nu s-a putut salva. Încearcă din nou. (' + e.message + ')' } };
  }
  let altii = 0;
  try {
    const toate = await getJSON(urlBroadcast(env, 'trimiteri.json')) || {};
    const cheie = x => `${x.tip}|${x.baza || ('~' + String(x.bazaNume || '').toLowerCase())}|${x.luna || ''}`;
    altii = new Set(Object.values(toate).filter(x => x && cheie(x) === cheie(meta) && x.nr !== nr).map(x => x.nr)).size;
  } catch (e) {}
  const ce = tip === 'rep' ? 'Repartizarea' + (luna ? ' pe ' + luna : '') : tip === 'ind' ? 'Indicatori de ore' : 'Fișiere';
  await _anuntaAdminii(env, '📥 Foaie trimisă', `${ce} · ${bazaNume || baza} · de la ${nr} (${fis.length} fișiere)`, 'trimiteri').catch(() => 0);
  return { status: 200, corp: { ok: true, id, altii } };
}

// [1.8] Un fișier dintr-o trimitere începută cu pe_rand.
async function _trimiteMeta(env, id, tok) {
  id = String(id || '').replace(/[^a-z0-9]/g, '').slice(0, 20);
  if (!id || !tok) return null;
  const m = await getJSON(urlBroadcast(env, `trimiteri/${id}.json`)).catch(() => null);
  return m && m.incomplet && m.tok === String(tok) ? Object.assign({ id }, m) : null;
}
async function trimiteFisier(request, env) {
  let c; try { c = await request.json(); } catch (e) { return { status: 413, corp: { ok: false, eroare: 'Fișierul e prea mare sau s-a trimis greșit.' } }; }
  const m = await _trimiteMeta(env, c.id, c.tok);
  if (!m) return { status: 404, corp: { ok: false, eroare: 'Trimiterea nu mai există. Începe din nou.' } };
  const k = Number(c.k);
  if (!(k >= 0 && k < (m.fisiere || []).length)) return { status: 400, corp: { ok: false, eroare: 'Fișier greșit.' } };
  if (typeof c.date !== 'string' || c.date.length < 100) return { status: 400, corp: { ok: false, eroare: 'Fișier gol.' } };
  if (c.date.length > TRIMITE_MAX_FISIER) return { status: 413, corp: { ok: false, eroare: 'Fișierul e prea mare (cel mult 7 MB).' } };
  try { await _fbPut(env, `trimiteriFisiere/${m.id}/${k}`, c.date); }
  catch (e) { return { status: 502, corp: { ok: false, eroare: 'Nu s-a putut salva fișierul. (' + e.message + ')' } }; }
  return { status: 200, corp: { ok: true, k } };
}
async function trimiteGata(request, env) {
  let c; try { c = await request.json(); } catch (e) { return { status: 400, corp: { ok: false } }; }
  const m = await _trimiteMeta(env, c.id, c.tok);
  if (!m) return { status: 404, corp: { ok: false, eroare: 'Trimiterea nu mai există. Începe din nou.' } };
  const u = urlBroadcast(env, `trimiteriFisiere/${m.id}.json`);
  const are = await getJSON(u + (u.includes('?') ? '&' : '?') + 'shallow=true').catch(() => null) || {};
  const lipsa = (m.fisiere || []).map((f, k) => k).filter(k => !are[k]);
  if (lipsa.length) return { status: 409, corp: { ok: false, lipsa, eroare: 'Lipsesc fișiere: ' + lipsa.map(k => k + 1).join(', ') } };
  await _fbPut(env, `trimiteri/${m.id}/incomplet`, null);
  await _fbPut(env, `trimiteri/${m.id}/tok`, null);
  let altii = 0;
  try {
    const toate = await getJSON(urlBroadcast(env, 'trimiteri.json')) || {};
    const cheie = x => `${x.tip}|${x.baza || ('~' + String(x.bazaNume || '').toLowerCase())}|${x.luna || ''}`;
    altii = new Set(Object.values(toate).filter(x => x && !x.incomplet && cheie(x) === cheie(m) && x.nr !== m.nr).map(x => x.nr)).size;
  } catch (e) {}
  const ce = m.tip === 'rep' ? 'Repartizarea' + (m.luna ? ' pe ' + m.luna : '') : m.tip === 'ind' ? 'Indicatori de ore' : 'Fișiere';
  await _anuntaAdminii(env, '📥 Foaie trimisă', `${ce} · ${m.bazaNume || m.baza} · de la ${m.nr} (${(m.fisiere || []).length} fișiere)`, 'trimiteri').catch(() => 0);
  return { status: 200, corp: { ok: true, id: m.id, altii } };
}

// [15.38] Fișierele primite de la colegi și foile urcate se păstrează 60 de zile
// (nu se mai șterg la descărcare sau la „Gata”), ca să le poți deschide din nou.
const PASTRARE_ZILE = 60, INC_CALE = 'repIncarcate', INC_FIS = 'repIncarcateFisiere';
// Ce a rămas uitat: fișiere mai vechi de 60 de zile, rapoarte de 60.
async function _curataTrimiteri(env, log) {
  const azi = _aziRo();
  try {
    if ((await getJSON(urlBroadcast(env, 'config/curatat.json'))) === azi) return;
    await _fbPut(env, 'config/curatat', azi);
    const t = await getJSON(urlBroadcast(env, 'trimiteri.json')) || {};
    let n = 0;
    const sterg = {};   // [5.2] toate ștergerile într-o singură cerere, nu câte una
    for (const [id, x] of Object.entries(t)) {
      if (x && x.la && (Date.now() - x.la > PASTRARE_ZILE * 864e5 || (x.incomplet && Date.now() - x.la > 864e5))) { sterg[`trimiteriFisiere/${id}`] = null; sterg[`trimiteri/${id}`] = null; n++; }
    }
    // [15.38] foile urcate (PDF / JSON), păstrate tot PASTRARE_ZILE
    const inc = await getJSON(urlBroadcast(env, `${INC_CALE}.json`)).catch(() => null) || {};
    for (const [id, x] of Object.entries(inc)) if (!x || !x.la || Date.now() - x.la > PASTRARE_ZILE * 864e5) { sterg[`${INC_CALE}/${id}`] = null; sterg[`${INC_FIS}/${id}`] = null; n++; }
    const r = await getJSON(urlBroadcast(env, 'raportOre.json')) || {};
    for (const [id, x] of Object.entries(r)) {
      if (x && x.la && Date.now() - x.la > 60 * 864e5) { sterg[`raportOre/${id}`] = null; sterg[`raportOrePoza/${id}`] = null; n++; }
    }
    const er = await getJSON(urlBroadcast(env, 'erori.json')) || {};
    for (const [id, x] of Object.entries(er)) if (!x || !x.ultima || Date.now() - x.ultima > 30 * 864e5) { sterg[`erori/${id}`] = null; n++; }
    // [2.3] jurnalul adminului 2: 90 de zile
    const jr = await getJSON(urlBroadcast(env, ADM2_JURNAL + '.json')).catch(() => null) || {};
    for (const [nrA, intrari] of Object.entries(jr)) {
      for (const [id, x] of Object.entries(intrari || {})) if (!x || !x.la || Date.now() - x.la > 90 * 864e5) { sterg[`${ADM2_JURNAL}/${nrA}/${id}`] = null; n++; }
    }
    sterg['limite'] = null;
    await _fbPatch(env, '', sterg);
    if (n) log(`Curățenie: ${n} trimiteri/rapoarte vechi șterse`);
  } catch (e) { log('Curățenie: ' + e.message); }
}


// ══════════════════════════════════════════════════════════════
// [1.6] ERORI RAPORTATE · SCRIE-I ADMINULUI · DATELE MELE · ȘTERGERE DUPĂ 6 LUNI
// ══════════════════════════════════════════════════════════════
const ERORI_NORMALE = /Failed to fetch|NetworkError|Load failed|AbortError|aborted|timeout|network connection was lost|Internet|offline|ERR_INTERNET|QuotaExceeded|Failed to update a ServiceWorker|error occurred when fetching the script|sw\.js load failed|Indexed Database server lost|Java object is gone|sendDataToNative/i;   // [4.1] iPhone în fundal, browsere Android cu punte proprie   // [3.8] actualizarea service worker-ului pe semnal slab
// [2.7] Limită pe zi și pe rețea (IP-ul nu se păstrează — doar o amprentă scurtă).
// Limitele pe telefon se ocoleau schimbând identificatorul trimis.
function _ipCheie(request) { return 'i' + _hashScurt(String(request.headers.get('CF-Connecting-IP') || 'necunoscut')); }
function _hashScurt(t) { let h = 5381; for (let i = 0; i < t.length; i++) h = ((h << 5) + h + t.charCodeAt(i)) >>> 0; return h.toString(36); }
async function raportEroare(request, env) {
  let c; try { c = await request.json(); } catch (e) { return { status: 400, corp: { ok: false } }; }
  const msg = _txt(c.msg, 300), src = _txt(c.src, 60).replace(/[^\w.$<> -]/g, '');
  if (!msg || /^Script error\.?$/i.test(msg)) return { status: 200, corp: { ok: true, sarit: true } };
  const dev = String(c.dev || '').replace(/[^a-zA-Z0-9-]/g, '').slice(0, 64) || 'anonim';
  if (!(await _limitaZi(env, 'eroare', dev.slice(0, 40), 30))) return { status: 200, corp: { ok: true, sarit: true } };
  if (!(await _limitaZi(env, 'eroare-ip', _ipCheie(request), 60))) return { status: 200, corp: { ok: true, sarit: true } };
  const cheie = 'e' + _hashScurt(msg.replace(/\d+/g, '#').slice(0, 160) + '|' + src);
  const cale = `erori/${cheie}`;
  let e = null; try { e = await getJSON(urlBroadcast(env, cale + '.json')); } catch (x) {}
  const acum = Date.now();
  const tel = _txt(dev, 12);
  const nou = e || { msg, src, prima: acum, n: 0, tel: {}, normal: ERORI_NORMALE.test(msg) };
  nou.ultima = acum; nou.n = (nou.n || 0) + 1;
  nou.stack = _txt(c.stack, 600) || nou.stack || '';
  nou.tel = nou.tel || {};
  if (Object.keys(nou.tel).length < 60 || nou.tel[tel])
    nou.tel[tel] = { nr: nrCurat(c.nr), v: _txt(c.v, 10), plat: _txt(c.plat, 20), dep: _txt(c.dep, 20), la: acum };
  delete nou.rezolvat;
  try { await _fbPut(env, cale, nou); } catch (x) { return { status: 502, corp: { ok: false } }; }
  const telefoane = Object.keys(nou.tel).length;
  if (telefoane >= 3 && !nou.normal && !nou.anuntat) {
    await _fbPut(env, cale + '/anuntat', acum).catch(() => {});
    await _anuntaAdminii(env, '🐞 Eroare la ' + telefoane + ' telefoane', msg.slice(0, 120), 'erori').catch(() => 0);
  }
  return { status: 200, corp: { ok: true } };
}
async function mesajAdmin(request, env) {
  let c; try { c = await request.json(); } catch (e) { return { status: 400, corp: { ok: false, eroare: 'JSON invalid' } }; }
  const nr = nrCurat(c.nr), dev = String(c.dev || '').replace(/[^a-zA-Z0-9-]/g, '').slice(0, 64);
  // [15.04] și cel „în așteptare” îi poate scrie adminului (doar scrie: conversația numărului rămâne a proprietarului)
  const _ast1504 = !(await _dispInregistrat(env, nr, dev)) && await _dispAsteapta(env, nr, dev);
  if (!_ast1504 && !(await _dispInregistrat(env, nr, dev))) return { status: 403, corp: { ok: false, eroare: 'Telefonul nu e înregistrat pe numărul ăsta.' } };
  const text = String(c.text == null ? '' : c.text).replace(/[\u0000-\u0009\u000b-\u001f]/g, ' ').trim().slice(0, 1000);   // rândurile noi rămân
  if (text.length < 3) return { status: 400, corp: { ok: false, eroare: 'Scrie mesajul.' } };
  if (!(await _limitaZi(env, 'mesaj', _ast1504 ? 'a' + dev.slice(0, 30) : nr, _ast1504 ? 3 : 5))) return { status: 429, corp: { ok: false, eroare: `Ai trimis deja ${_ast1504 ? 3 : 5} mesaje azi. Încearcă mâine.` } };
  const id = _id12();
  const _ma = { nr, text, la: Date.now(), dep: _txt(c.dep, 20), v: _txt(c.v, 10), fel: ['problema', 'idee', 'altceva'].includes(c.fel) ? c.fel : 'altceva', ...(_ast1504 ? { ast: 1, d: dev } : {}) };
  if (_ast1504) {   // [16.56] firul cu telefonul în așteptare: un singur card la Rezolvă, cu toată discuția
    await _astcAdauga(env, nr, dev, 'c', text).catch(() => {});
    const vechi = await getJSON(urlBroadcast(env, 'mesajeAdmin.json')).catch(() => null) || {};
    for (const [k, x] of Object.entries(vechi)) if (x && x.ast && x.d === dev && nrCurat(x.nr) === nr) await _fbPut(env, `mesajeAdmin/${k}`, null).catch(() => {});
  }
  await _fbPut(env, `mesajeAdmin/${id}`, _ma);
  if (!_ast1504) await _convDinMesajAdmin(env, id, _ma).catch(() => {});   // [15.33] apare imediat și la Mesaje
  await _anuntaAdminii(env, '✉️ Mesaj de la ' + nr, text.slice(0, 120), 'mesaj-admin').catch(() => 0);
  return { status: 200, corp: { ok: true } };
}
// ══ [3.8] CONVERSAȚII PRIVATE ADMIN ↔ COLEG ═══════════════════════════════
// Stau sub adminJetoane (nod închis în regulile Firebase), deci nu le poate
// citi nimeni direct: doar worker-ul, pentru telefonul înregistrat pe număr
// și pentru admini. Mesajele mai vechi de 60 de zile se șterg singure.
const CONV = 'adminJetoane/_conv';
const CONVF = 'adminJetoane/_convF';   // [7.0] fișierele din conversații (poze, PDF), separat de mesaje
const _CONVF_TIP = ['image/jpeg', 'image/png', 'image/webp', 'application/pdf'];
// fișier trimis de telefon: { nume, tip, d (base64, fără „data:…,”), w?, h? }
function _convFisierValid(f) {
  if (!f || typeof f !== 'object') return null;
  const tip = String(f.tip || ''), d = String(f.d || '');
  if (!_CONVF_TIP.includes(tip)) return { eroare: 'Se pot trimite doar poze și PDF-uri.' };
  if (!d || !/^[A-Za-z0-9+/]+={0,2}$/.test(d)) return { eroare: 'Fișier stricat.' };   // [7.3] tot șirul, nu doar începutul
  if (d.length > 7000000) return { eroare: 'Fișierul e prea mare (peste 5 MB).' };
  const nume = String(f.nume || (tip === 'application/pdf' ? 'document.pdf' : 'poza.jpg')).replace(/[\u0000-\u001f\/\\]/g, ' ').trim().slice(0, 80) || 'fisier';
  return { nume, tip, d, kb: Math.round(d.length * 0.75 / 1024), w: Number(f.w) || 0, h: Number(f.h) || 0 };
}
async function _convPuneFisier(env, nr, f) {
  const id = _id12();
  await _fbPut(env, `${CONVF}/${nr}/${id}`, { d: f.d, tip: f.tip, nume: f.nume, la: Date.now() });
  return { id, nume: f.nume, tip: f.tip, kb: f.kb, ...(f.w ? { w: f.w, h: f.h } : {}) };
}
async function _convStergeTot(env, nr) {
  await _fbPut(env, `${CONV}/${nr}`, null).catch(() => {});
  await _fbPut(env, `${CONVF}/${nr}`, null).catch(() => {});
}
const CONV_ZILE = 60;
const _convText = t => String(t == null ? '' : t).replace(/[\u0000-\u0009\u000b-\u001f]/g, ' ').trim().slice(0, 1000);
async function _convIa(env, nr) { return (await getJSON(urlBroadcast(env, `${CONV}/${nr}.json`))) || null; }
function _convMesaje(c) {
  const prag = Date.now() - CONV_ZILE * 864e5;
  return Object.entries((c && c.m) || {}).map(([id, x]) => Object.assign({ id }, x))
    .filter(x => x && (x.t || x.f) && Number(x.la) > prag).sort((a, b) => a.la - b.la);
}
async function _convAdauga(env, nr, de, text, fis) {
  const la = Date.now(), id = _id12();
  await _fbPut(env, `${CONV}/${nr}/m/${id}`, { de, t: text || '', la, ...(fis ? { f: fis } : {}) });
  await _fbPut(env, `${CONV}/${nr}/ultim`, la);
  await _fbPut(env, `${CONV}/${nr}/${de === 'c' ? 'nouA' : 'nouC'}`, la);
  // curățenie: mesajele de peste 60 de zile din conversația asta
  try {
    const c = await _convIa(env, nr), prag = la - CONV_ZILE * 864e5;
    for (const [k, x] of Object.entries((c && c.m) || {})) if (!x || Number(x.la) < prag) {
      await _fbPut(env, `${CONV}/${nr}/m/${k}`, null).catch(() => {});
      if (x && x.f && x.f.id) await _fbPut(env, `${CONVF}/${nr}/${x.f.id}`, null).catch(() => {});   // [7.0]
    }
  } catch (e) {}
  return { id, la };
}
// [15.33] Un mesaj din „Scrie-i adminului” intră imediat și în conversația cu el (la Mesaje),
// nu doar când adminul deschide conversația. Înainte, după „mesaj citit” dispărea de tot:
// cardul de la Rezolvă se ștergea, iar în conversație nu ajunsese niciodată.
async function _convDinMesajAdmin(env, id, x) {
  const nr = nrCurat(x && x.nr); if (!nr || !x.text || x.cerere || x.ast) return;
  const k = 'ma' + String(id).replace(/[^a-z0-9]/g, ''), la = Number(x.la) || Date.now();
  await _fbPut(env, `${CONV}/${nr}/m/${k}`, { de: 'c', t: _convText(x.text), la });
  const ult = Number(await getJSON(urlBroadcast(env, `${CONV}/${nr}/ultim.json`)).catch(() => 0)) || 0;
  if (la > ult) await _fbPut(env, `${CONV}/${nr}/ultim`, la).catch(() => {});
  const nouA = Number(await getJSON(urlBroadcast(env, `${CONV}/${nr}/nouA.json`)).catch(() => 0)) || 0;
  if (la > nouA) await _fbPut(env, `${CONV}/${nr}/nouA`, la).catch(() => {});
}
// ══ [16.56] CONVERSAȚIA CU TELEFONUL „ÎN AȘTEPTARE” ═══════════════════════
// Cât numărul e în așteptare, discuția stă pe telefonul acela (nu în conversația numărului, pe care
// o vede proprietarul). La aprobare trece toată în Mesaje → Conversație; la respingere se șterge.
const ASTC = 'adminJetoane/_astConv', ASTC_ZILE = 30;
async function _astcAdauga(env, nr, dev, de, t) {
  if (!nr || !dev) return;
  const la = Date.now();
  await _fbPut(env, `${ASTC}/${nr}/${dev}/${de}${la}${_id12().slice(0, 4)}`, { de, t: _convText(t), la });
}
async function _astcFir(env, nr, dev) {
  if (!nr || !dev) return [];
  const d = await getJSON(urlBroadcast(env, `${ASTC}/${nr}/${dev}.json`)).catch(() => null) || {};
  const prag = Date.now() - ASTC_ZILE * 864e5;
  return Object.values(d).filter(x => x && x.t && Number(x.la) > prag).map(x => ({ de: x.de === 'a' ? 'a' : 'c', t: String(x.t), la: Number(x.la) })).sort((a, b) => a.la - b.la).slice(-40);
}
async function _astcMuta(env, nr, dev) {
  const fir = await _astcFir(env, nr, dev);
  if (fir.length) {
    const cv = await _convIa(env, nr).catch(() => null), are = _convMesaje(cv);
    let max = 0;
    for (const m of fir) {
      max = Math.max(max, m.la);
      if (are.some(x => x.de === m.de && String(x.t || '').slice(0, 150) === m.t.slice(0, 150))) continue;   // era deja acolo
      await _fbPut(env, `${CONV}/${nr}/m/as${m.la}${m.de}`, { de: m.de, t: m.t, la: m.la }).catch(() => {});
    }
    const g = async k => Number(await getJSON(urlBroadcast(env, `${CONV}/${nr}/${k}.json`)).catch(() => 0)) || 0;
    for (const k of ['ultim', 'cititA', 'cititC']) if (max > await g(k)) await _fbPut(env, `${CONV}/${nr}/${k}`, max).catch(() => {});   // vechi = deja citite de amândoi
  }
  await _fbPut(env, `${ASTC}/${nr}/${dev}`, null).catch(() => {});
  const d = await getJSON(urlBroadcast(env, 'mesajeAdmin.json')).catch(() => null) || {};   // cardurile lui de la Rezolvă nu mai sunt „în așteptare”
  for (const [k, x] of Object.entries(d)) if (x && x.ast && x.d === dev && nrCurat(x.nr) === nr) await _fbPut(env, `mesajeAdmin/${k}`, null).catch(() => {});
  return fir.length;
}
// [16.56] O singură dată: întrebările trimise din ecranul „în așteptare” de colegii aprobați între timp
// (au rămas doar în „Rezolvate recent”) intră în conversațiile lor.
async function _convRecupereazaAst(env) {
  if (await getJSON(urlBroadcast(env, 'adminJetoane/_convRecuperat1656.json')).catch(() => true)) return;
  const d = await getJSON(urlBroadcast(env, `${REZ_CALE}.json`)).catch(() => null) || {};
  const aprobati = new Set(Object.values(d).filter(x => x && x.nr && /aprobat/.test(String(x.ce || '')) && !/respins/.test(String(x.ce || ''))).map(x => nrCurat(x.nr)));
  for (const [id, x] of Object.entries(d)) {
    if (!x || !x.nr || !x.citat || !/^mesaj/.test(String(x.ce || ''))) continue;
    const nr = nrCurat(x.nr); if (!nr || !aprobati.has(nr)) continue;
    const t = _convText(x.citat), cv = await _convIa(env, nr).catch(() => null);
    if (_convMesaje(cv).some(m => m.de === 'c' && String(m.t || '').slice(0, 150) === t.slice(0, 150))) continue;
    const la = Number(x.la) || Date.now();
    await _fbPut(env, `${CONV}/${nr}/m/mr${String(id).replace(/[^a-z0-9]/gi, '').slice(0, 20)}`, { de: 'c', t, la }).catch(() => {});
    const ult = Number(await getJSON(urlBroadcast(env, `${CONV}/${nr}/ultim.json`)).catch(() => 0)) || 0;
    if (la > ult) await _fbPut(env, `${CONV}/${nr}/ultim`, la).catch(() => {});
  }
  await _fbPut(env, 'adminJetoane/_convRecuperat1656', Date.now()).catch(() => {});
}
// [15.33] O singură dată: mesajele citite înainte de 15.33 (au rămas doar în „Rezolvate recent”, 30 de zile) intră în conversații.
async function _convRecupereazaCitite(env) {
  if (await getJSON(urlBroadcast(env, 'adminJetoane/_convRecuperat1533.json')).catch(() => true)) return;
  const d = await getJSON(urlBroadcast(env, `${REZ_CALE}.json`)).catch(() => null) || {};
  for (const [id, x] of Object.entries(d)) {
    if (!x || !x.nr || !x.citat || !/^mesaj/.test(String(x.ce || ''))) continue;
    const nr = nrCurat(x.nr), k = 'mr' + String(id).replace(/[^a-z0-9]/gi, '').slice(0, 20);
    if (!nr) continue;
    const t = _convText(x.citat), cv = await _convIa(env, nr).catch(() => null);
    if (_convMesaje(cv).some(m => m.de === 'c' && String(m.t || '').slice(0, 150) === t.slice(0, 150))) continue;   // era deja în conversație
    await _fbPut(env, `${CONV}/${nr}/m/${k}`, { de: 'c', t, la: Number(x.la) || Date.now() }).catch(() => {});
    const ult = Number(await getJSON(urlBroadcast(env, `${CONV}/${nr}/ultim.json`)).catch(() => 0)) || 0;
    if ((Number(x.la) || 0) > ult) await _fbPut(env, `${CONV}/${nr}/ultim`, Number(x.la)).catch(() => {});
  }
  await _fbPut(env, 'adminJetoane/_convRecuperat1533', Date.now()).catch(() => {});
}
// Mesajele lui din „Scrie-i adminului” intră în fir, ca să se vadă de la ce a pornit.
// [16.35] mesajele lui din „Scrie-i adminului” sunt deja în conversație: când adminul îi răspunde acolo
// sau o marchează „Rezolvat”, dispar și din „De rezolvat” (apăreau de două ori și trebuiau închise de două ori)
async function _convInchideMesajeAdmin(env, nr) {
  const d = await getJSON(urlBroadcast(env, 'mesajeAdmin.json')).catch(() => null) || {};
  for (const [id, x] of Object.entries(d))
    if (x && !x.cerere && !x.ast && nrCurat(x.nr) === nr && x.text) await _fbPut(env, `mesajeAdmin/${id}`, null).catch(() => {});
}
async function _convAduMesajeAdmin(env, nr) {
  const d = await getJSON(urlBroadcast(env, 'mesajeAdmin.json')).catch(() => null) || {};
  for (const [id, x] of Object.entries(d)) {
    if (!x || x.cerere || x.ast || nrCurat(x.nr) !== nr || !x.text) continue;   // [16.56] nu și cele din „în așteptare”
    await _fbPut(env, `${CONV}/${nr}/m/ma${String(id).replace(/[^a-z0-9]/g, '')}`, { de: 'c', t: _convText(x.text), la: Number(x.la) || Date.now() }).catch(() => {});
  }
}
// ══════════════════════════════════════════════════════════════
// [4.2] CINE E ÎN CHAT. Chatul (Firestore) ține doar numele ales și un id
// anonim. Telefonul ne spune aici „id-ul meu de chat e X, numele Y”, cu
// numărul și telefonul lui înregistrat. Legătura stă în nodul închis, unde
// ajunge doar panoul de admin.
// ══════════════════════════════════════════════════════════════
const CHATN = 'adminJetoane/_chatNume', CHATU = 'adminJetoane/_chatUid';
const OBS = 'adminJetoane/_obs';   // [15.25] observațiile adminului, pe număr
const VERIF = 'adminJetoane/_verif';   // [16.10] colegi verificați cu legitimația (doar adminii văd)
const STERSE = 'adminJetoane/_sterse';   // [15.26] cine și-a șters singur datele: când și de pe ce telefoane
async function chatNumeLeaga(request, env) {
  if (request.method !== 'POST') return { status: 405, corp: { ok: false, eroare: 'Doar POST' } };
  let c; try { c = await request.json(); } catch (e) { return { status: 400, corp: { ok: false, eroare: 'JSON invalid' } }; }
  const nr = nrCurat(c.nr), dev = String(c.dev || '').replace(/[^a-zA-Z0-9-]/g, '').slice(0, 64);
  // [16.61] telefonul și-a pierdut numele din chat (memorie ștearsă / cont de chat nou): i-l dăm înapoi,
  // doar dacă telefonul e chiar înregistrat pe număr — așa nu mai e întrebat de fiecare dată
  if (c.cere) {
    if (!nr || !(await _dispInregistrat(env, nr, dev))) return { status: 200, corp: { ok: true, nume: '' } };
    const v = await getJSON(urlBroadcast(env, `${CHATN}/${nr}.json`)).catch(() => null);
    return { status: 200, corp: { ok: true, nume: (v && v.nume) ? String(v.nume).slice(0, 40) : '' } };
  }
  const uid = String(c.uid || '').replace(/[^A-Za-z0-9]/g, '').slice(0, 64);
  const nume = String(c.nume || '').replace(/[\u0000-\u001f]/g, ' ').trim().slice(0, 40) || 'Anonim';   // [15.02] și cei fără nume
  if (!uid) return { status: 400, corp: { ok: false, eroare: 'Lipsesc date.' } };
  const acum = Date.now();
  // [15.02] Fără număr de serviciu, sau cu un număr pe care telefonul NU e înregistrat: înainte nu se scria
  // nimic, iar „Cine e” rămânea „nu știu”. Acum ținem minte ce știm, marcat „neconfirmat”. O legătură
  // confirmată nu e înlocuită niciodată de una neconfirmată (oricine poate trimite orice uid).
  if (!nr || !(await _dispInregistrat(env, nr, dev))) {
    if (!(await _limitaZi(env, 'chatnume-ip', _ipCheie(request), 40))) return { status: 429, corp: { ok: false } };
    const ex = await getJSON(urlBroadcast(env, `${CHATU}/${uid}.json`)).catch(() => null);
    if (ex && ex.nr && !ex.neconfirmat) return { status: 200, corp: { ok: true, neconfirmat: true } };
    const t = (x, n) => String(x == null ? '' : x).replace(/[^\w .\-ăâîșțĂÂÎȘȚ]/g, '').slice(0, n);
    await _fbPut(env, `${CHATU}/${uid}`, { neconfirmat: true, nr: nr || '', nume, la: acum, dep: String(c.dep || '').replace(/[^a-z_]/g, '').slice(0, 20),
      v: t(c.v, 10), plat: t(c.plat, 12), inst: c.inst === true, dev: dev.slice(0, 12) });
    return { status: 200, corp: { ok: true, neconfirmat: true } };
  }
  const v = await getJSON(urlBroadcast(env, `${CHATN}/${nr}.json`)).catch(() => null) || {};
  const vechi = Object.assign({}, v.vechi || {});
  if (v.nume && v.nume !== nume) {
    vechi[String(v.la || acum)] = v.nume;
    const k = Object.keys(vechi).sort((a, b) => Number(b) - Number(a));
    for (const x of k.slice(5)) delete vechi[x];
  }
  const dep = String(c.dep || '').replace(/[^a-z_]/g, '').slice(0, 20);
  await _fbPut(env, `${CHATN}/${nr}`, { nume, uid, la: acum, dep, vechi });
  await _fbPut(env, `${CHATU}/${uid}`, { nr, la: acum });
  return { status: 200, corp: { ok: true } };
}

// ══════════════════════════════════════════════════════════════
// [4.6] MERS LIVE. Pozițiile vehiculelor și sosirile din stații vin de la
// serverul folosit de info.stb.ro (maps.mo-bi.ro). Worker-ul le cere o dată
// la ~12 secunde pentru toți colegii (memorie în worker) și trimite telefonului
// doar ce îi trebuie: vehiculele unei linii sau sosirile dintr-o stație.
// ══════════════════════════════════════════════════════════════
const MOBI = 'https://maps.mo-bi.ro/api';
const MOBI_HDR = { 'Accept': 'application/json, text/plain, */*', 'User-Agent': 'Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0 Mobile Safari/537.36', 'Referer': 'https://info.stb.ro/' };
let _liveBus = { t: 0, v: null, p: null }, _liveSos = new Map(), _liveUltLinie = new Map(), _liveRaw = [];   // [9.1] [9.2]
// [7.8] A doua listă de la același server (o folosește și proiectul NexTB): pentru fiecare
// număr de înmatriculare dă codul vehiculului din evidența STB (th_id) și câți călători are.
// La tramvaiele noi (Astra Imperio) codul din poziții e al aparatului GPS, nu numărul de parc.
let _liveDs = { t: 0, m: null, p: null, err: '' };
const _plNorm = x => String(x || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
async function _liveDataset() {
  if (_liveDs.m && Date.now() - _liveDs.t < 30000) return _liveDs.m;
  if (_liveDs.p) return _liveDs.p;
  _liveDs.p = (async () => {
    try {
      const r = await fetch(MOBI + '/dataset', { headers: MOBI_HDR, cf: { cacheTtl: 20, cacheEverything: true } });
      if (!r.ok) throw new Error('dataset ' + r.status);
      const d = await r.json(), m = new Map();
      _liveDs.mostra = JSON.stringify(Array.isArray(d) ? d.slice(0, 2) : d).slice(0, 1500);   // [7.9] pentru verificare
      _liveDs.n0 = Array.isArray(d) ? d.length : -1;
      for (const x of (Array.isArray(d) ? d : [])) {
        const vv = (x && x.vehicle && x.vehicle.vehicle) || {}, pl = _plNorm(vv.license_plate || vv.licensePlate);
        if (!pl) continue;
        const th = Number(vv.th_id) || 0, ob = x.vehicle.passenger_info && x.vehicle.passenger_info.on_board;
        m.set(pl, { t: th > 0 ? th : 0, o: Number.isFinite(Number(ob)) && ob !== null ? Number(ob) : null });
      }
      _liveDs = { t: Date.now(), m, p: null, err: '', mostra: _liveDs.mostra, n0: _liveDs.n0, raw: Array.isArray(d) ? d : [] };   // [9.2] raw: pentru /live/test?la=&lo=
      return m;
    } catch (e) {
      _liveDs = { t: Date.now() - 20000, m: _liveDs.m || new Map(), p: null, err: String(e.message || e).slice(0, 80) };   // reîncercăm peste ~10 s
      return _liveDs.m;
    }
  })();
  try { return await _liveDs.p; } finally { _liveDs.p = null; }
}
const _eIlfov = n => /^IF\d{2,3}[A-Z]{3}$/.test(_plNorm(n));   // [21.4]
async function _liveVehicule() {
  if (_liveBus.v && Date.now() - _liveBus.t < 8000) return _liveBus.v;
  if (_liveBus.p) return _liveBus.p;
  _liveBus.p = (async () => {
    const [r, ds] = await Promise.all([
      fetch(MOBI + '/busData', { headers: MOBI_HDR, cf: { cacheTtl: 10, cacheEverything: true } }),
      _liveDataset().catch(() => new Map())   // [7.8] dacă lista a doua nu merge, Mers live merge ca înainte
    ]);
    if (!r.ok) throw new Error('mo-bi ' + r.status);
    const d = await r.json();
    _liveRaw = Array.isArray(d) ? d : [];   // [9.2]
    const lista = (Array.isArray(d) ? d : []).map(x => {
      const v = x && x.vehicle || {}, tr = v.trip || {}, vv = v.vehicle || {}, p = v.position || {};
      if (!isFinite(p.latitude) || !isFinite(p.longitude)) return null;
      return { r: tr.routeId != null ? String(tr.routeId) : '', d: tr.directionId != null ? Number(tr.directionId) : null,
        p: String(vv.label || vv.th_id || vv.id || ''), n: String(vv.licensePlate || vv.license_plate || ''),
        la: Math.round(p.latitude * 1e5) / 1e5, lo: Math.round(p.longitude * 1e5) / 1e5, ts: Number(v.timestamp) || 0, st: tr.startTime || '',
        ...(() => {   // [7.8] codul din evidență (lista a doua, după înmatriculare) și călătorii
          const e = ds.get(_plNorm(vv.licensePlate || vv.license_plate)), o = {};
          const t = (e && e.t) || (Number(vv.th_id) > 0 ? Number(vv.th_id) : 0);
          if (t && String(t) !== String(vv.label || vv.th_id || vv.id || '')) o.t = t;
          if (e && e.o != null) o.o = e.o;
          return o;
        })() };
    }).filter(Boolean);
    // [10.4] STB trimite unele tramvaie ale liniei 7 cu codul liniei de autobuz 135 (214):
    // 27.10, 4005 (B 02828) și B 02831, pe șinele liniei 7. Doar la numere de tramvai (B + 5 cifre),
    // autobuzele 135 adevărate au alt fel de număr și rămân neatinse.
    const trol = await _gpsTroleibuze();   // [18.2] un troleibuz dat pe o linie de tramvai: linia e greșită
    for (const x of lista) if (trol.has(_plNorm(x.n))) { x.tb = 1; if (_TRAM_RUTE.has(x.r)) x.r = ''; }
    // [21.4] autobuzele de Ilfov (IF 70 NFD) date de STB pe linii de tramvai (28.12: pe 11, 32, 5, 1, 25): treceau pe lângă șine și apăreau pe
    // linie, unele chiar cu număr de tramvai (codul GPS 2791 → „3890”). Autobuzele de înlocuire STB (B-301-STB) rămân.
    for (const x of lista) if (_TRAM_RUTE.has(x.r) && _eIlfov(x.n)) x.r = '';
    for (const x of lista) { const a = LV_COD_TRAM[x.r]; if (a && !x.tb && /^B\d{5}$/.test(_plNorm(x.n))) { x.r = a; x.corectat = 1; } }
    // [13.1] Tramvai dat de STB pe o linie pe care fizic NU e (ex. 163 dat pe 27, dar pe șinele liniei 7):
    // ținem minte liniile de tramvai pe ale căror șine este acum (≤ 40 m). /live?r= îl arată și acolo,
    // cu semnul „?” (neconfirmat) — unde liniile au șine comune nu putem ști sigur pe care e.
    try {
      const F = await _lvFormeIa();
      if (F) for (const x of lista) {
        if (!/^B\d{5}$/.test(_plNorm(x.n)) || !isFinite(x.la) || !isFinite(x.lo)) continue;
        if (x.tb) continue;   // [18.2]
        if (x.r && F[x.r]) continue;   // [13.2] STB îl dă pe o linie de tramvai: rămâne acolo (cerut de Mara — doar necunoscuții primesc „?”)
        // [14.10] troleibuzele (număr B + 5 cifre, ca tramvaiele) care merg pe aceeași stradă cu șinele nu sunt tramvaie
        if (x.r && _lvTipNume[String(GTFS_LINII[x.r] || '').toUpperCase()] === 11) continue;
        { const t = Number(x.t) || 0; if (t >= 5000 && t < 8000) continue; }
        let alt = Object.keys(F).filter(rid => rid !== x.r && _lvDistForma(F[rid], x.la, x.lo) <= 40);
        // [13.2] linia pe care a fost văzut ultima dată (40 min): dacă e tot pe șinele ei, rămâne doar acolo
        // (ex. 3871 la Piața Unirii, capăt comun 7 / 32: era pe 32 → doar pe 32)
        const ul = _liveUltLinie.get(x.p || x.n);
        if (ul && Date.now() - ul.t < 40 * 60000 && alt.includes(ul.r)) alt = [ul.r];
        // pe măsură ce merge, păstrăm doar liniile pe ale căror șine a fost tot timpul (ex. trece de
        // nodul unde se despart 1 și 10 → rămân 7 și 25)
        const km = _plNorm(x.n), pr = _lvAltMem.get(km);
        if (pr && Date.now() - pr.t < 15 * 60e3) { const ii = alt.filter(r => pr.s.includes(r)); if (ii.length) alt = ii; }
        if (alt.length) { x.alt = alt; _lvAltMem.set(km, { s: alt, t: Date.now() }); }
      }
      if (_lvAltMem.size > 3000) for (const [k, u] of _lvAltMem) if (Date.now() - u.t > 15 * 60e3) _lvAltMem.delete(k);
    } catch (e) {}
    // [10.4] numărul de vagon confirmat de Mara apare sigur, chiar dacă lipsește din tabelul flotei
    for (const x of lista) {
      const k = _plNorm(x.n), t = LV_PARC[k];
      if (t) { x.t = t; x.et = String(t); }
      if (LV_ETICHETA[k]) x.et = LV_ETICHETA[k];
    }
    // [9.1] La capăt de linie STB scoate cursa (fără linie) până pleacă iar: ținem minte
    // pe ce linie a fost văzut ultima dată fiecare vehicul (40 min) și îl dăm tot pe linia aceea.
    const acumM = Date.now();
    for (const x of lista) {
      const k = x.p || x.n; if (!k) continue;
      // [9.5] la tramvaie ținem minte doar liniile de tramvai (nu „102”/„97” date greșit la capăt)
      const bun = x.r && (_TRAM_RUTE.has(x.r) || !/^B\d{5}$/.test(_plNorm(x.n)));
      if (bun) _liveUltLinie.set(k, { r: x.r, d: x.d, t: acumM });
      else { const u = _liveUltLinie.get(k); if (u && acumM - u.t < 40 * 60000) { x.u = u.r; x.ud = u.d; } }
    }
    if (_liveUltLinie.size > 6000) for (const [k, u] of _liveUltLinie) if (acumM - u.t > 40 * 60000) _liveUltLinie.delete(k);
    _liveBus = { t: Date.now(), v: lista, p: null };
    return lista;
  })();
  try { return await _liveBus.p; } finally { _liveBus.p = null; }
}
// [5.2] Liniile din GTFS (cod → nume), ca /live/diag să arate ce coduri trimite STB
// care nu sunt în GTFS și ce linii n-au acum niciun vehicul.
// [10.4] numărul de vagon după înmatriculare, confirmat de Mara pe 27.10 (4005 din poze, 4010 spus de ea)
const LV_PARC = { B02828: 4005, B02831: 4010,
  // [16.99] tramvaie fără număr în evidența STB (21.12.2026), deduse din DOUĂ șiruri care se potrivesc: înmatricularea și codul
  // aparatului GPS stau exact între vecinii lor (ex. B15590 = 3854 · cod 2755, B15621 = 3857 · cod 2758 → B15591 · cod 2756 = 3855),
  // iar numărul e singurul din seria lui care nu apare la niciun alt tramvai
  // (și tabelul flotei dă aceleași numere)
  B15325: 3835, B15407: 3841, B15591: 3855, B15615: 3856, B10012: 403, B02838: 4021,
  B15466: 417 };   // [17.0] confirmat de Mara pe 21.12 (codul GPS 2702)
// [10.4] etichetă forțată pe bulină (gol acum: necunoscutele apar oricum cu înmatricularea, din 10.5)
const LV_ETICHETA = {};
// [13.1] traseele liniilor de tramvai (din live.json-ul aplicației), în metri, pentru „pe ce șine e”
let _lvForme = { t: 0, v: null };
const _lvAltMem = new Map();
let _lvTipNume = {};
async function _lvFormeIa() {
  if (_lvForme.v && Date.now() - _lvForme.t < 6 * 3600e3) return _lvForme.v;
  if (!_lvForme.v && Date.now() - _lvForme.t < 10 * 60e3) return null;   // a crăpat recent
  try {
    const r = await fetch('https://programstb.com/live.json', { cf: { cacheTtl: 3600, cacheEverything: true } });
    const d = await r.json(), out = {};
    // [14.10] tipul fiecărei linii (0 tramvai, 11 troleibuz, 3 autobuz), după nume
    if (d && d.tip && typeof d.tip === 'object') { _lvTipNume = {}; for (const [n, t] of Object.entries(d.tip)) _lvTipNume[String(n).toUpperCase().replace(/^L/, '')] = Number(t); }
    for (const [rid, R] of Object.entries((d && d.r) || {})) {
      if (R.t !== 0) continue;
      out[rid] = Object.values(R.d || {}).map(x => (x.p || []).map(([la, lo]) => [lo * 79900, la * 111320]));
    }
    _lvForme = { t: Date.now(), v: out };
  } catch (e) { _lvForme = { t: Date.now(), v: _lvForme.v }; }
  return _lvForme.v;
}
function _lvDistForma(F, la, lo) {
  const px = lo * 79900, py = la * 111320; let best = 1e12;
  for (const p of F) for (let i = 0; i < p.length - 1; i++) {
    const ax = p[i][0], ay = p[i][1], bx = p[i + 1][0], by = p[i + 1][1];
    if (Math.min(ax, bx) - px > best || px - Math.max(ax, bx) > best || Math.min(ay, by) - py > best || py - Math.max(ay, by) > best) continue;
    const dx = bx - ax, dy = by - ay, L2 = dx * dx + dy * dy || 1e-9;
    const t = Math.max(0, Math.min(1, ((px - ax) * dx + (py - ay) * dy) / L2));
    const d = Math.hypot(px - ax - t * dx, py - ay - t * dy); if (d < best) best = d;
  }
  return best;
}
const LV_COD_TRAM = { '214': '69' };   // [10.4] cod greșit de la STB → linia de tramvai (214 = autobuz 135 → 69 = tramvai 7)
const _TRAM_RUTE = new Set(['68', '1013', '814', '69', '67', '54', '55', '63', '65', '66', '70', '57', '61', '915']);   // [9.4] 1 4 5 7 10 11 21 23 25 27 32 41 47 53
const GTFS_LINII = {"1013":"4","1015":"290","1037":"228","112":"382","113":"330","116":"282","117":"335","119":"605","121":"205","124":"162","126":"163","133":"178","134":"312","136":"311","137":"N113","139":"N112","140":"N111","141":"N110","143":"106","144":"105","145":"N119","146":"104","147":"N118","148":"103","149":"N117","150":"102","152":"N116","154":"N115","155":"N114","158":"221","159":"222","160":"223","165":"227","167":"N122","169":"N121","174":"N120","175":"185","180":"116","181":"117","183":"112","184":"381","186":"243","189":"246","191":"125","192":"N105","194":"N106","196":"N103","197":"N104","199":"N109","201":"301","202":"123","203":"304","204":"N107","207":"N108","208":"N101","209":"N102","210":"232","214":"135","217":"138","218":"139","228":"143","232":"253","233":"141","234":"331","235":"331B","245":"137","247":"97","365":"448","395":"477","404":"385","430":"City Tour","464":"343","54":"11","55":"21","57":"41","61":"47","620":"241","621":"655","63":"23","65":"25","66":"27","661":"619","67":"10","68":"1","69":"7","70":"32","72":"66","73":"79","732":"203","735":"N10","74":"96","75":"69","76":"93","78":"90","803":"322","804":"487","81":"62","812":"N1","814":"5","820":"484","821":"485","824":"101","825":"122","826":"168","827":"182","828":"196","829":"216","83":"86","830":"220","831":"226","832":"323","833":"368","835":"422","836":"423","837":"425","84":"61","843":"425B","844":"421","845":"424","848":"431","849":"432","85":"74","850":"433","851":"434","855":"441","856":"442","857":"443","858":"444","859":"446","86":"76","87":"85","874":"441B","884":"484B","887":"100","888":"478","889":"640","901":"483","902":"443B","910":"63","915":"53","916":"95","924":"72","925":"73","942":"627","952":"642","980":"301B","PV1_403":"403","PV1_405":"405","PV1_407":"407","PV1_408":"408","PV1_409":"409","PV1_409B":"409B","PV1_411":"411","PV1_412":"412","PV1_413":"413","PV1_416":"416","PV1_417":"417","PV1_418":"418","PV1_419":"419","PV1_426":"426","PV1_427":"427","PV1_428":"428","PV1_438":"438","PV1_439":"439","PV1_440":"440","PV1_447":"447","PV1_447B":"447B","PV1_449":"449","PV1_450":"450","PV1_451":"451","PV1_452":"452","PV1_454":"454","PV1_455":"455","PV1_457":"457","PV1_458":"458","PV1_459":"459","PV1_464":"464","PV1_465":"465","PV1_467":"467","PV1_468":"468","PV1_468B":"468B","PV1_472":"472","PV1_473":"473","PV1_475":"475","PV1_479":"479","PV1_480":"480","PV1_488":"488","PV2_429":"429","PV2_435":"435","PV2_436":"436","PV2_470":"470","PV2_476":"476","PV2_481":"481","PV2_482":"482","PV9_462":"462","PV9_466":"466"};
// ══════════════════════════════════════════════════════════════
// [5.6] ALERTE TPBI — fluxul public GTFS-Realtime „serviceAlerts”
// (devieri, întreruperi, lucrări). Vine în format protobuf; îl desfacem aici,
// fără biblioteci, doar câmpurile de care avem nevoie.
// ══════════════════════════════════════════════════════════════
const TPBI_ALERTE = 'https://gtfs.tpbi.ro/api/gtfs-rt/serviceAlerts';
const EFECT_RO = { 1: 'Întrerupere', 2: 'Circulație redusă', 3: 'Întârzieri mari', 4: 'Deviere', 5: 'Curse suplimentare', 6: 'Program modificat', 7: 'Alertă', 8: 'Alertă', 9: 'Stație mutată', 10: 'Informare', 11: 'Accesibilitate' };
function _pbCampuri(b, i, end) {   // [{ f, t, v }] — v: număr (varint/fix) sau [start, end] (bucată)
  const out = [];
  const varint = () => { let r = 0, m = 1, x; do { x = b[i++]; r += (x & 127) * m; m *= 128; } while (x & 128 && i < end); return r; };
  while (i < end) {
    const k = varint(), f = Math.floor(k / 8), t = k & 7;
    if (t === 0) out.push({ f, t, v: varint() });
    else if (t === 2) { const n = varint(); out.push({ f, t, v: [i, i + n] }); i += n; }
    else if (t === 1) { let r = 0; for (let j = 7; j >= 0; j--) r = r * 256 + b[i + j]; out.push({ f, t, v: r }); i += 8; }
    else if (t === 5) { out.push({ f, t, v: b[i] | b[i + 1] << 8 | b[i + 2] << 16 | (b[i + 3] << 24 >>> 0) }); i += 4; }
    else break;
  }
  return out;
}
const _pbTxt = (b, [a, z]) => new TextDecoder().decode(b.subarray(a, z));
function _pbTradus(b, r) {   // TranslatedString → textul (româna întâi)
  let txt = '', ro = '';
  for (const tr of _pbCampuri(b, r[0], r[1]).filter(x => x.f === 1 && x.t === 2)) {
    const c = _pbCampuri(b, tr.v[0], tr.v[1]);
    const t = c.find(x => x.f === 1 && x.t === 2), l = c.find(x => x.f === 2 && x.t === 2);
    const text = t ? _pbTxt(b, t.v) : '', lang = l ? _pbTxt(b, l.v).toLowerCase() : '';
    if (!txt) txt = text;
    if (!ro && (lang === 'ro' || lang.startsWith('ro'))) ro = text;
  }
  return ro || txt;
}
function _alerteDinProtobuf(b) {
  const lista = [];
  for (const ent of _pbCampuri(b, 0, b.length).filter(x => x.f === 2 && x.t === 2)) {
    const ce = _pbCampuri(b, ent.v[0], ent.v[1]);
    const id = ce.find(x => x.f === 1 && x.t === 2), al = ce.find(x => x.f === 5 && x.t === 2);
    if (!al) continue;
    const ca = _pbCampuri(b, al.v[0], al.v[1]);
    const a = { id: id ? _pbTxt(b, id.v) : '', rute: [], perioade: [], efect: 0, titlu: '', text: '' };
    for (const c of ca) {
      if (c.f === 1 && c.t === 2) { const p = _pbCampuri(b, c.v[0], c.v[1]); const s0 = p.find(x => x.f === 1), s1 = p.find(x => x.f === 2); a.perioade.push([s0 ? s0.v : 0, s1 ? s1.v : 0]); }
      else if (c.f === 5 && c.t === 2) { const p = _pbCampuri(b, c.v[0], c.v[1]); const r = p.find(x => x.f === 2 && x.t === 2); if (r) a.rute.push(_pbTxt(b, r.v)); }
      else if (c.f === 7 && c.t === 0) a.efect = c.v;
      else if (c.f === 10 && c.t === 2) a.titlu = _pbTradus(b, c.v);
      else if (c.f === 11 && c.t === 2) a.text = _pbTradus(b, c.v);
    }
    lista.push(a);
  }
  return lista;
}
function _alerteDinJson(d) {   // același flux, dacă vine ca JSON
  const tr = x => { const l = (x && x.translation) || []; const ro = l.find(t => /^ro/i.test(t.language || '')); return ((ro || l[0]) || {}).text || ''; };
  return ((d && (d.entity || d.entities)) || []).filter(e => e && e.alert).map(e => {
    const a = e.alert;
    return { id: String(e.id || ''), rute: (a.informedEntity || a.informed_entity || []).map(x => x.routeId || x.route_id).filter(Boolean).map(String),
      perioade: (a.activePeriod || a.active_period || []).map(p => [Number(p.start) || 0, Number(p.end) || 0]),
      efect: typeof a.effect === 'number' ? a.effect : ({ NO_SERVICE: 1, REDUCED_SERVICE: 2, SIGNIFICANT_DELAYS: 3, DETOUR: 4, ADDITIONAL_SERVICE: 5, MODIFIED_SERVICE: 6, OTHER_EFFECT: 7, UNKNOWN_EFFECT: 8, STOP_MOVED: 9, NO_EFFECT: 10, ACCESSIBILITY_ISSUE: 11 })[a.effect] || 0,
      titlu: tr(a.headerText || a.header_text), text: tr(a.descriptionText || a.description_text) };
  });
}
let _alerteCache = { t: 0, v: null };
async function alerteTpbi(env) {
  if (_alerteCache.v && Date.now() - _alerteCache.t < 120000) return _alerteCache.v;
  const r = await fetch(TPBI_ALERTE, { headers: { 'Accept': 'application/x-protobuf, application/json;q=0.5, */*' }, cf: { cacheTtl: 60, cacheEverything: true } });
  if (!r.ok) throw new Error('TPBI ' + r.status);
  const buf = new Uint8Array(await r.arrayBuffer());
  let lista;
  const inceput = String.fromCharCode(...buf.subarray(0, 1)).trim();
  if (inceput === '{') lista = _alerteDinJson(JSON.parse(new TextDecoder().decode(buf)));
  else lista = _alerteDinProtobuf(buf);
  const acum = Math.floor(Date.now() / 1000);
  lista = lista.filter(a => !a.perioade.length || a.perioade.some(([s0, s1]) => (!s0 || s0 <= acum + 86400) && (!s1 || s1 >= acum)))   // active acum sau de mâine
    .map(a => ({ ...a, linii: [...new Set(a.rute.map(r => GTFS_LINII[r]).filter(Boolean))], efectTxt: EFECT_RO[a.efect] || 'Alertă' }));
  // [6.1] ora la care a fost dată alerta: începutul oficial (dacă TPBI îl trimite), altfel prima dată când am văzut-o noi
  if (env && env.FB_URL) {
    try {
      const k = id => String(id).replace(/[.$#\[\]\/]/g, '_').slice(0, 120);
      const vechi = (await getJSON(urlBroadcast(env, 'adminJetoane/_alerteLa.json'))) || {};
      const nou = {}, acumMs = Date.now(); let schimbat = false;
      for (const a of lista) { if (!a.id) continue; const c = k(a.id); nou[c] = vechi[c] || acumMs; if (!vechi[c]) schimbat = true; }
      for (const c of Object.keys(vechi)) if (!(c in nou)) { if (acumMs - vechi[c] < 3 * 864e5) nou[c] = vechi[c]; else schimbat = true; }   // ținem 3 zile
      if (schimbat) await _fbPut(env, 'adminJetoane/_alerteLa', nou);
      for (const a of lista) if (a.id) a.vazutLa = nou[k(a.id)];
    } catch (e) { /* fără ora primei apariții, alertele merg mai departe */ }
  }
  for (const a of lista) {
    const st = (a.perioade || []).map(p => p[0]).filter(x => x && x <= acum).sort((x, y) => y - x)[0];
    a.dataLa = st ? st * 1000 : (a.vazutLa || null);
  }
  const v = { la: Date.now(), lista, brut: buf.length };
  _alerteCache = { t: Date.now(), v };
  return v;
}
// notificare: alertă nouă pe linia turei de azi sau de mâine (o singură dată pe alertă)
const _linieDinTura = t => { const x = String((t && (t.linie || t.text)) || '').trim().split(/\s+/)[0].toUpperCase(); return x.replace(/^L(?=\d)/, ''); };
async function trimiteAlerteLinii(env, toti, numere, now, vapid) {
  let al; try { al = await alerteTpbi(env); } catch (e) { return { trimise: 0, eroare: 'alerte TPBI: ' + e.message }; }
  // [6.0] „funcționează normal / circulă normal / reluat” nu e o problemă: fără notificare
  // [7.3] „nu circulă normal” / „nu a fost reluată” SUNT probleme; și cu ţ (sedilă)
  const NORMAL = /(?<!\bnu\s{1,3})(?:func[țţt]ioneaz[ăa]|circul[ăa])\s+normal|(?<!\bnu\s{1,3})(?:s-a|a\s+fost|au\s+fost)\s+reluat|revenit\S*\s+la\s+normal/i;
  const cuLinii = al.lista.filter(a => a.linii.length && !NORMAL.test((a.titlu || '') + ' ' + (a.text || ''))); if (!cuLinii.length) return { trimise: 0 };
  const maine = (() => { const [a, l, z] = now.data.split('-').map(Number); return new Date(Date.UTC(a, l - 1, z + 1)).toISOString().slice(0, 10); })();   // [7.3] corect și la schimbarea orei
  let trimise = 0; const marcaje = {}, erori = [];
  await peGrupuri(numere, async (nr) => {
    const u = toti[nr];
    if (!u || !abonamentele(u).length || u.alerteTura === false || !Array.isArray(u.ture)) return;
    const linii = new Set(u.ture.filter(t => t && (t.data === now.data || t.data === maine)).map(_linieDinTura).filter(Boolean));
    if (!linii.size) return;
    const vazute = Array.isArray(u.alerteVazute) ? u.alerteVazute : [];
    const noi = cuLinii.filter(a => a.id && !vazute.includes(a.id) && a.linii.some(l => linii.has(String(l).toUpperCase())));
    if (!noi.length) return;
    const a = noi[0], l = a.linii.find(x => linii.has(String(x).toUpperCase()));
    try {
      const rez = await trimiteToate(env, nr, u, JSON.stringify({ title: `⚠️ Linia ${l}: ${a.efectTxt}`, body: (a.titlu || a.text || '').slice(0, 180), tag: 'alerta-' + a.id, url: './?deschide=alerte', urgent: false, discret: true }), { TTL: 6 * 3600, urgency: 'normal' }, vapid);   // [5.8] mai puțin importantă decât tura: prioritate normală, fără să rămână fixată, vibrație scurtă
      if (!rez.trimise) return;
      marcaje[`${nr}/alerteVazute`] = vazute.concat(noi.map(x => x.id)).slice(-80);   // [7.4] ultimele 80 (o alertă de weekend nu mai revine)   // toate cele de acum: una singură pe rulare
      trimise++;
    } catch (e) { if (erori.length < 2) erori.push(`${nr}: ${e.statusCode || '-'} ${String(e.message || e).slice(0, 60)}`); }
  });
  await _marcajeScrie(env, 'push', marcaje);
  return { trimise, erori };
}
async function mersLiveDiag() {
  const v = await _liveVehicule(), pe = {};
  let fara = 0;
  for (const x of v) { if (!x.r) { fara++; continue; } (pe[x.r] = pe[x.r] || []).push(x); }
  const nec = Object.keys(pe).filter(r => !GTFS_LINII[r]).sort((a, b) => pe[b].length - pe[a].length);
  const goale = Object.keys(GTFS_LINII).filter(r => !pe[r]).map(r => GTFS_LINII[r]).sort((a, b) => (parseInt(a.replace(/\D/g, '')) || 0) - (parseInt(b.replace(/\D/g, '')) || 0));
  const f = n => n.toFixed(4);
  let t = `Vehicule: ${v.length} · fără linie: ${fara} · coduri de linie: ${Object.keys(pe).length}\n\n`;
  t += `CODURI CARE NU SUNT ÎN GTFS (${nec.length}):\n`;
  for (const r of nec) { const l = pe[r]; t += `• ${r}: ${l.length} veh. — ` + l.slice(0, 3).map(x => `${x.p} @ ${f(x.la)},${f(x.lo)} s${x.d}`).join(' | ') + '\n'; }
  t += `\nLINII DIN GTFS FĂRĂ NICIUN VEHICUL ACUM (${goale.length}):\n${goale.join(', ')}\n`;
  return t;
}
// [9.9] Pozițiile din fluxul oficial TPBI (GTFS-Realtime). Are linia CORECTĂ (cursa TRIP_LV_69_0_123 =
// linia 7, sensul 0) și numărul de parc (4017), chiar și când maps.mo-bi.ro dă tramvaiului „102” sau „N113”.
let _liveTp = { t: 0, v: null, p: null, err: '' };
// [10.4] La capăt de linie, între două curse, fluxul TPBI trimite tramvaiul FĂRĂ cursă (deci fără linie),
// iar aplicația STB îl arată totuși pe linie. Ținem minte ultima linie și ultimul sens văzute la fiecare
// vehicul și, cât stă fără cursă (cel mult 20 de minute), îl punem pe linia aceea, cu `capat: 1`.
// Doar din TPBI: codurile mo-bi de la capăt sunt greșite (102, N113…), de aici tramvaiele în plus din 9.1–9.5.
const _tpUlt = new Map(), TP_CAPAT_MAX = 20 * 60000;
function _tpCompleteaza(lista) {
  const acum = Date.now();
  for (const o of lista) {
    const k = o.id || o.lab || o.nr; if (!k) continue;
    if (o.r) { _tpUlt.set(k, { r: o.r, d: o.d, t: acum, la: o.la, lo: o.lo }); continue; }
    const u = _tpUlt.get(k);
    // plecat la depou (s-a îndepărtat de locul unde i s-a terminat cursa) → nu mai e pe linie
    const dep = u && isFinite(u.la) ? Math.hypot((o.la - u.la) * 111320, (o.lo - u.lo) * 79900) : 0;
    if (u && acum - u.t < TP_CAPAT_MAX && dep < 700) { o.r = u.r; if (o.d == null) o.d = u.d; o.capat = 1; }
  }
  if (_tpUlt.size > 5000) for (const [k, u] of _tpUlt) if (acum - u.t > TP_CAPAT_MAX) _tpUlt.delete(k);
  return lista;
}
function _tpParse(buf) {
  const lista = [];
  const fl = v => { const dv = new DataView(new ArrayBuffer(4)); dv.setUint32(0, v >>> 0, true); return Math.round(dv.getFloat32(0, true) * 1e5) / 1e5; };
  if (buf[0] === 0x7b) {
    const d = JSON.parse(new TextDecoder().decode(buf));
    for (const e of (d.entity || d.entities || [])) { const v = e.vehicle; if (!v) continue; const t = v.trip || {}, vv = v.vehicle || {}, po = v.position || {};
      lista.push({ r: String(t.routeId ?? t.route_id ?? ''), d: t.directionId ?? t.direction_id ?? null, trip: String(t.tripId ?? t.trip_id ?? ''), id: String(vv.id || ''), lab: String(vv.label || ''), nr: String(vv.licensePlate || vv.license_plate || ''), la: po.latitude, lo: po.longitude, ts: Number(v.timestamp) || 0 }); }
  } else {
    for (const ent of _pbCampuri(buf, 0, buf.length).filter(x => x.f === 2 && x.t === 2)) {
      const vp = _pbCampuri(buf, ent.v[0], ent.v[1]).find(x => x.f === 4 && x.t === 2); if (!vp) continue;
      const o = { r: '', d: null, trip: '', id: '', lab: '', nr: '', la: null, lo: null, ts: 0 };
      for (const c of _pbCampuri(buf, vp.v[0], vp.v[1])) {
        if (c.f === 1 && c.t === 2) for (const x of _pbCampuri(buf, c.v[0], c.v[1])) { if (x.f === 1 && x.t === 2) o.trip = _pbTxt(buf, x.v); if (x.f === 5 && x.t === 2) o.r = _pbTxt(buf, x.v); if (x.f === 6 && x.t === 0) o.d = x.v; }
        if (c.f === 2 && c.t === 2) for (const x of _pbCampuri(buf, c.v[0], c.v[1])) { if (x.f === 1 && x.t === 5) o.la = fl(x.v); if (x.f === 2 && x.t === 5) o.lo = fl(x.v); }
        if (c.f === 5 && c.t === 0) o.ts = c.v;
        if (c.f === 8 && c.t === 2) for (const x of _pbCampuri(buf, c.v[0], c.v[1])) { if (x.f === 1 && x.t === 2) o.id = _pbTxt(buf, x.v); if (x.f === 2 && x.t === 2) o.lab = _pbTxt(buf, x.v); if (x.f === 3 && x.t === 2) o.nr = _pbTxt(buf, x.v); }
      }
      lista.push(o);
    }
  }
  for (const o of lista) {   // sensul din cursă când lipsește: TRIP_LV_69_0_123 → linia 69, sensul 0
    const m = /_([A-Za-z0-9]+)_([01])_\d+$/.exec(o.trip || '');
    if (m) { if (o.d == null) o.d = Number(m[2]); if (!o.r) o.r = m[1]; }
  }
  return lista.filter(o => isFinite(o.la) && isFinite(o.lo) && o.la && o.lo);
}
async function _liveTpbi() {
  if (_liveTp.v && Date.now() - _liveTp.t < 9000) return _liveTp.v;
  if (_liveTp.p) return _liveTp.p;
  _liveTp.p = (async () => {
    try {
      const r = await fetch('https://gtfs.tpbi.ro/api/gtfs-rt/vehiclePositions', { headers: { 'Accept': 'application/x-protobuf, application/json;q=0.5, */*' }, cf: { cacheTtl: 8, cacheEverything: true } });
      if (!r.ok) throw new Error('TPBI ' + r.status);
      const v = _tpCompleteaza(_tpParse(new Uint8Array(await r.arrayBuffer())));
      _liveTp = { t: Date.now(), v, p: null, err: '' };
      return v;
    } catch (e) {
      _liveTp = { t: Date.now() - 4000, v: _liveTp.v && Date.now() - _liveTp.t < 120000 ? _liveTp.v : [], p: null, err: String(e.message || e).slice(0, 80) };
      return _liveTp.v;
    }
  })();
  try { return await _liveTp.p; } finally { _liveTp.p = null; }
}
// Vehiculele unei linii: cele din TPBI (linia sigură), cu poziția cea mai nouă dintre TPBI și mo-bi
// (după înmatriculare), plus cele pe care mo-bi le dă pe linia asta și TPBI nu le are.
async function _liveLinie(rt) {
  const [v, tp] = await Promise.all([_liveVehicule(), _liveTpbi().catch(() => [])]);
  const dupaNr = new Map(); for (const x of v) { const k = _plNorm(x.n); if (k) dupaNr.set(k, x); }
  const out = [], vazute = new Set();
  for (const o of tp) {
    if (o.r !== rt) continue;
    const k = _plNorm(o.nr), m = k ? dupaNr.get(k) : null;
    const nou = m && m.ts > o.ts;
    const parc = Number(o.lab) > 0 ? Number(o.lab) : 0;
    const x = { d: o.d != null ? Number(o.d) : (m ? m.d : null), p: m ? m.p : (o.lab || o.id), n: o.nr || (m ? m.n : ''),
      la: nou ? m.la : o.la, lo: nou ? m.lo : o.lo, ts: nou ? m.ts : o.ts, st: m ? m.st : '', tp: 1 };
    if (o.capat) x.capat = 1;   // [10.4] stă la capăt, între curse (NU `cap`: pe acelea aplicația le sare)
    if (parc) x.t = parc; else if (m && m.t) x.t = m.t;
    if (m && m.o != null) x.o = m.o;
    out.push(x); if (k) vazute.add(k); if (m) vazute.add(m.p);
  }
  for (const x of v) { if (x.r !== rt) continue; if (vazute.has(_plNorm(x.n)) || vazute.has(x.p)) continue; const { r, u, ud, ...y } = x; out.push(y); }
  return out;
}
// ══════════════════════════════════════════════════════════════
// [16.73] FOAIA DE PARCURS DIN GPS (tramvaie), de acum înainte.
// O dată pe minut (cron „* * * * *”) citim pozițiile tuturor tramvaielor (aceleași date ca la
// Mers live: mo-bi + TPBI) și pentru fiecare ținem minte doar EVENIMENTELE zilei:
//   I = iese din depou · R = intră în depou · C = ajunge la capăt (și când pleacă) · G = fără semnal
// plus km adunați (măsurați pe șine, pe traseul liniei, când se poate) și minutele pe fiecare linie.
// Pe linie = cel mult 50 m de șinele vreunei linii de tramvai (traseele din live.json); în depou =
// peste 80 m de orice șină, cel puțin 90 s (și în zona unui depou știut, sau 10 min).
// Firebase: gps/stare (starea de acum a fiecărui tramvai, rescrisă la fiecare minut),
// gps/zi/<zi>/<înmatriculare> = { h: rezumatul zilei, e: { cheie: eveniment } }, gps/meta, gps/depouri.
// Ziua de lucru începe la 03:00 (cursa de la 00:20 ține de ziua de dinainte). Se păstrează 60 de zile.
// ══════════════════════════════════════════════════════════════
const GPS_ZILE = 60;
const GPS_IESIT_S = 90 * 60;   // [20.4] cât timp după ieșire mai spunem că „vine din depou” (cel mai lung drum: Militari → Romprim, ~70 min)
const GPS_GX = 79480, GPS_GY = 111130;   // metri pe grad (lon, lat) la București
// [16.73] depourile cu stație „Depoul …” în live.json; celelalte se învață noaptea (unde dorm tramvaiele)
const GPS_DEP_ANCORE = [['alexandria', 44.3991, 26.0466], ['budesti', 44.4774, 26.0451], ['dudesti', 44.4217, 26.1315], ['militari', 44.4296, 25.9784]];
// [16.73] liniile fiecărui depou (din db.json), ca să recunoaștem depoul învățat după tramvaiele care dorm acolo
const GPS_DEP_LINII = { dudesti: ['1', '5', '7', '10'], giurgiu: ['1', '7', '25'], victoria: ['5', '10', '11', '47'], titan: ['4', '7', '23', '27', '54'],
  alexandria: ['11', '32', '41'], colentina: ['1', '5', '21'], militari: ['10', '11', '25'], budesti: ['11', '41', '47', '53'] };
let _gpsF = { t: 0, v: null }, _gpsS = null, _gpsRuleaza = false;
// [16.99] tabelul flotei de tramvaie (înmatriculare → număr de vagon), același pe care îl folosesc aplicația (Mers live) și info.stb.ro:
// proiectul public nextb (licență MIT). Se ia o dată pe zi; dacă nu merge, rămâne cel vechi (sau gol).
// [18.2] tb = înmatriculările troleibuzelor (B + 5 cifre, la fel ca tramvaiele). Pe 23.12, dimineața, STB a dat 17 troleibuze pe linii de tramvai
// (B01322 de pe 66, B06924 de pe 69): serverul le ținea drept tramvaie și le dădea turele de la 04:00 (1/1 a lui 208).
let _gpsFl = { t: 0, m: new Map(), tb: new Set() };
async function _gpsTroleibuze() { try { await _gpsFlota(); } catch (e) {} return _gpsFl.tb; }
const _gpsFaraTrol = (v, tb) => { const o = {}; for (const [k, x] of Object.entries(v || {})) if (!tb.has(k)) o[k] = x; return o; };
async function _gpsFlota() {
  if (Date.now() - _gpsFl.t < 24 * 3600e3) return _gpsFl.m;
  _gpsFl.t = Date.now() - 23 * 3600e3;   // dacă crapă, mai încercăm peste o oră
  try {
    const r = await fetch('https://raw.githubusercontent.com/rocristoi/nextb-web/main/lib/vehicles/fleet/tram-by-plate.json', { cf: { cacheTtl: 86400, cacheEverything: true } });
    if (!r.ok) throw new Error('flota ' + r.status);
    const o = await r.json(), m = new Map();
    for (const [k, x] of Object.entries(o || {})) { const n = Number(x && x.inventory); if (!(n > 0 && n < 4100)) continue; for (const pl of [k, x.plate]) { const c = _plNorm(pl); if (/^B\d{5}$/.test(c) && !m.has(c)) m.set(c, n); } }
    for (const [pl, n] of Object.entries(LV_PARC)) m.set(pl, n);   // ce am stabilit noi are întâietate
    let tb = _gpsFl.tb;   // [18.2] fără tabelul troleibuzelor merge tot ca înainte
    try {
      const q = await fetch('https://raw.githubusercontent.com/rocristoi/nextb-web/main/lib/vehicles/fleet/trolleybus-by-plate.json', { cf: { cacheTtl: 86400, cacheEverything: true } });
      if (q.ok) { const a = new Set(); for (const [k, x] of Object.entries((await q.json()) || {})) for (const pl of [k, x && x.plate]) { const c = _plNorm(pl); if (/^B\d{5}$/.test(c) && !m.has(c)) a.add(c); } if (a.size) tb = a; }
    } catch (e) {}
    if (m.size) _gpsFl = { t: Date.now(), m, tb };
  } catch (e) {}
  return _gpsFl.m;
}
const _gpsFmt = new Intl.DateTimeFormat('sv-SE', { timeZone: 'Europe/Bucharest', year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' });
const _gpsZi = sec => _gpsFmt.format(new Date((sec - 3 * 3600) * 1000)).slice(0, 10);   // ziua de lucru (de la 03:00)
const _gpsDist = (la1, lo1, la2, lo2) => Math.hypot((lo2 - lo1) * GPS_GX, (la2 - la1) * GPS_GY);
// traseele liniilor de tramvai, în metri, cu distanța adunată de la început (pentru km pe șine) și capetele
async function _gpsForme() {
  if (_gpsF.v && Date.now() - _gpsF.t < 6 * 3600e3) return _gpsF.v;
  if (!_gpsF.v && Date.now() - _gpsF.t < 5 * 60e3) return null;   // a crăpat recent
  try {
    const r = await fetch('https://programstb.com/live.json', { cf: { cacheTtl: 3600, cacheEverything: true } });
    if (!r.ok) throw new Error('live.json ' + r.status);
    const d = await r.json(), L = {};
    for (const [rid, R] of Object.entries((d && d.r) || {})) {
      if (R.t !== 0) continue;
      const dirs = [], cap = [], st = [];   // [18.1] st = stațiile liniei (pentru devieri: lângă ce stație a ieșit / a revenit)
      for (const x of Object.values(R.d || {})) {
        for (const q of x.s || []) { const w = d.s && d.s[Array.isArray(q) ? q[0] : q]; if (w) st.push([String(w[0]), w[2] * GPS_GX, w[1] * GPS_GY]); }
        const P = (x.p || []).map(([la, lo]) => [lo * GPS_GX, la * GPS_GY]); if (P.length < 2) continue;
        const S = [0]; for (let i = 1; i < P.length; i++) S.push(S[i - 1] + Math.hypot(P[i][0] - P[i - 1][0], P[i][1] - P[i - 1][1]));
        let x0 = 1e12, x1 = -1e12, y0 = 1e12, y1 = -1e12; for (const [px, py] of P) { if (px < x0) x0 = px; if (px > x1) x1 = px; if (py < y0) y0 = py; if (py > y1) y1 = py; }
        dirs.push({ P, S, b: [x0 - 150, x1 + 150, y0 - 150, y1 + 150] });
        // capătul = sfârșitul sensului (numele = „spre …” al sensului); două capete la mai puțin de 150 m = același
        const [ex, ey] = P[P.length - 1], n = String(x.h || '').trim() || 'capăt';
        if (!cap.some(c => Math.hypot(c.x - ex, c.y - ey) < 150)) cap.push({ x: ex, y: ey, n, k: rid + ':' + cap.length });
      }
      if (dirs.length) L[rid] = { n: String(R.n || GTFS_LINII[rid] || rid), dirs, cap, st };
    }
    _gpsF = { t: Date.now(), v: L };
  } catch (e) { _gpsF = { t: Date.now(), v: _gpsF.v }; }
  return _gpsF.v;
}
// distanța până la traseu și locul pe traseu (metri de la început)
function _gpsProj(D, x, y) {
  let best = 1e12, s = 0; const P = D.P, S = D.S;
  for (let i = 0; i < P.length - 1; i++) {
    const ax = P[i][0], ay = P[i][1], bx = P[i + 1][0], by = P[i + 1][1];
    if (Math.min(ax, bx) - x > best || x - Math.max(ax, bx) > best || Math.min(ay, by) - y > best || y - Math.max(ay, by) > best) continue;
    const dx = bx - ax, dy = by - ay, L2 = dx * dx + dy * dy || 1e-9;
    const t = Math.max(0, Math.min(1, ((x - ax) * dx + (y - ay) * dy) / L2));
    const d = Math.hypot(x - ax - t * dx, y - ay - t * dy);
    if (d < best) { best = d; s = S[i] + t * Math.sqrt(L2); }
  }
  return [best, s];
}
// cât de departe e de șinele oricărei linii de tramvai (oprim căutarea sub 50 m)
function _gpsLaSine(F, x, y) {
  let best = 1e12;
  for (const L of Object.values(F)) for (const D of L.dirs) {
    if (x < D.b[0] || x > D.b[1] || y < D.b[2] || y > D.b[3]) continue;
    const d = _gpsProj(D, x, y)[0]; if (d < best) best = d; if (best <= 50) return best;
  }
  return best;
}
// km între două poziții: pe traseul liniei, dacă amândouă sunt pe el; altfel în linie dreaptă
function _gpsKm(L, la1, lo1, la2, lo2) {
  const drept = _gpsDist(la1, lo1, la2, lo2);
  if (!L || drept < 30) return drept;
  let bun = 0;
  for (const D of L.dirs) {
    const [d1, s1] = _gpsProj(D, lo1 * GPS_GX, la1 * GPS_GY), [d2, s2] = _gpsProj(D, lo2 * GPS_GX, la2 * GPS_GY);
    if (d1 > 60 || d2 > 60) continue;
    const pe = Math.abs(s2 - s1);
    if (pe >= drept * 0.9 && pe <= drept * 2.5 + 200 && (!bun || pe < bun)) bun = pe;
  }
  return bun || drept;
}
// [16.79] km „doar înainte”: pe traseul liniei ținem minte cel mai departe punct atins pe sensul de mers
// (v.kd = sensul, v.ks = metri pe sens, v.kx/v.ky = locul). Pozițiile care dau înapoi (cele două surse,
// STB și TPBI, nu sunt din aceeași secundă; GPS-ul „tremură” la capăt și în stații) nu se mai adună.
// Înapoi cu peste 400 m = s-a întors la capăt: se alege sensul pe care merge înainte, de la punctul atins.
// În afara traseului: în linie dreaptă, doar pași de peste 40 m. Cel mult 80 km/h între două citiri.
function _gpsPas(L, rid, v, la, lo, dt) {
  const x = lo * GPS_GX, y = la * GPS_GY, max = Math.max(150, (dt || 60) * 22 + 100);
  const pune = (kd, ks, px, py) => { v.kd = kd; v.ks = Math.round(ks); v.kx = Math.round(px); v.ky = Math.round(py); v.kl = rid || ''; };
  const pr = L ? L.dirs.map(D => _gpsProj(D, x, y)) : [];
  if (L && v.kl === rid && v.kd >= 0 && pr[v.kd] && pr[v.kd][0] <= 60) {
    const ds = pr[v.kd][1] - (v.ks || 0);
    if (ds >= 0) { pune(v.kd, pr[v.kd][1], x, y); return Math.min(ds, max); }
    if (ds > -400) return 0;                                                         // dă înapoi puțin: nu se adună
  }
  const pe = pr.map((p, i) => [i, p]).filter(([, p]) => p[0] <= 60);
  const ax = v.kx != null ? v.kx : (isFinite(v.lo) ? v.lo * GPS_GX : x), ay = v.ky != null ? v.ky : (isFinite(v.la) ? v.la * GPS_GY : y);
  const drept = Math.hypot(x - ax, y - ay);
  if (!pe.length) {                                                                   // în afara traseului
    v.kd = -1; v.kl = rid || '';
    if (drept < 40) return 0;
    v.kx = Math.round(x); v.ky = Math.round(y); return Math.min(drept, max);
  }
  // sensul pe care a mers înainte de la punctul atins (la capăt: sensul de întoarcere)
  let best = null;
  for (const [i, p] of pe) {
    const D = L.dirs[i], a = _gpsProj(D, ax, ay);
    const ds = a[0] <= 120 ? p[1] - a[1] : null;
    if (ds != null && ds >= 0 && ds <= drept * 2.5 + 200 && (!best || ds > best.ds)) best = { i, ds };
  }
  if (!best) { const [i, p] = pe.reduce((a, b) => (b[1][0] < a[1][0] ? b : a)); pune(i, p[1], x, y); return drept >= 40 ? Math.min(drept, max) : 0; }
  pune(best.i, pr[best.i][1], x, y);
  return Math.min(best.ds, max);
}
// [19.7] SENSUL DIN MERS, pentru Mers live (aceeași regulă ca _lvSens din aplicație). v.sn = [linia, sensul, văzut din mers, la, lo]:
// locul = cel mai înaintat punct pe sensul lui. Se întoarce doar după 120 m pe celălalt sens sau când e pe drumul celuilalt sens.
// (STB lasă uneori sensul cursei trecute: vagonul 4010 pe 23.12 mergea spre Romprim, dat încă spre Banu Manta.)
function _gpsSens(L, rid, v, la, lo, dt) {
  if (!L || L.dirs.length !== 2) { delete v.sn; return; }
  const x = lo * GPS_GX, y = la * GPS_GY, N = L.dirs.map(D => _gpsProj(D, x, y)), o = v.sn;
  if (!Array.isArray(o) || o[0] !== rid || dt > 300) { v.sn = [rid, N[0][0] <= N[1][0] ? 0 : 1, 0, la, lo]; return; }
  const k = o[1] ? 1 : 0, alt = 1 - k, drept = _gpsDist(o[3], o[4], la, lo), pune = (q, g) => { v.sn = [rid, q, g, la, lo]; };
  if (N[k][0] > 120 && N[alt][0] <= 40) return pune(alt, 1);
  if (drept < 5) return;
  const ax = o[4] * GPS_GX, ay = o[3] * GPS_GY;
  const inainte = q => { const a = _gpsProj(L.dirs[q], ax, ay), ds = N[q][1] - a[1]; return a[0] <= (q === k ? 60 : 150) && N[q][0] <= 60 && Math.abs(ds) <= drept * 2.5 + 200 ? ds : null; };
  const a = inainte(k), b = inainte(alt);
  if (!o[2]) { if (drept >= 60) { if (a >= 50 && !(b >= 50)) pune(k, 1); else if (b >= 50 && !(a >= 50)) pune(alt, 1); else pune(k, 0); } return; }
  if (a > 0) pune(k, 1);
  else if ((b >= 120 && (a === null || a <= -80)) || (b === null && a !== null && a <= -300 && N[alt][0] <= 60)) pune(alt, 1);
  else if (a === null && b === null && drept >= 120) pune(k, N[0][0] > 200 && N[1][0] > 200 ? 0 : 1);
}
function _gpsDepou(S, la, lo) {
  if (!isFinite(la) || !isFinite(lo)) return '';
  for (const [k, a, b] of GPS_DEP_ANCORE) if (_gpsDist(la, lo, a, b) <= 700) return k;
  for (const z of (S && S.dz) || []) if (_gpsDist(la, lo, z.la, z.lo) <= 600) return z.k;
  return '';
}
// [17.3] RETRAGEREA — „R” sub vagon în Mers live. Se recunoaște după drum, nu după tură (tura poate fi greșită: 3865 pe 22.12).
// După ce a plecat de la un capăt, urmărim distanța până la depoul lui (v.rd = la plecare, v.rm = cea mai mică):
//   1 = a ieșit de pe linia pe care a lucrat (peste 200 m) și de acolo s-a apropiat de depou cu cel puțin 300 m → se retrage;
//   3 = [17.4] a ieșit de pe linia lui, dar încă nu s-a apropiat destul → retragere dacă i s-a terminat și tura;
//   2 = doar se apropie de depou, pe linia lui → retragere numai dacă i s-a terminat și tura (vezi tureLive).
// Dacă se îndepărtează iar de depou cu peste 500 m, nu se retrăgea.
function _gpsRetrag(S, F, v, x, y, ts) {
  if (v.s !== 'L') { for (const q of ['hl', 'rd', 'rm', 'ro', 'rt', 'ra']) delete v[q]; return; }
  if (v.c) { for (const q of ['rd', 'rm', 'ro', 'rt', 'ra']) delete v[q]; return; }      // la capăt
  const kd = v.dd || v.dn, A = GPS_DEP_ANCORE.find(q => q[0] === kd), Z = A ? { la: A[1], lo: A[2] } : (S.dz || []).find(q => q.k === kd);
  if (!Array.isArray(v.hl) || !v.hl.length || !Z) return;                                 // n-a ajuns încă la un capăt (merge de la depou la linie)
  const d = Math.round(Math.hypot(x - Z.lo * GPS_GX, y - Z.la * GPS_GY));
  if (v.rd == null) v.rd = v.rm = d;
  v.rm = Math.min(v.rm, d);
  const R = Object.values(F).filter(r => v.hl.includes(String(r.n)));
  const dl = R.length ? Math.min(...R.flatMap(r => r.dirs.map(D => _gpsProj(D, x, y)[0]))) : 0;
  if (d > v.rm + 500) { delete v.rt; delete v.ro; }                                       // s-a îndepărtat de depou
  else if (dl > 200) { if (v.ro == null) v.ro = d; if (!v.rt && v.ro - d >= 300) v.rt = ts; }
  else if (!v.rt) delete v.ro;
  if (d <= v.rm + 500 && v.rd - d >= 300) v.ra = 1; else delete v.ra;
}
// [18.1] DEVIERILE — un vagon iese de pe traseul liniei lui (blocare, lucrări) și revine. Pe foaie: ora ieșirii, ora revenirii și, dacă
// ajunge la un capăt al altei linii, capătul cu sosirea și plecarea. Se scrie în gps/zi/<zi>/<vagon>/dv/<cheie>, separat de evenimentele zilei,
// ca turele și cursele să nu se schimbe: ['D', ieșit, revenit (0 = încă nu), linia, stația la ieșire, stația la revenire, km (×100 m), ora aproximativă, [[capătul, liniile, sosit, plecat], …]]
// Reguli: numai după ce a ajuns o dată la un capăt (drumul de la depou la linie nu e deviere); peste 200 m de traseu la 3 citiri la rând;
// a ieșit MERGÂND (vagonul 4017, 22.12: un aparat trimitea poziții vechi, de la 7 km, printre cele bune — un salt nu e deviere);
// drumul spre depou se șterge la intrarea în depou; cine primește de la TPBI cursă pe altă linie a fost mutat, nu deviat.
const GPS_DEV_DE = '2026-12-23';   // cererea autorului: ziua de 22.12 rămâne cum e
function _gpsAcasa(v) {   // liniile pe care lucrează: cele sigure (cursa din TPBI) sau, fără ele, cele de la ultimul capăt (1 și 10 se încurcă la STB)
  const lt = Object.entries(v.lt || {}).filter(q => q[1] >= 10).sort((a, b) => b[1] - a[1]), tot = lt.reduce((q, m) => q + m[1], 0);
  if (tot >= 30) return lt.filter(q => q[1] >= tot * 0.2).map(q => q[0].replace(/^l/, ''));
  const h = v.hl.map(String); for (const [a, b] of [['1', '10'], ['10', '1']]) if (h.includes(a) && !h.includes(b)) h.push(b);
  return h;
}
function _gpsDeviere(S, F, v, x, y, o, dt, drept, scrie) {
  let d = v.dv;
  for (const q of [d, v.du]) if (q && !Array.isArray(q.cp)) q.cp = [];   // Firebase nu păstrează listele goale
  const pune = () => {   // pe foaie: când e sigur că nu e doar drumul spre depou
    const arata = d.r || d.cp.length || !(v.rt || v.ra);
    if (arata) scrie(d.t, ['D', d.t, d.r || 0, d.h[0], d.a || '', d.b || '', Math.max(0, Math.round(((d.r ? d.k1 : v.km || 0) - d.k0) / 100)), d.q ? 1 : 0, d.cp.map(c => c.slice(0, 4))]);
    else if (d.vz) scrie(d.t, null);
    d.vz = arata ? 1 : 0;
  };
  const sterge = () => { if (d && d.vz) scrie(d.t, null); delete v.dv; };
  if (v.s !== 'L') {                                                                     // a intrat în depou
    if (d && d.w) {
      d.cp = d.cp.filter(c => Math.hypot(c[4] - x, c[5] - y) > 800);                     // capătul de la poarta depoului nu e deviere
      if (d.cp.length) { d.r = v.intr || o.ts; d.k1 = v.km || 0; d.b = '@depou'; for (const c of d.cp) c[3] = c[3] || c[6]; pune(); delete v.dv; } else sterge();
    } else delete v.dv;
    delete v.pr; delete v.du; return;
  }
  if (!Array.isArray(v.hl) || !v.hl.length) { sterge(); delete v.pr; return; }           // n-a ajuns încă la un capăt
  const H = d ? d.h : _gpsAcasa(v), R = Object.values(F).filter(r => H.includes(String(r.n))); if (!R.length) return;
  const inB = D => !(x < D.b[0] || x > D.b[1] || y < D.b[2] || y > D.b[3]);
  let dl = 1e6; for (const r of R) for (const D of r.dirs) if (inB(D)) dl = Math.min(dl, _gpsProj(D, x, y)[0]);
  const acasa = dl <= 60 || R.some(r => r.cap.some(c => Math.hypot(c.x - x, c.y - y) <= 350));
  const mutat = !acasa && !!(o.tp && o.r && F[o.r] && !H.includes(String(F[o.r].n)) && F[o.r].dirs.some(D => inB(D) && _gpsProj(D, x, y)[0] <= 60));
  const salt = dt > 0 && drept > 300 && drept / dt > 20;                                  // peste 70 km/h în linie dreaptă: altă serie de poziții
  const statia = (px, py) => { let b = null; for (const r of R) for (const s of r.st || []) { const m = Math.hypot(s[1] - px, s[2] - py); if (!b || m < b[1]) b = [s[0], m]; } return b && b[1] <= 700 ? b[0] : ''; };
  if (!d) {
    if (v.du && o.ts - v.du.r > 300) delete v.du;
    if (acasa || mutat) { v.pr = 1; return; }
    const z = _gpsDepou(S, o.la, o.lo);
    if (!v.pr || salt || (z && z === (v.dd || v.dn))) { delete v.pr; return; }
    delete v.pr;
    v.dv = { t: dt >= 360 ? v.ts : o.ts, q: dt > 120 ? 1 : 0, a: statia(v.lo * GPS_GX, v.la * GPS_GY), k0: Math.round(v.km || 0), h: H, m: dl > 200 ? 1 : 0, cp: [] };
    return;
  }
  if (!d.w) {                                                                             // încă nesigur
    if (acasa || mutat) { delete v.dv; v.pr = 1; return; }
    if (salt) { delete v.dv; return; }
    d.m = dl > 200 ? (d.m || 0) + 1 : 0;
    if (d.m < 3 || o.ts - d.t < 90) return;
    if (v.du && d.t - v.du.r < 300 && String(v.du.h) === String(d.h)) { d = v.dv = { ...v.du, r: 0, k1: 0, b: '' }; }   // a trecut doar câteva minute pe traseu: aceeași deviere
    d.w = 1; delete v.du; pune();
  } else if (mutat) { d.mt = (d.mt || 0) + 1; if (d.mt >= 3) { sterge(); v.pr = 1; return; } }
  if (salt) { d.j = 1; delete d.rt; }
  if (acasa) {
    if (!d.rt) Object.assign(d, { rt: o.ts, rn: 0, rx: Math.round(x), ry: Math.round(y), rk: Math.round(v.km || 0), rq: dt > 120 ? 1 : 0 });
    d.rn++;
    // revenit: 3 citiri la rând pe traseu și a mers pe el (nu doar l-a traversat); după un salt, abia după 5 minute
    const stat = o.ts - d.rt, gata = d.rn >= 3 && (d.j ? stat >= 300 : (v.c || stat >= 300 || (stat >= 60 && Math.hypot(d.rx - x, d.ry - y) >= 150)));
    if (!gata) return;
    if (d.j && !d.cp.length && d.rt - d.t < 600) { sterge(); v.pr = 1; return; }          // a „sărit” înapoi după câteva minute: nu fusese acolo
    if (d.c) { const c = d.cp.find(q => q[2] === d.c[2]); if (c && !c[3]) c[3] = d.c[6]; }
    Object.assign(d, { r: d.rt, k1: d.rk, b: statia(d.rx, d.ry), q: d.q || d.rq || d.j ? 1 : 0 }); pune();
    v.du = { t: d.t, r: d.r, q: d.q, a: d.a, k0: d.k0, h: d.h, cp: d.cp, vz: d.vz }; delete v.dv; v.pr = 1; return;
  }
  delete d.rt; if (!salt) d.j = 0;
  // un capăt al altei linii: a stat acolo cel puțin 2 minute (altfel doar a trecut pe lângă el)
  let T = null; const aproape = [];
  for (const r of Object.values(F)) for (const c of r.cap) { const m = Math.hypot(c.x - x, c.y - y); if (m <= 180) { if (!aproape.includes(String(r.n))) aproape.push(String(r.n)); if (!T || m < T.m) T = { ...c, m }; } }
  const plecat = c => { const q = d.cp.find(w => w[2] === c[2]); if (q && !q[3]) { q[3] = c[6]; return true; } return false; };
  let nou = false;
  if (d.c && (T ? Math.hypot(d.c[4] - T.x, d.c[5] - T.y) > 300 : Math.hypot(d.c[4] - x, d.c[5] - y) > 260)) { nou = plecat(d.c); delete d.c; }
  if (T && !d.c) d.c = [T.n, aproape.sort((a, b) => a - b).slice(0, 3).join(', '), o.ts, 0, Math.round(T.x), Math.round(T.y), o.ts];
  else if (T) { d.c[6] = o.ts; const q0 = d.cp.find(q => q[2] === d.c[2]); if (q0) q0[6] = o.ts; if (o.ts - d.c[2] >= 120 && !d.cp.some(q => q[2] === d.c[2]) && d.cp.length < 6) { d.cp.push(d.c.slice()); nou = true; } }
  // mutat pe altă linie și fără TPBI: a făcut ambele capete ale liniei pe care îl dă STB
  if (nou && o.r && F[o.r] && !H.includes(String(F[o.r].n)) && F[o.r].cap.length > 1 && F[o.r].cap.every(c => d.cp.some(q => Math.hypot(q[4] - c.x, q[5] - c.y) < 300))) { sterge(); return; }
  if (nou || !!(d.cp.length || !(v.rt || v.ra)) !== !!d.vz) pune();
}
const _gpsCale = (env, cale, q) => { const u = urlBroadcast(env, cale); return q ? u + (u.includes('?') ? '&' : '?') + q : u; };
async function _gpsStare(env) {
  // starea stă în memorie între rulări; o recitim doar dacă altă rulare (alt „isolate”) a scris între timp
  let meta = null; try { meta = await getJSON(urlBroadcast(env, 'gps/meta.json')); } catch (e) {}
  if (_gpsS && meta && Number(meta.t) === _gpsS.t) return { S: _gpsS, meta };
  let S = null; try { S = await getJSON(urlBroadcast(env, 'gps/stare.json')); } catch (e) {}
  S = S && typeof S === 'object' ? S : {};
  S.v = S.v || {}; S.dz = Array.isArray(S.dz) ? S.dz : [];
  return { S, meta: meta || {} };
}
// Rularea de la fiecare minut.
async function _gpsMinut(env) {
  if (_gpsRuleaza) return; _gpsRuleaza = true;
  const t0 = Date.now();
  try {
    const F = await _gpsForme(); if (!F) throw new Error('traseele (live.json) nu s-au putut citi');
    const [mo, tp, st0] = await Promise.all([_liveVehicule().catch(() => []), _liveTpbi().catch(() => []), _gpsStare(env)]);
    const { S, meta } = st0, W = {}, acumS = Math.round(Date.now() / 1000);
    // ── 1. pozițiile de acum, pe înmatriculare (cea mai nouă dintre cele două surse) ──
    const obs = new Map(), trol = await _gpsTroleibuze();   // [18.2]
    const ts0 = t => { t = Number(t) || 0; return t > 1e12 ? Math.round(t / 1000) : t; };
    for (const x of mo) {
      const k = _plNorm(x.n); if (!/^B\d{5}$/.test(k) || trol.has(k) || !isFinite(x.la) || !isFinite(x.lo)) continue;
      const tip = x.r ? _lvTipNume[String(GTFS_LINII[x.r] || '').toUpperCase()] : null;
      const pc = Number(x.t) || Number(x.p) || 0;
      if (tip === 11 || (pc >= 5000 && pc < 8000)) continue;                       // troleibuz
      if (x.r && !_TRAM_RUTE.has(x.r) && tip != null && tip !== 0) continue;        // autobuz
      obs.set(k, { la: x.la, lo: x.lo, ts: ts0(x.ts), r: _TRAM_RUTE.has(x.r) ? x.r : '', cu: !!(x.r && _TRAM_RUTE.has(x.r)), n: Number(x.t) > 0 ? Number(x.t) : 0,
        p: String(x.p || '').slice(0, 12), t: Number(x.t) > 0 ? Number(x.t) : 0 });   // [16.76] p = codul aparatului GPS (nu numărul tramvaiului!), t = codul din evidență
    }
    for (const o of tp) {
      const k = _plNorm(o.nr); if (!/^B\d{5}$/.test(k) || trol.has(k) || !isFinite(o.la) || !isFinite(o.lo)) continue;
      const tram = _TRAM_RUTE.has(o.r), m = obs.get(k), ts = ts0(o.ts), lab = Number(o.lab) > 0 ? Number(o.lab) : 0;
      if (lab >= 5000 && lab < 8000) continue;
      if (o.r && !tram && !m) continue;
      const y = m || { la: o.la, lo: o.lo, ts, r: '', cu: false, n: 0, p: '', t: 0 };
      if (!m || ts > m.ts) { y.la = o.la; y.lo = o.lo; y.ts = ts; }
      if (tram) { y.r = o.r; y.tp = 1; if (o.trip) y.cu = true; }   // [16.76] tp: linia vine de la TPBI (sigură)
      if (lab) { y.n = lab; y.tl = lab; }
      obs.set(k, y);
    }
    // [16.99] Tramvaie trimise FĂRĂ înmatriculare, doar cu numărul de vagon (TPBI: „138 · nr 138”, STB: „4041”).
    // Până acum erau sărite: unele nu apăreau deloc în foile de parcurs (4041, 4042, 4044, 111, 311, 325, 337),
    // iar la altele se pierdea linia bună (aparatul vechi dădea 3848 pe 10 și 138 pe 21; tableta cu cursa: 1, 25).
    // Le legăm de înmatricularea care are același număr (acum sau din zilele trecute); altfel, cheia e „V” + număr.
    {
      const nrLa = new Map(), flota = await _gpsFlota(), dovada = new Map();   // dovada: numărul dat de STB / TPBI pentru o înmatriculare
      for (const [k, o] of obs) if (o.n) { nrLa.set(o.n, k); dovada.set(k, o.n); }
      for (const [k, v] of Object.entries(S.v || {})) { const n = Number(v.t || v.tl || v.n) || 0; if (!n || !/^B\d{5}$/.test(k)) continue; if (!dovada.has(k)) dovada.set(k, n); if (!nrLa.has(n)) nrLa.set(n, k); }
      // tabelul flotei (înmatriculare → număr): 311 = B02247, 4044 = B02541… Nu peste ce spune STB (B15161: STB 3822, tabelul 3832).
      for (const [k, n] of flota) if (!nrLa.has(n) && (!dovada.has(k) || dovada.get(k) === n)) nrLa.set(n, k);
      const fara = [];
      for (const x of mo) { if (/^B\d{5}$/.test(_plNorm(x.n))) continue; fara.push({ n: Number(x.t) || Number(_plNorm(x.n)) || 0, r: x.r, la: x.la, lo: x.lo, ts: ts0(x.ts) }); }
      for (const o of tp) { if (/^B\d{5}$/.test(_plNorm(o.nr))) continue; fara.push({ n: Number(o.lab) || 0, r: o.r, la: o.la, lo: o.lo, ts: ts0(o.ts), tp: 1 }); }
      for (const f of fara) {
        // doar tramvaie: număr de vagon (sub 4100), pe o linie de tramvai, cu poziție
        if (!(f.n > 0 && f.n < 4100) || !_TRAM_RUTE.has(f.r) || !isFinite(f.la) || !isFinite(f.lo)) continue;
        const k = nrLa.get(f.n) || ('V' + f.n), y = obs.get(k) || { la: f.la, lo: f.lo, ts: f.ts, r: '', cu: false, n: f.n, p: '', t: 0 };
        // [17.4] două aparate pe același tramvai (411: tableta era cu ~5 min în urma aparatului vechi, la 1 km): pozițiile nu se amestecă,
        // rămâne cea cu înmatriculare cât timp e proaspătă; de la tabletă luăm doar linia
        const doua = obs.has(k) && f.ts - y.ts < 180 && _gpsDist(y.la, y.lo, f.la, f.lo) > 300;
        if (!obs.has(k) || (f.ts > y.ts && !doua)) { y.la = f.la; y.lo = f.lo; y.ts = f.ts; }
        y.r = f.r; y.cu = true; y.tp = 1; y.n = f.n; if (!y.t && !y.tl) y.tl = f.n;   // linia de pe cursă e cea bună
        obs.set(k, y); nrLa.set(f.n, k);
      }
    }
    // ── 2. fiecare tramvai ──
    // [18.7] sosirea la capăt și intrarea în depou se scriu în ziua lor, nu în ziua în care a revenit semnalul (3801: capătul de la 23:35 ajungea în foaia de a doua zi)
    // plecarea de a doua zi (a dormit fără semnal la capăt) nu se scrie la sosirea de aseară: ar ieși „6 ore la capăt”
    const ev = (z, k, cheie, arr) => { if (arr[0] === 'C' && arr[2] > 1e9 && _gpsZi(arr[2]) !== z) return; W[`gps/zi/${z}/${k}/e/${cheie}`] = arr; };
    const antet = (k, v) => ({ n: v.n || 0, p: v.p || '', t: v.t || 0, tl: v.tl || 0, d: v.dd || v.dn || '', ies: v.ies || 0, intr: v.intr || 0, km: Math.round(v.km || 0), ul: v.ts || 0, ln: v.ln || {}, lt: v.lt || {}, nc: v.nc || 0 });   // [16.90] + lt
    const minut = new Date(Date.now()).getUTCMinutes(), laCinci = minut % 5 === 0;
    let vazute = 0;
    for (const [k, o] of obs) {
      let v = S.v[k];
      if (!v) { if (!o.r) continue; v = S.v[k] = { s: '', z: '', km: 0, ln: {}, nc: 0 }; }   // îl știm drept tramvai abia când merge pe o linie de tramvai
      if (o.n) v.n = o.n;
      if (o.p) v.p = o.p; if (o.t) v.t = o.t; if (o.tl) v.tl = o.tl;
      if (v.n && o.p && String(v.n) === o.p && !v.t && !v.tl) v.n = 0;   // [16.76] până la 16.75, codul GPS (ex. 64) ajungea număr de tramvai   // [16.76] aplicația alege numărul ca la Mers live
      if (!v.ln || typeof v.ln !== 'object') v.ln = {};   // Firebase nu păstrează obiectele goale
      if (!o.ts || (v.ts && o.ts <= v.ts)) continue;                                       // nicio poziție nouă
      if (o.ts < acumS - 3 * 3600) continue;                                               // poziție veche de ore
      const z = _gpsZi(o.ts);
      if (v.z !== z) {                                                                     // zi nouă: rezumatul zilei trecute rămâne scris
        if (v.z && (v.ies || v.km > 100 || v.nc)) W[`gps/zi/${v.z}/${k}/h`] = antet(k, v);
        Object.assign(v, { z, km: 0, ln: {}, lt: {}, nc: 0, ies: 0, intr: 0, dd: '', pk: '', pt: 0, pkm: 0 });
      }
      const dt = v.ts ? o.ts - v.ts : 0, drept = v.ts ? _gpsDist(v.la, v.lo, o.la, o.lo) : 0;
      if (v.ts && dt > 0 && drept > 300 && drept / dt > 25 && (v.sj || 0) < 2) { v.sj = (v.sj || 0) + 1; continue; }   // salt GPS (peste 90 km/h): îl sărim (de cel mult 2 ori la rând)
      v.sj = 0;
      vazute++;
      const x = o.lo * GPS_GX, y = o.la * GPS_GY, dS = _gpsLaSine(F, x, y);
      const misca = drept >= 100 || (dt > 0 && dt < 55 && drept >= 50);   // [16.85] la citirea de 30 s, 50 m înseamnă tot „merge” (≥ 6 km/h)
      const pe = dS <= 50 || (o.cu && misca && dS <= 1500), afara = dS > 80 && !(o.cu && misca);
      // [16.76] linia: STB (mo-bi) dă uneori tramvaiul pe altă linie, pe șine comune (7 / 25 / 5 / 27).
      // O credem doar dacă tramvaiul e pe șinele ei; de la STB, doar dacă linia de până acum nu mai „încape”.
      const peLin = r => !!(r && F[r] && F[r].dirs.some(D => !(x < D.b[0] || x > D.b[1] || y < D.b[2] || y > D.b[3]) && _gpsProj(D, x, y)[0] <= 60));
      const vrBun = peLin(v.r);
      let rr = '';
      if (o.r && peLin(o.r) && (o.tp || !vrBun)) rr = o.r;
      else if (vrBun) rr = v.r;
      if (rr) v.r = rr;
      const L = F[rr] || null;
      const gol = v.ts && dt >= 6 * 60;
      // [22.0] A DORMIT LÂNGĂ ȘINE — la Alexandria, Militari, București Noi (și uneori la celelalte) tramvaiul stă noaptea la câțiva metri de șine: serverul îl
      // credea tot „pe linie”, dimineața n-avea oră de ieșire și rămânea fără tură (29.12: 3872 și 3878 pe 32, 3821 pe 25, 151 și 288 pe 53). Nemișcat 2 ore în
      // zona unui depou (sau fără semnal de atunci) = e în depou; ieșirea se scrie apoi ca de obicei.
      if (v.s === 'L' && v.ts) {
        const dz = _gpsDepou(S, v.la, v.lo), px = v.lo * GPS_GX, py = v.la * GPS_GY;
        if (!dz) delete v.sd;
        else {
          if (!Array.isArray(v.sd) || Math.hypot(v.sd[0] - px, v.sd[1] - py) > 150) v.sd = [Math.round(px), Math.round(py), v.ts];
          // fără semnal ziua și revenit în altă parte: poate doar trecea pe lângă depou, nu se scrie nimic
          if (o.ts - v.sd[2] >= 2 * 3600 && (_gpsZi(v.sd[2]) !== z || _gpsDepou(S, o.la, o.lo) === dz)) {
            const de = v.sd[2];
            if (v.c) { v.cev[2] = Math.max(v.ca, Math.min(v.cd, de)); ev(_gpsZi(v.ca), k, v.ca.toString(36) + 'C', v.cev); v.c = ''; }
            v.s = 'D'; v.dn = dz; v.intr = _gpsZi(de) === z ? de : 0; v.dx = v.sd[0]; v.dy = v.sd[1]; v.pi = 0; v.off = 0; v.og = 0; delete v.sd; delete v.cq;
            if (v.intr && !v.dd) v.dd = dz;
            ev(_gpsZi(de), k, de.toString(36) + 'R', ['R', de, dz, 1, _gpsZi(de) === z ? Math.round((v.km || 0) / 100) : null]);   // 1 = ora e aproximativă
          }
        }
      } else delete v.sd;
      if (L) _gpsSens(L, rr, v, o.la, o.lo, dt);   // [19.7]
      // km
      const kmIn = v.km || 0;   // [20.1]
      if (v.ts && (v.s === 'L' || pe) && dt <= 3 * 3600) v.km = (v.km || 0) + _gpsPas(L, rr, v, o.la, o.lo, dt);   // [16.79] doar drumul înainte (nu și „tremuratul” GPS)
      else { v.kd = -1; v.kx = Math.round(x); v.ky = Math.round(y); }
      if (gol && v.s === 'L') ev(z, k, o.ts.toString(36) + 'G', ['G', v.ts, o.ts]);
      // depou ↔ linie
      if (!v.s) { v.s = pe ? 'L' : 'D'; if (!pe) { v.dx = Math.round(x); v.dy = Math.round(y); } }   // primul minut: nu știm când a ieșit
      else if (v.s !== 'L') {
        if (pe) {
          // [16.77] în depou, unele linii de garare trec la câțiva metri de șine: ieșirea e sigură abia când a plecat din depou
          // (în afara zonei depoului sau la peste 300 m de locul unde a stat); ora ieșirii = primul minut pe șine
          const dzI = _gpsDepou(S, o.la, o.lo), plecat = !dzI || !v.dx || Math.hypot(x - v.dx, y - v.dy) > 300;
          // [18.3] dacă stă tot unde era de peste 4 minute, sau a tăcut între timp, n-a ieșit încă: ora se ia de la capăt
          // (208 pe 23.12: stătea lângă șine de la 00:09 și a plecat pe la 04:10; ieșirea era scrisă la 00:09)
          // [20.1] prima poziție de pe linie poate fi la câteva sute de metri de poartă: ieșirea se socotește înapoi, după drumul făcut pe șine (~16 km/h),
          // dar nu înainte de ultima poziție din depou; km se numără tot de la poartă (Victoria → Banu Manta apărea 0,6 km, sunt 1,3)
          if (!v.pi || gol) { const dr = !v.ts ? 0 : gol ? drept : Math.max(0, drept - _gpsLaSine(F, v.lo * GPS_GX, v.la * GPS_GY));   // [22.0] și după un gol: 163 pe 29.12, văzut abia la Unirii, „ieșea” la 04:49 în loc de 04:40
            v.pi = dr ? Math.max(v.ts, o.ts - Math.round(dr / 4.5)) : o.ts; v.pq = Math.round((v.km || 0) - Math.min((v.km || 0) - kmIn, dr)); v.pg = gol ? 1 : 0; v.pm = [Math.round(x), Math.round(y), 0]; }
          else if (v.pm && Math.hypot(x - v.pm[0], y - v.pm[1]) > 60) delete v.pm;              // a pornit (capătul de la poarta depoului nu mai contează)
          else if (v.pm && !plecat && (v.pm[2] || o.ts - v.pi >= 240)) { v.pi = o.ts; v.pq = Math.round(v.km || 0); v.pg = 0; v.pm[2] = 1; }
          if (plecat) {
            const dn = _gpsDepou(S, v.la, v.lo) || v.dn || '', ti = v.pi;
            v.s = 'L'; v.off = 0; if (!v.ies) v.ies = ti; if (!v.dd) v.dd = dn;
            v.ex = ti; v.xd = dn;   // [20.4] ieșirea de acum, pentru „vine din depou” (Mers live)
            ev(z, k, ti.toString(36) + 'I', ['I', ti, dn, v.pg ? 1 : 0, Math.round(Math.min(v.km || 0, v.pq != null ? v.pq : 1e9) / 100)]);   // 1 = ora e aproximativă (fără semnal înainte) · [16.75] km de la începutul zilei (×100 m)
            v.pi = 0; v.pg = 0;
          }
        } else {
          v.pi = 0; v.pg = 0; v.dx = Math.round(x); v.dy = Math.round(y);   // [16.77] locul din depou
          if (!misca && dt >= 25) v.dn = _gpsDepou(S, o.la, o.lo) || v.dn || '';   // [16.85] 25 s (citirea e acum la 30 s)
        }
      } else if (afara) {
        if (!v.off) { v.off = gol ? v.ts : o.ts; v.og = gol ? 1 : 0; }
        const dz = _gpsDepou(S, o.la, o.lo);
        // [16.80] capătul din fața porții depoului (Depoul Alexandria, Militari, București Noi): pe bucla de întoarcere
        // tramvaiul iese de pe șinele liniei, dar e tot la capăt. Cât stă la cel mult 150 m de capătul unde a ajuns,
        // depoul se scrie abia după 30 min (cu ora de când a ieșit de pe șine); mai adânc în curte, ca de obicei.
        // [18.1] la fel la capătul unde a ajuns deviat, dacă depoul de acolo nu e al lui (altfel apărea „Intră în Depoul Militari”)
        const dc = v.dv && v.dv.c, laCap = !!((v.c && Math.hypot(v.cx - x, v.cy - y) <= 150) || (dc && dz !== (v.dd || v.dn) && Math.hypot(dc[4] - x, dc[5] - y) <= 150));
        if (o.ts - v.off >= 90 && (dz || o.ts - v.off >= 600) && (!laCap || o.ts - v.off >= 1800)) {
          if (v.c) { v.cev[2] = Math.max(v.ca, Math.min(v.cd, v.off)); ev(_gpsZi(v.ca), k, v.ca.toString(36) + 'C', v.cev); v.c = ''; }   // [16.80] a plecat de la capăt când a intrat în depou
          v.s = 'D'; v.dn = dz || v.dn || ''; v.intr = v.off; if (!v.dd) v.dd = v.dn; v.dx = Math.round(x); v.dy = Math.round(y); v.pi = 0;
          ev(_gpsZi(v.off), k, v.off.toString(36) + 'R', ['R', v.off, v.dn, v.og ? 1 : 0, Math.round((v.km || 0) / 100)]);   // [16.75] + km adunați
          v.off = 0; v.og = 0; W[`gps/zi/${z}/${k}/h`] = 0;                               // rezumatul se rescrie mai jos
        }
      } else if (pe) { v.off = 0; v.og = 0; }
      // capete de linie
      // [16.77] la capăt tramvaiul stă des pe bucla de întoarcere, departe de traseu, iar STB îl dă uneori pe altă linie (ex. 417 pe „41”):
      // căutăm capătul liniei de acum, apoi al ultimei linii sigure; abia dacă nu știm deloc linia, al oricărei linii de tramvai
      const Lc = L || F[v.r] || null;
      if (v.s === 'L') {
        let T = null, LT = Lc;
        if (Lc) for (const c of Lc.cap) { const d = Math.hypot(c.x - x, c.y - y); if (d <= 180 && (!T || d < T.d)) T = { ...c, d }; }
        if (!Lc && !v.c) for (const R of Object.values(F)) for (const c of R.cap) { const d = Math.hypot(c.x - x, c.y - y); if (d <= 150 && (!T || d < T.d)) { T = { ...c, d }; LT = R; } }
        if (T && v.c && v.c !== T.k && Math.hypot(v.cx - T.x, v.cy - T.y) < 300) T = { ...T, k: v.c };   // același capăt, altă linie: stă tot acolo
        // [20.0] CAPĂTUL RATAT — STB dă uneori vagonul pe altă linie când iese din depou (121 pe 24.12, tura 6/1: accesul la Banu Manta nu s-a scris, prima
        // sosire era Romprim). Trecerile pe la capetele altor linii se țin minte; se scriu abia când ajunge la celălalt capăt al aceleiași linii.
        if (!T && !v.c) {
          let q = null; for (const R of Object.values(F)) for (const c of R.cap) { const d = Math.hypot(c.x - x, c.y - y); if (d <= 180 && (!q || d < q.d)) q = { x: c.x, y: c.y, d }; }
          if (q && !_gpsDepou(S, q.y / GPS_GY, q.x / GPS_GX)) {   // capătul de la poarta depoului nu se pune
            const M = v.cq = Array.isArray(v.cq) ? v.cq : [], u = M.find(m => Math.hypot(m[0] - q.x, m[1] - q.y) < 300), km = Math.round(v.km || 0);
            if (u && o.ts - u[3] < 1200) { u[3] = o.ts; u[5] = km; } else { if (u) M.splice(M.indexOf(u), 1); M.push([Math.round(q.x), Math.round(q.y), o.ts, o.ts, km, km]); if (M.length > 5) M.shift(); }
          }
        }
        if (T && v.c !== T.k && !v.c && Array.isArray(v.cq) && (!v.pk || v.pk === T.k)) {
          let g = null; for (const m of v.cq) if (m[3] - m[2] >= 55 && o.ts - m[3] < 3 * 3600 && m[2] > (v.pt || 0) && _gpsZi(m[2]) === z) for (const c of LT.cap) if (c.k !== T.k && Math.hypot(c.x - T.x, c.y - T.y) > 1000 && Math.hypot(m[0] - c.x, m[1] - c.y) < 300 && (!g || m[2] > g.m[2])) g = { m, c };
          if (g) {
            const [, , a, l, ka, kl] = g.m, are = !!(v.pk && v.pt && a - v.pt < 3 * 3600);
            ev(z, k, a.toString(36) + 'C', ['C', a, l, g.c.n, LT.n, are ? Math.round((a - v.pt) / 60) : 0, are ? Math.round((ka - (v.pkm || 0)) / 100) : 0, Math.round(ka / 100)]);
            if (are) v.nc = (v.nc || 0) + 1;
            Object.assign(v, { pk: g.c.k, pt: l, pn: g.c.n, pkm: kl });
          }
        }
        if (T) delete v.cq;
        if (T && v.c !== T.k) {
          if (v.c) { v.cev[2] = v.cd; ev(_gpsZi(v.ca), k, v.ca.toString(36) + 'C', v.cev); }
          let dur = 0, km10 = 0;
          if (v.pk && v.pk !== T.k && v.pt && o.ts - v.pt < 3 * 3600) { dur = Math.round((o.ts - v.pt) / 60); km10 = Math.round(((v.km || 0) - (v.pkm || 0) + T.d) / 100); v.nc = (v.nc || 0) + 1; }   // km de la capăt la capăt
          Object.assign(v, { c: T.k, cx: Math.round(T.x), cy: Math.round(T.y), ca: o.ts, cd: o.ts, cev: ['C', o.ts, 0, T.n, LT.n, dur, km10, Math.round(((v.km || 0) + T.d) / 100)] });   // [16.75] + km adunați la sosire
          ev(z, k, o.ts.toString(36) + 'C', v.cev);
        } else if (T) { v.cd = o.ts; v.cp = 0; }
        else if (v.c && Math.hypot(v.cx - x, v.cy - y) <= 180) { v.cd = o.ts; v.cp = 0; }   // [20.0] stă tot la capăt, dar STB îl dă pe altă linie: ora plecării merge mai departe
        else if (v.c && Math.hypot(v.cx - x, v.cy - y) > 260) {
          // [16.79] plecarea: văzut departe de capăt de două ori la rând (sau peste 600 m). O singură poziție
          // „rămasă în urmă” (sursele amestecate) nu mai face o plecare și o sosire nouă la același capăt.
          if (!v.cp && Math.hypot(v.cx - x, v.cy - y) < 600) v.cp = o.ts;
          else {
            v.cev[2] = v.cd; ev(_gpsZi(v.ca), k, v.ca.toString(36) + 'C', v.cev);
            Object.assign(v, { pk: v.c, pt: v.cd, pn: v.cev[3], pkm: Math.round((v.km || 0) - Math.hypot(v.cx - x, v.cy - y)), c: '', cp: 0 });
          }
        }
      }
      // [17.3] liniile pe care a lucrat, notate la sosirea la capăt (pe drumul spre depou, STB îl trece uneori pe altă linie)
      if (v.s === 'L' && v.c && v.ca === o.ts) {
        const l0 = Object.entries(v.ln).filter(([, m]) => m >= 10).sort((a, b) => b[1] - a[1]), tot = l0.reduce((q, m) => q + m[1], 0);
        const hl = l0.filter(([, m]) => m >= tot * 0.2).map(q => q[0].replace(/^l/, '')); if (Lc && !hl.length) hl.push(String(Lc.n));
        if (hl.length) v.hl = hl;
      }
      _gpsRetrag(S, F, v, x, y, o.ts);
      if (z >= GPS_DEV_DE) _gpsDeviere(S, F, v, x, y, o, dt, drept, (t, arr) => { W[`gps/zi/${_gpsZi(t)}/${k}/dv/${t.toString(36)}D`] = arr; });   // [18.1]
      // cheia „l1” (nu „1”): Firebase face din {"1": …} o listă
      if (v.s === 'L' && L && dt > 0) {
        const lk = 'l' + L.n, mn = Math.min(dt, 300) / 60; v.ln[lk] = Math.round(((v.ln[lk] || 0) + mn) * 10) / 10;
        // [16.90] minutele în care linia e sigură (cursa din TPBI): liniile 1 și 10 au aceleași capete și ~80% aceleași șine,
        // iar STB (mo-bi) dă uneori linia greșită — aplicația se ia după astea când le are
        if (o.tp && rr === o.r) { v.lt = v.lt && typeof v.lt === 'object' ? v.lt : {}; v.lt[lk] = Math.round(((v.lt[lk] || 0) + mn) * 10) / 10; }
      }
      Object.assign(v, { la: o.la, lo: o.lo, ts: o.ts, km: Math.round(v.km || 0) });   // starea se scrie la fiecare minut: o ținem mică
      if (!v.pi) { delete v.pm; delete v.pq; }   // [18.3] · [20.1]
      if (v.s !== 'L') delete v.cq;   // [20.0]
      if (v.ex && (v.s !== 'L' || o.ts - v.ex > GPS_IESIT_S)) { delete v.ex; delete v.xd; }   // [20.4]
      if (v.s === 'D' && dS > 50 && dS <= 250) v.lg = 1; else delete v.lg;   // [19.9] stă în depou, dar aproape de șine (140 pe 24.12: Depoul Victoria, 154 m de linia 1)
      for (const q of ['off', 'og', 'sj', 'pk', 'pt', 'pkm', 'c', 'dd', 'dn', 'ies', 'intr', 'nc']) if (!v[q]) delete v[q];
      if (!v.c) { delete v.cx; delete v.cy; delete v.ca; delete v.cd; delete v.cev; }
      if (W[`gps/zi/${z}/${k}/h`] === 0 || (laCinci && (v.s === 'L' || v.intr))) W[`gps/zi/${z}/${k}/h`] = antet(k, v);
    }
    // ── 3. tramvaiele nevăzute de 3 zile ies din stare ──
    for (const [k, v] of Object.entries(S.v)) if (!v.ts || v.ts < acumS - 3 * 86400 || trol.has(k)) delete S.v[k];   // [18.2] + troleibuzele
    // ── 4. o dată pe noapte (02:00–02:59): învățăm depourile fără stație, după locul unde dorm tramvaiele ──
    const ro = acumRo(); ro.h = Math.floor(ro.minute / 60);
    if (ro.h === 2 && S.dzZi !== ro.data) { S.dzZi = ro.data; try { _gpsInvataDepouri(S); W['gps/depouri'] = S.dz; } catch (e) {} }
    // ── 5. o dată pe zi: ștergem zilele mai vechi de 60 de zile ──
    if (S.curZi !== ro.data && ro.h >= 4) {
      S.curZi = ro.data;
      const [a, l, zz] = ro.data.split('-').map(Number);
      for (let i = GPS_ZILE + 1; i <= GPS_ZILE + 4; i++) W[`gps/zi/${new Date(Date.UTC(a, l - 1, zz - i)).toISOString().slice(0, 10)}`] = null;
    }
    // [17.3] cine se retrage acum: { înmatriculare: [1 sigur / 2 doar se apropie de depou / 3 ieșit de pe linie, depoul, linia, numărul] }
    { const rg = {}; for (const [k, v] of Object.entries(S.v)) if (v.s === 'L' && v.ts > acumS - 600 && (v.rt || v.ra || v.ro != null)) rg[k] = [v.rt ? 1 : v.ra ? 2 : 3, v.dd || v.dn || '', String((v.hl || [])[0] || ''), v.t || v.tl || v.n || 0, v.pt || 0, v.pn || ''];   // [19.7] + plecarea de la capăt
      W['gps/retrag'] = Object.keys(rg).length ? { t: Date.now(), v: rg } : null; }
    // [20.4] cine a ieșit de curând din depou: { înmatriculare: [ora ieșirii, depoul, lat, lon, ora poziției, numărul] } — Mers live arată cine vine spre linie
    { const ie = {}; for (const [k, v] of Object.entries(S.v)) if (v.s === 'L' && v.ex && acumS - v.ex <= GPS_IESIT_S && v.ts > acumS - 600 && isFinite(v.la) && isFinite(v.lo)) ie[k] = [v.ex, v.xd || '', Math.round(v.la * 1e5) / 1e5, Math.round(v.lo * 1e5) / 1e5, v.ts, v.t || v.tl || v.n || 0];
      W['gps/iesiri'] = Object.keys(ie).length ? { t: Date.now(), v: ie } : null; }
    // [19.7] sensul văzut din mers, pe scurt: { "68_1": "B02831 B15541 …" }
    { const sn = {}; for (const [k, v] of Object.entries(S.v)) if (Array.isArray(v.sn) && v.sn[2] && v.ts > acumS - 600) { const q = v.sn[0] + '_' + v.sn[1]; sn[q] = (sn[q] ? sn[q] + ' ' : '') + k; }
      { const dp = Object.entries(S.v).filter(([, v]) => v.lg && v.s === 'D' && v.ts > acumS - 900).map(q => q[0]); if (dp.length) sn.dep = dp.join(' '); }   // [19.9] în depou, lângă șine: nu se arată pe linie
      W['gps/sens'] = Object.keys(sn).length ? { t: Date.now(), v: sn } : null; }
    S.t = Date.now(); S.start = S.start || S.t;
    W['gps/meta'] = { t: S.t, start: S.start, n: vazute, tram: Object.keys(S.v).length, ms: Date.now() - t0, er: null };
    W['gps/stare'] = S;   // [16.85] starea și evenimentele într-o singură scriere: dacă rularea e oprită la jumătate, nu rămân nepotrivite
    await _fbPatch(env, '', W);
    _gpsS = S;
  } catch (e) {
    _gpsS = null;
    await _fbPatch(env, 'gps/meta', { er: String(e.message || e).slice(0, 160), erLa: Date.now() }).catch(() => {});
  } finally { _gpsRuleaza = false; }
}
// tramvaiele care stau noaptea în afara liniilor, grupate (450 m); grupul primește numele depoului
// ale cărui linii le merg tramvaiele de acolo (doar depourile fără stație „Depoul …”)
function _gpsInvataDepouri(S) {
  const pct = [];
  for (const v of Object.values(S.v)) if (v.s === 'D' && isFinite(v.la) && v.ln && Object.keys(v.ln).length) pct.push(v);
  const gr = [];
  for (const v of pct) { const g = gr.find(g => _gpsDist(g.la, g.lo, v.la, v.lo) <= 450); if (g) { g.v.push(v); g.la = (g.la * (g.v.length - 1) + v.la) / g.v.length; g.lo = (g.lo * (g.v.length - 1) + v.lo) / g.v.length; } else gr.push({ la: v.la, lo: v.lo, v: [v] }); }
  const ancorate = new Set(GPS_DEP_ANCORE.map(a => a[0]));
  for (const g of gr) {
    if (g.v.length < 3 || GPS_DEP_ANCORE.some(([, a, b]) => _gpsDist(g.la, g.lo, a, b) <= 900)) continue;
    const scor = {};
    for (const [dep, linii] of Object.entries(GPS_DEP_LINII)) {
      if (ancorate.has(dep)) continue;
      let s = 0; for (const v of g.v) { const tot = Object.values(v.ln).reduce((a, b) => a + b, 0) || 1; s += Object.entries(v.ln).filter(([l]) => linii.includes(l.replace(/^l/, ''))).reduce((a, [, m]) => a + m, 0) / tot; }
      scor[dep] = s / g.v.length;
    }
    const [b1, b2] = Object.entries(scor).sort((a, b) => b[1] - a[1]);
    if (!b1 || b1[1] < 0.6 || (b2 && b1[1] < b2[1] * 1.25)) continue;
    const vechi = S.dz.find(z => z.k === b1[0]);
    if (vechi && _gpsDist(vechi.la, vechi.lo, g.la, g.lo) <= 1500) { vechi.la = Math.round((vechi.la + g.la) / 2 * 1e5) / 1e5; vechi.lo = Math.round((vechi.lo + g.lo) / 2 * 1e5) / 1e5; vechi.n = Math.max(vechi.n || 0, g.v.length); }
    else if (!vechi || (vechi.n || 0) < g.v.length) { S.dz = S.dz.filter(z => z.k !== b1[0]); S.dz.push({ k: b1[0], la: Math.round(g.la * 1e5) / 1e5, lo: Math.round(g.lo * 1e5) / 1e5, n: g.v.length }); }
  }
}
// [16.73] Panou → Statistici: o zi întreagă (toate tramvaiele) + starea înregistrării + zilele care există
async function _gpsZiCiteste(env, zi) {
  const [meta, dz, zile] = await Promise.all([
    getJSON(urlBroadcast(env, 'gps/meta.json')).catch(() => null),
    getJSON(urlBroadcast(env, 'gps/depouri.json')).catch(() => null),
    getJSON(_gpsCale(env, 'gps/zi.json', 'shallow=true')).catch(() => null)
  ]);
  const lista = Object.keys(zile || {}).sort();
  if (zi === '-') return { ok: true, zi: '', zile: lista, meta, dz: dz || [], v: {} };   // doar starea (cardul din Statistici)
  if (!/^\d{4}-\d{2}-\d{2}$/.test(zi || '')) zi = lista[lista.length - 1] || '';
  const v = zi ? await getJSON(urlBroadcast(env, `gps/zi/${zi}.json`)).catch(() => null) : null;
  return { ok: true, zi, zile: lista, meta, dz: dz || [], v: _gpsFaraTrol(v, await _gpsTroleibuze()) };   // [18.2] și din zilele deja scrise
}
// ══════════════════════════════════════════════════════════════
// [17.2] TURELE VAGOANELOR ÎN MERS LIVE — GET /live/ture → { ok, zi, la, v: { înmatriculare: { nr, dep, tdep, lin, tur, s: [[sch, „13:26”, „22:04”]] } }, r: { înmatriculare: [depoul, linia] } — se retrag, i: { înmatriculare: [ora ieșirii, depoul, lat, lon, ora poziției, numărul] } — [20.4] ieșite de curând din depou }
// Public: doar vagonul și tura lui de acum (schimburile cu orele din indicatori). Fără istoricul zilei și fără numere de serviciu.
// Tura se deduce din ieșirile din depou ale zilei (gps/zi/<zi>) și din indicatori, cu ACELAȘI calcul ca „Foi de parcurs” din panou:
// blocul dintre marcaje e copiat din index.html cu cloudflare-worker/genereaza-ture.py. Se reface la cerere, cel mult o dată la 4 minute
// (rezultatul stă în gps/ture), ca ziua întreagă să nu se citească din Firebase la fiecare telefon.
// ══════════════════════════════════════════════════════════════
const TURE_GPS = (() => {
  const GPS = { D: {}, zi: '' }; let DB = {}, PARC = {};   // [19.4] + parcul de sărbătoare
  const _dbDepou = dep => DB[dep] || null;
  const _gpsNr = () => '';   // numărul vagonului se pune la sfârșit
  // minutul zilei de lucru (03:00 → 27:00), ca în aplicație, dar cu diferența față de UTC ținută minte pe oră (altfel e lent)
  const oFmt = new Intl.DateTimeFormat('ro-RO', { timeZone: 'Europe/Bucharest', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' }), oDif = new Map();
  const _gpsMin = s => {
    const k = Math.floor(s / 3600); let d = oDif.get(k);
    if (d === undefined) { const [h, m] = oFmt.format(new Date(k * 3600e3)).split(':').map(Number); d = h * 60 + m; if (oDif.size > 500) oDif.clear(); oDif.set(k, d); }
    const x = (d + Math.floor((s - k * 3600) / 60)) % 1440; return x < 180 ? x + 1440 : x;
  };
// >>> TURE-GPS (bloc generat din index.html cu genereaza-ture.py — nu se scrie de mână)
const _TMP_DEP = ['dudesti','giurgiu','victoria','titan','alexandria','colentina','militari','budesti'];
const _linieK = (k, v) => String((v && v.linie) || String(k).split('/')[1]);
const SARB={"2026-1-1":"Anul Nou","2026-1-2":"Anul Nou","2026-1-6":"Boboteaza","2026-1-7":"Sf. Ioan Botezătorul","2026-1-24":"Unirea Principatelor","2026-4-10":"Vinerea Mare","2026-4-12":"Paște","2026-4-13":"Paște","2026-5-1":"Ziua Muncii","2026-5-31":"Rusalii","2026-6-1":"Ziua Copilului · Rusalii","2026-8-15":"Sf. Maria","2026-11-30":"Sf. Andrei","2026-12-1":"Ziua Națională","2026-12-25":"Crăciun","2026-12-26":"Crăciun","2027-1-1":"Anul Nou","2027-1-2":"Anul Nou","2027-1-6":"Boboteaza","2027-1-7":"Sf. Ioan Botezătorul","2027-1-24":"Unirea Principatelor","2027-4-30":"Vinerea Mare","2027-5-1":"Ziua Muncii","2027-5-2":"Paște","2027-5-3":"Paște","2027-6-1":"Ziua Copilului","2027-6-20":"Rusalii","2027-6-21":"Rusalii","2027-8-15":"Sf. Maria","2027-11-30":"Sf. Andrei","2027-12-1":"Ziua Națională","2027-12-25":"Crăciun","2027-12-26":"Crăciun","2028-1-1":"Anul Nou","2028-1-2":"Anul Nou","2028-1-6":"Boboteaza","2028-1-7":"Sf. Ioan Botezătorul","2028-1-24":"Unirea Principatelor","2028-4-14":"Vinerea Mare","2028-4-16":"Paște","2028-4-17":"Paște","2028-5-1":"Ziua Muncii","2028-6-1":"Ziua Copilului","2028-6-4":"Rusalii","2028-6-5":"Rusalii","2028-8-15":"Sf. Maria","2028-11-30":"Sf. Andrei","2028-12-1":"Ziua Națională","2028-12-25":"Crăciun","2028-12-26":"Crăciun","2029-1-1":"Anul Nou","2029-1-2":"Anul Nou","2029-1-6":"Boboteaza","2029-1-7":"Sf. Ioan Botezătorul","2029-1-24":"Unirea Principatelor","2029-4-6":"Vinerea Mare","2029-4-8":"Paște","2029-4-9":"Paște","2029-5-1":"Ziua Muncii","2029-5-27":"Rusalii","2029-5-28":"Rusalii","2029-6-1":"Ziua Copilului","2029-8-15":"Sf. Maria","2029-11-30":"Sf. Andrei","2029-12-1":"Ziua Națională","2029-12-25":"Crăciun","2029-12-26":"Crăciun","2030-1-1":"Anul Nou","2030-1-2":"Anul Nou","2030-1-6":"Boboteaza","2030-1-7":"Sf. Ioan Botezătorul","2030-1-24":"Unirea Principatelor","2030-4-26":"Vinerea Mare","2030-4-28":"Paște","2030-4-29":"Paște","2030-5-1":"Ziua Muncii","2030-6-1":"Ziua Copilului","2030-6-16":"Rusalii","2030-6-17":"Rusalii","2030-8-15":"Sf. Maria","2030-11-30":"Sf. Andrei","2030-12-1":"Ziua Națională","2030-12-25":"Crăciun","2030-12-26":"Crăciun","2031-1-1":"Anul Nou","2031-1-2":"Anul Nou","2031-1-6":"Boboteaza","2031-1-7":"Sf. Ioan Botezătorul","2031-1-24":"Unirea Principatelor","2031-4-11":"Vinerea Mare","2031-4-13":"Paște","2031-4-14":"Paște","2031-5-1":"Ziua Muncii","2031-6-1":"Ziua Copilului · Rusalii","2031-6-2":"Rusalii","2031-8-15":"Sf. Maria","2031-11-30":"Sf. Andrei","2031-12-1":"Ziua Națională","2031-12-25":"Crăciun","2031-12-26":"Crăciun","2032-1-1":"Anul Nou","2032-1-2":"Anul Nou","2032-1-6":"Boboteaza","2032-1-7":"Sf. Ioan Botezătorul","2032-1-24":"Unirea Principatelor","2032-4-30":"Vinerea Mare","2032-5-1":"Ziua Muncii","2032-5-2":"Paște","2032-5-3":"Paște","2032-6-1":"Ziua Copilului","2032-6-20":"Rusalii","2032-6-21":"Rusalii","2032-8-15":"Sf. Maria","2032-11-30":"Sf. Andrei","2032-12-1":"Ziua Națională","2032-12-25":"Crăciun","2032-12-26":"Crăciun","2033-1-1":"Anul Nou","2033-1-2":"Anul Nou","2033-1-6":"Boboteaza","2033-1-7":"Sf. Ioan Botezătorul","2033-1-24":"Unirea Principatelor","2033-4-22":"Vinerea Mare","2033-4-24":"Paște","2033-4-25":"Paște","2033-5-1":"Ziua Muncii","2033-6-1":"Ziua Copilului","2033-6-12":"Rusalii","2033-6-13":"Rusalii","2033-8-15":"Sf. Maria","2033-11-30":"Sf. Andrei","2033-12-1":"Ziua Națională","2033-12-25":"Crăciun","2033-12-26":"Crăciun","2034-1-1":"Anul Nou","2034-1-2":"Anul Nou","2034-1-6":"Boboteaza","2034-1-7":"Sf. Ioan Botezătorul","2034-1-24":"Unirea Principatelor","2034-4-7":"Vinerea Mare","2034-4-9":"Paște","2034-4-10":"Paște","2034-5-1":"Ziua Muncii","2034-5-28":"Rusalii","2034-5-29":"Rusalii","2034-6-1":"Ziua Copilului","2034-8-15":"Sf. Maria","2034-11-30":"Sf. Andrei","2034-12-1":"Ziua Națională","2034-12-25":"Crăciun","2034-12-26":"Crăciun","2035-1-1":"Anul Nou","2035-1-2":"Anul Nou","2035-1-6":"Boboteaza","2035-1-7":"Sf. Ioan Botezătorul","2035-1-24":"Unirea Principatelor","2035-4-27":"Vinerea Mare","2035-4-29":"Paște","2035-4-30":"Paște","2035-5-1":"Ziua Muncii","2035-6-1":"Ziua Copilului","2035-6-17":"Rusalii","2035-6-18":"Rusalii","2035-8-15":"Sf. Maria","2035-11-30":"Sf. Andrei","2035-12-1":"Ziua Națională","2035-12-25":"Crăciun","2035-12-26":"Crăciun","2036-1-1":"Anul Nou","2036-1-2":"Anul Nou","2036-1-6":"Boboteaza","2036-1-7":"Sf. Ioan Botezătorul","2036-1-24":"Unirea Principatelor","2036-4-18":"Vinerea Mare","2036-4-20":"Paște","2036-4-21":"Paște","2036-5-1":"Ziua Muncii","2036-6-1":"Ziua Copilului","2036-6-8":"Rusalii","2036-6-9":"Rusalii","2036-8-15":"Sf. Maria","2036-11-30":"Sf. Andrei","2036-12-1":"Ziua Națională","2036-12-25":"Crăciun","2036-12-26":"Crăciun"};
function getSarb(a,l,z){return SARB[`${a}-${l}-${z}`]||null;}
function _parcZi(a, l, z){ return PARC[`${a}-${String(l).padStart(2,'0')}-${String(z).padStart(2,'0')}`] || ''; }
function repTipZi(a, l, z){
  if(getSarb(a, l, z)) return 'd';
  const d = new Date(a, l-1, z).getDay();
  return d === 0 ? 'd' : (d === 6 ? 's' : (_parcZi(a, l, z) || 'l'));   // [19.4] + parcul de sărbătoare
}
function _normDepou(x){
  if(!x || typeof x !== 'object') return null;
  if(!x.zl || typeof x.zl !== 'object') x.zl = {};
  if(!x.we || typeof x.we !== 'object') x.we = {};
  return x;
}
function _indPatchTabel(t, d){
  const o = Object.assign({}, t || {});
  ((d && d.del) || []).forEach(k => { delete o[k]; });
  Object.entries((d && d.set) || {}).forEach(([k, v]) => { o[k] = v; });
  return o;
}
function _indIstoricPune(dep, intrare){
  if(!Array.isArray(dep._istoric)) dep._istoric = [];
  dep._istoric.push(intrare);
  dep._istoric.sort((a, b) => String(a.pana) < String(b.pana) ? -1 : 1);   // tabelZi caută primul cu `pana` după zi
}
function _indAplicaUna(data, p){
  const V = p.valabilDin;
  if(p.tip === 'tram' && p.panaLa){   // [9.8] temporar: doar pe perioadă, peste tabelul obișnuit
    const dep = data[p.dep]; if(!dep) return;
    if(!Array.isArray(dep._temp)) dep._temp = [];
    if(!dep._temp.some(x => x.id === p.id)) dep._temp.push({ id:p.id, de:V, pana:p.panaLa, zl:p.zl || {}, we:p.we || {}, nota:p.nota || '', mod:p.mod || '' });
    return;
  }
  if(p.tip === 'tram'){
    const dep = data[p.dep]; if(!dep) return;
    const cur = dep._valabilDin || '';
    const vechi = { zl: dep.zl || {}, we: dep.we || {} };
    if(V > cur){ _indIstoricPune(dep, { pana: V, zl: vechi.zl, we: vechi.we }); dep._valabilDin = V; }
    else (dep._istoric || []).forEach(h => { if(h && h.pana > V){ h.zl = _indPatchTabel(h.zl, p.zl); h.we = _indPatchTabel(h.we, p.we); } });
    dep.zl = _indPatchTabel(vechi.zl, p.zl);
    dep.we = _indPatchTabel(vechi.we, p.we);
  } else {
    const dep = data[p.dep]; if(!dep) return;
    const O = dep._ore = dep._ore || { l:{}, s:{}, d:{} };
    const cur = O._valabilDin || '';
    const vechi = { l: O.l || {}, s: O.s || {}, d: O.d || {} };
    if(V > cur){
      if(!Array.isArray(O._istoric)) O._istoric = [];
      O._istoric.push({ pana: V, l: vechi.l, s: vechi.s, d: vechi.d });
      O._istoric.sort((a, b) => String(a.pana) < String(b.pana) ? -1 : 1);
      O._valabilDin = V;
    } else (O._istoric || []).forEach(h => { if(h && h.pana > V){ h.l = _indPatchTabel(h.l, p.l); h.s = _indPatchTabel(h.s, p.s || p.we); h.d = _indPatchTabel(h.d, p.d || p.we); } });
    // [v11.36] sâmbăta și duminica separat (p.s / p.d); cele vechi aveau un singur p.we
    O.l = _indPatchTabel(vechi.l, p.l);
    O.s = _indPatchTabel(vechi.s, p.s || p.we);
    O.d = _indPatchTabel(vechi.d, p.d || p.we);
    // [v11.31] turele noi primesc autobaza celui care le-a pus
    if(p.baza){
      const B = O._baza = Object.assign({ l:{}, s:{}, d:{} }, O._baza || {});
      ['l','s','d'].forEach(t => { B[t] = Object.assign({}, B[t] || {}); });
      Object.keys((p.l && p.l.set) || {}).forEach(k => { B.l[k] = p.baza; });
      Object.keys(((p.s || p.we) && (p.s || p.we).set) || {}).forEach(k => { B.s[k] = p.baza; });
      Object.keys(((p.d || p.we) && (p.d || p.we).set) || {}).forEach(k => { B.d[k] = p.baza; });
    }
  }
}
function _tempPentru(db, iso){
  if(!db || !iso || !Array.isArray(db._temp)) return null;
  let t = null; for(const x of db._temp){ if(x && x.de <= iso && iso <= x.pana) t = x; }
  return t;
}
function _tempLinii(t, we){
  const T = (we ? t.we : t.zl) || {};
  const L = new Set(Object.values(T.set || {}).map(v => String(v && v.linie)));
  if(t.mod === 'del') (T.del || []).forEach(k => L.add(String(k).split('/')[1]));   // [9.9]
  return L;
}
const _tempCache = new Map();
function _tempTabel(t, we, baza){
  const k = t.id + '|' + (we ? 1 : 0), c = _tempCache.get(k);
  if(c && c.baza === baza) return c.out;
  const T = (we ? t.we : t.zl) || {}, o = {};
  if(t.mod === 'del'){   // [9.9] doar turele scrise în „del” se scot; restul liniei rămâne
    const D = new Set(T.del || []);
    Object.entries(baza || {}).forEach(([k2, v]) => { if(!D.has(k2)) o[k2] = v; });
  } else {
    const L = _tempLinii(t, we);
    Object.entries(baza || {}).forEach(([k2, v]) => { const lin = String((v && v.linie) || k2.split('/')[1]); if(!L.has(lin)) o[k2] = v; });
  }
  Object.entries(T.set || {}).forEach(([k2, v]) => { o[k2] = v; });
  _tempCache.set(k, { baza, out:o });
  return o;
}
function _tabelZiBaza(db, we, cheie, iso){
  if(iso && db && db._valabilDin && iso < db._valabilDin && Array.isArray(db._istoric)){
    for(const arh of db._istoric){
      if(!arh || !arh.pana || iso >= arh.pana) continue;
      const t = we ? arh.we : arh.zl;
      if(t && (!cheie || t[cheie])) return t;
    }
  }
  return (we ? db.we : db.zl) || {};
}
function tabelZi(db, we, cheie, iso){
  const baza = _tabelZiBaza(db, we, cheie, iso);
  const t = _tempPentru(db, iso);
  return t ? _tempTabel(t, we, baza) : baza;
}
function _tabDep(dep, we, iso){ const db = _dbDepou(dep); if(!db) return {}; try{ return tabelZi(db, we, null, iso) || {}; }catch(e){ return (we ? db.we : db.zl) || {}; } }
const _gpsHM = s => { const m = /^(\d{1,2}):(\d{2})$/.exec(String(s || '').trim()); if(!m) return null; const x = +m[1] * 60 + +m[2]; return x < 180 ? x + 1440 : x; };
function _gpsManevre(E){
  const sterg = new Set(); let km = 0;
  for(let i = 0; i < E.length; i++){
    if(E[i][0] !== 'I') continue;
    let j = i + 1, cap = false;
    for(; j < E.length && E[j][0] !== 'R' && E[j][0] !== 'I'; j++) if(E[j][0] === 'C') cap = true;
    if(j >= E.length || E[j][0] !== 'R' || cap) continue;
    const dur = (E[j][1] - E[i][1]) / 60, k100 = (typeof E[i][4] === 'number' && typeof E[j][4] === 'number') ? E[j][4] - E[i][4] : null;
    if(dur > 45 && !(k100 != null && k100 < 30)) continue;   // peste 45 min și peste 3 km: o ieșire adevărată (capătul n-a fost prins)
    for(let q = i; q <= j; q++) sterg.add(q);
    if(k100 != null && k100 > 0) km += k100 * 100;
    i = j;
  }
  return { E: sterg.size ? E.filter((e, i) => !sterg.has(i)) : E, km, n: sterg.size ? 1 : 0 };
}
function _gpsBucle(E){
  const out = [];
  for(const e of E){
    let u = out.length - 1; while(u >= 0 && out[u][0] === 'G') u--;
    const a = u >= 0 ? out[u] : null;
    if(e[0] === 'C' && a && a[0] === 'C' && a[3] === e[3] && !e[5] && e[1] - (a[2] || a[1]) <= 20 * 60){ out[u] = a.slice(); out[u][2] = e[2]; continue; }
    out.push(e);
  }
  return out;
}
function _gpsFaraIesire(E, h, zi){
  const ziDe = s => new Date(s * 1000 - 3 * 3600e3).toLocaleDateString('sv-SE', { timeZone:'Europe/Bucharest' });
  // [16.96] intrarea în depou de aseară (scrisă abia dimineață, când GPS-ul a pornit iar în depou) și golul de peste noapte
  // nu țin de ziua asta: ieșeau „intrat în depou 23:53” și „23:53 – 04:10 fără semnal”. Golul de noapte spune însă când a pornit GPS-ul.
  let vazut = 0;
  // [18.7] la fel sosirea la capăt de aseară (3801 pe 23.12: Ghencea 23:35, scrisă dimineață în foaia nouă): ieșirea se punea la 23:35, ziua avea
  // −253 km, iar tura de dimineață nu se mai căuta deloc. Capătul de unde a plecat abia azi (după ora 3) rămâne.
  if(zi) while(E.length && (E[0][0] === 'R' || E[0][0] === 'G' || (E[0][0] === 'C' && !(E[0][2] > 1e9 && ziDe(E[0][2]) >= zi))) && ziDe(E[0][1]) < zi){ if(E[0][0] === 'G' && E[0][2] > 1e9) vazut = E[0][2]; E = E.slice(1); }
  const p0 = E.findIndex(e => e[0] !== 'G');
  // [18.3] ieșirea scrisă cu ore înainte de primul capăt, deși n-a mers aproape nimic (208 pe 23.12: „iese 00:09”, primul capăt la 04:47, 7,9 km):
  // stătea în depou, pe o linie de garare de lângă șine. Ora ieșirii se socotește înapoi de la primul capăt, cu ~4 min pe km (aproximativă).
  if(p0 >= 0 && E[p0][0] === 'I'){
    const i = E[p0], c = E.slice(p0 + 1).find(e => e[0] !== 'G'), min = c && c[0] === 'C' ? (c[1] - i[1]) / 60 : 0;
    const km = min && typeof c[7] === 'number' && typeof i[4] === 'number' ? Math.max(0, c[7] - i[4]) / 10 : null;
    if(min > (km == null ? 150 : Math.max(90, km * 12))){ const t = c[1] - Math.round((km > 0.5 ? km * 4 : 30) * 60); return [['I', t, i[2], 1, i[4]]].concat(E.filter((e, k) => k !== p0 && !(e[0] === 'G' && e[1] < t))); }
  }
  if(p0 < 0 || E[p0][0] !== 'C') return E;
  const g = p0 > 0 ? E[0] : null, azi = g && zi && ziDe(g[1]) === zi;   // primul gol: a început azi → era deja pe linie înainte de el
  const t0 = g ? (azi ? g[1] : g[2]) : (vazut && vazut <= E[p0][1] ? vazut : E[p0][1]);
  return [['I', t0, h.d || '', 1, null]].concat(azi || !g ? E : E.slice(1));   // golul de peste noapte iese; cele din timpul zilei rămân · [18.3] fără gol, primul rând e chiar sosirea: rămâne (410 pe 23.12)
}
const _gpsLinStraina = (dep, l) => String(l) === '32' && !!dep && dep !== '_' && dep !== 'alexandria';
function _gpsTram(pl, x, zi){   // [16.83] + ziua (pentru turele și repartizarea zilei)
  const h = (x && x.h) || {}, E0 = _gpsFaraIesire(Object.values((x && x.e) || {}).filter(Array.isArray).sort((a, b) => a[1] - b[1] || (b[0] === 'I') - (a[0] === 'I')), h, zi || GPS.zi);   // [18.3] la aceeași secundă, întâi ieșirea, apoi capătul
  const M = _gpsManevre(E0), E = _gpsBucle(M.E);   // [16.78] fără manevrele din depou · [16.79] o singură oprire la capăt
  const ies = E.filter(e => e[0] === 'I'), intr = E.filter(e => e[0] === 'R'), cap = E.filter(e => e[0] === 'C'), gol = E.filter(e => e[0] === 'G');
  const ult = E.length ? E[E.length - 1] : null;
  // [16.76] liniile tramvaiului: doar cele pe care a stat cu adevărat (≥ 60 min, sau ≥ 15 min și un sfert din zi);
  // câteva minute pe altă linie vin din datele STB (linie greșită pe șine comune) și nu contează
  const dep0 = h.d || (ies[0] && ies[0][2]) || '';
  const lnM = Object.entries(h.ln || {}).map(([l, m]) => [String(l).replace(/^l/, ''), Number(m) || 0]).filter(x => !_gpsLinStraina(dep0, x[0])).sort((a, b) => b[1] - a[1]);   // [23.7]
  const lnTot = lnM.reduce((s, x) => s + x[1], 0);
  let ln = lnM.filter(([, m]) => m >= 60 || (m >= 15 && m >= lnTot * 0.25)).map(x => x[0]);
  if(!ln.length && lnM.length) ln = [lnM[0][0]];
  if(!ln.length) cap.forEach(c => { if(c[4] && !ln.includes(String(c[4])) && !_gpsLinStraina(dep0, c[4])) ln.push(String(c[4])); });
  // [16.90] liniile 1 și 10 au aceleași capete și ~80% aceleași șine, iar STB dă uneori linia greșită:
  // (a) unde serverul știe linia sigură (cursa din TPBI, ≥ 60 min în ziua asta), o linie fără minute sigure iese din listă;
  // (b) o linie pe care depoul tramvaiului nu are nicio tură (ex. Giurgiu pe 10) iese din listă — dacă rămâne alta
  const lt = h.lt && typeof h.lt === 'object' ? h.lt : null, ltTot = lt ? Object.values(lt).reduce((s, m) => s + (Number(m) || 0), 0) : 0;
  if(ln.length > 1 && ltTot >= 60){ const f = ln.filter(l => (Number(lt['l' + l]) || 0) >= 5); if(f.length) ln = f; }
  if(ln.length > 1 && dep0 && dep0 !== '_'){
    const surse = (typeof _GPS_DEP_SURSA === 'object' && _GPS_DEP_SURSA[dep0]) || [dep0], are = new Set(_gpsTureZi(zi || GPS.zi).filter(x => surse.includes(x.dep) && _gpsTuraDin(dep0, x.dep, x.lin)).map(x => x.lin));   // [16.97]
    if(are.size){ const f = ln.filter(l => are.has(l)); if(f.length) ln = f; }
  }
  // [16.91] tramvaiul a fost toată ziua pe o singură linie, dar o sosire la capăt are altă linie (STB dă uneori 10 în loc de 1,
  // fiindcă au aceleași capete): dacă la capătul acela a sosit și pe linia lui, sau e perechea 1 / 10, sosirea e pe linia lui
  if(ln.length === 1){
    const L = ln[0], capL = new Set(cap.filter(c => String(c[4]) === L).map(c => c[3])), GEM = { '1': '10', '10': '1' };
    E.forEach((e, i) => { if(e[0] === 'C' && e[4] != null && String(e[4]) !== L && (capL.has(e[3]) || GEM[L] === String(e[4]))){ const c = e.slice(); c[4] = L; E[i] = c; } });
  }
  const golMin = gol.reduce((s, g) => s + Math.round((g[2] - g[1]) / 60), 0);
  const peLinie = !(ult && ult[0] === 'R');
  return { pl, nr: _gpsNr(pl, h), dep: h.d || (ies[0] && ies[0][2]) || (intr[0] && intr[0][2]) || '_', E,
    ies: (ies[0] && ies[0][1]) || (M.n ? 0 : h.ies) || 0, intr: peLinie ? 0 : (intr.length ? intr[intr.length - 1][1] : 0),   // [16.78] prima ieșire adevărată (nu manevra)
    ul: h.ul || (ult ? (ult[2] > 1e9 ? ult[2] : ult[1]) : 0), km: Math.max(0, (h.km || 0) - M.km), nc: h.nc != null ? h.nc : cap.filter(c => c[5]).length, ln, golMin, peLinie, zi: zi || GPS.zi,
    dev: Object.values((x && x.dv) || {}).filter(d => Array.isArray(d) && d[1] > 1e9 && (!ln.length || ln.includes(String(d[3])) || (String(d[3]) === '10' && ln.includes('1')) || (String(d[3]) === '1' && ln.includes('10')))).sort((a, b) => a[1] - b[1]) };   // [18.1] devierile de pe traseu
}
function _gpsTureZi(zi){
  zi = zi || GPS.zi; const C = GPS._tzm = GPS._tzm || {};   // [16.83] ținute pe fiecare zi (perioada are mai multe)
  if(C[zi]) return C[zi];
  const v = [];
  try{
    const [a, l, z] = zi.split('-').map(Number); let we = false; try{ we = repTipZi(a, l, z) !== 'l'; }catch(e){}
    for(const dep of _TMP_DEP) for(const [k, x] of Object.entries(_tabDep(dep, we, zi))) if(x && x.s1) v.push({ dep, k: String(k).toUpperCase(), lin: _linieK(k, x), s1: x.s1, s2: x.s2 || null });
  }catch(e){}
  if(v.length) C[zi] = v;   // indicatorii încă neîncărcați: încercăm iar data viitoare
  return v;
}
const _gpsCapN = s => String(s || '').normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim();
const _GPS_DEP_SURSA = { dudesti: ['dudesti', 'titan'], giurgiu: ['giurgiu', 'titan'], victoria: ['victoria', 'budesti'] };
const _GPS_TITAN_LIN = { '23': 'giurgiu' };
const _gpsTuraProprie = (dep, tdep, lin) => tdep === dep || (tdep === 'titan' && _GPS_TITAN_LIN[lin] === dep);
const _gpsTuraDin = (dep, tdep, lin) => _gpsTuraProprie(dep, tdep, lin) || ((_GPS_DEP_SURSA[dep] || []).includes(tdep) && !(tdep === 'titan' && _GPS_TITAN_LIN[lin]));
function _gpsAlocZi(zi){
  const D = GPS.D[zi], A = GPS._al = GPS._al || {};
  if(A[zi] && A[zi].D === D) return A[zi].m;
  // [22.0] aceeași tură scrisă la două depouri (1/11 și 3/11: oamenii sunt de la Militari, tramvaiul iese din Alexandria) e un singur tramvai: rămâne la depoul
  // din care iese (pe 29.12, 4007 și 4009 aveau amândouă 3/11)
  const dN = s => { const n = _gpsCapN(s).replace(/^(depoul|dep) /, '').replace(/ /g, ''); return n === 'bucurestiinoi' ? 'budesti' : n; };
  const T0 = _gpsTureZi(zi), T = T0.filter(x => { const d = x.s1.dep ? dN(x.s1.dep) : ''; return !d || d === x.dep || !T0.some(y => y.dep === d && y.k === x.k); });
  if(!D || !D.v || !T.length) return new Map();   // [20.2] fără indicatori n-are ce împărți (altfel se refăcea la fiecare vagon și raportul îngheța)
  // ieșirile din depou ale zilei și începuturile de tură (schimbul 1, sau schimbul 2 care iese din depou)
  const X = [], U = [], capS = (x, n) => (n === 1 ? (x.s2 && !x.s2.d && x.s2.c) || x.s1.c : x.s2.c) || '';
  for(const x2 of T){ const c = [[1, x2.s1]]; if(x2.s2 && x2.s2.d) c.push([2, x2.s2]); for(const [n, s] of c){ const st = _gpsHM(s.i), r = _gpsHM(s.r); if(st != null && r != null) U.push({ x: x2, n, st, tk: x2.dep + '|' + x2.k + '|' + n, b: { x: x2, n, r, c: capS(x2, n) } }); } }   // [22.0] capătul schimbului e cel de la care pleacă schimbul 2 (27: iese la Piața Unirii, schimbul e la Faur)
  for(const [pl, x] of Object.entries(D.v)){
    const t = _gpsTram(pl, x, zi), E = t.E;
    E.forEach((e, i) => {
      if(e[0] !== 'I') return;
      let j = i + 1; while(j < E.length && E[j][0] === 'G') j++;
      const l1 = E[j] && E[j][0] === 'C' && E[j][4] ? String(E[j][4]) : '';
      const lin = new Set(t.ln); if(l1 && !t.ln.length) lin.add(l1);   // liniile zilei (fără ele: linia primului capăt) · [16.90] linia primului capăt nu mai adaugă o linie (1 ↔ 10)
      // [16.95] ce a făcut tramvaiul după ieșire: intrările în depou (până la următoarea ieșire) și ultima poziție
      const Rm = [], Cm = []; for(let q = i + 1; q < E.length && E[q][0] !== 'I'; q++){ if(E[q][0] === 'R') Rm.push(_gpsMin(E[q][1])); else if(E[q][0] === 'C') Cm.push([_gpsCapN(E[q][3]), _gpsMin(E[q][1]), _gpsMin(E[q][2] > 1e9 ? E[q][2] : E[q][1]), String(E[q][4] || '')]); }
      const In = E.slice(i + 1).find(q => q[0] === 'I'), Rs = Rm.filter(m => !(In && _gpsMin(In[1]) - m <= 60));   // [18.3] fără intrările scurte (sub o oră, apoi iese iar): 4016 pe 23.12, 07:49 – 08:29
      // [20.5] întors: a ieșit iar din depou, pe aceeași linie ca înainte (140 pe 24.12) → [ora intrării, ora ieșirii]
      const lnC = L => { const n = {}; for(const c of L) if(c[3]) n[c[3]] = (n[c[3]] || 0) + 1; return (Object.entries(n).sort((a, b) => b[1] - a[1])[0] || [''])[0]; };
      const E2 = In ? E.slice(E.indexOf(In) + 1) : [], i2 = E2.findIndex(q => q[0] === 'I'), lA = lnC(Cm), Int = In && Rm.length && lA && lA === lnC((i2 < 0 ? E2 : E2.slice(0, i2)).filter(q => q[0] === 'C').map(q => ['', 0, 0, String(q[4] || '')])) ? [Rm[Rm.length - 1], _gpsMin(In[1])] : null;
      const ulE = E.length ? E[E.length - 1] : null, ul = ulE ? _gpsMin(ulE[2] > 1e9 ? ulE[2] : ulE[1]) : 0;
      X.push({ k: pl + '|' + e[1], em: _gpsMin(e[1]), ap: !!e[3], Rm, Rs, Cm, Int, ul: Math.max(ul, t.ul ? _gpsMin(t.ul) : 0), dep: t.dep, lin, l: l1 && (t.ln.includes(l1) || !t.ln.length) ? l1 : (t.ln[0] || l1) });   // [16.95] ap: ora ieșirii e aproximativă (văzut abia pe linie, după ieșire)
    });
  }
  // [19.0] ieșirea aproximativă e ora la care l-a prins GPS-ul, uneori abia pe drum sau la capăt (3820 pe 23.12: prins la 05:31, la Ghencea la 05:57;
  // 3812, ieșit sigur la 05:30, a ajuns la 06:10). Ieșirea adevărată se socotește înapoi: prima sosire la capăt minus drumul obișnuit, cel făcut
  // de vagoanele aceluiași depou, pe aceeași linie, cu ora sigură. Doar mai devreme decât ora din GPS, niciodată mai târziu.
  {
    const D = {}, cap1 = ex => { const v = {}; for(const c of ex.Cm) if(!(c[0] in v)) v[c[0]] = c[1]; return Object.entries(v); }, ch = (ex, c) => ex.dep + '|' + ex.l + '|' + (ex.em < 660 ? 'd' : 'p') + '|' + c;
    for(const ex of X) if(!ex.ap && ex.dep !== '_' && ex.l) for(const [c, t] of cap1(ex)) if(t - ex.em > 0 && t - ex.em < 150) (D[ch(ex, c)] = D[ch(ex, c)] || []).push(t - ex.em);
    for(const L of Object.values(D)) L.sort((x, y) => x - y);
    for(const ex of X) if(ex.ap && ex.dep !== '_' && ex.l && ex.Cm.length){
      const c = ex.Cm[0], L = D[ch(ex, c[0])]; if(!L || L.length < 3 || L[(L.length * 3) >> 2] - L[L.length >> 2] > 15) continue;   // drumul obișnuit trebuie să fie clar
      const e = c[1] - L[L.length >> 1]; if(e < ex.em && ex.em - e <= 100) ex.em = e;
    }
  }
  const tarz = (ex, dd) => ex.ap && dd < 0 ? Math.min(0, dd + 8) : dd;   // [16.95] ieșire aproximativă: văzut cu până la 8 min după ieșirea reală
  // [16.95] sfârșitul schimbului 1 se potrivește? Tura care se termină în depou (schimbul 2 iese din depou, sau nu are schimbul 2):
  // tramvaiul intră în depou pe la ora de sfârșit. Tura cu schimb la capăt: tramvaiul NU intră în depou înainte de ora schimbului.
  // Se vede doar după ce a trecut ora schimbului (cu 30 min); până atunci nu contează.
  const sfarsit = (ex, u) => {
    if(u.n !== 1) return 0;
    const r = u.b.r, inDep = !u.x.s2 || u.x.s2.d, R = ex.Rm || []; if(r == null) return 0;
    // [17.4] nu mai așteptăm o oră când se vede deja că tura nu se potrivește (3865 / 3896 pe 22.12):
    // tura care intră în depou, dar tramvaiul pleacă în altă cursă după ora intrării; tura care merge mai departe, dar tramvaiul a intrat în depou
    if(inDep && !R.length && (ex.Cm || []).some(c => c[2] > r + 20)) return 25;
    // [20.5] intrat în timpul turei și întors pe aceeași linie: nu și-a pierdut tura · [20.6] doar dacă intrarea nu e chiar sfârșitul unei ture care se termină
    // în depou (3897 pe 24.12: 5/11, până la 11:24), dar și la intrările din schimbul 2 (244: 7/11)
    if(!inDep && ex.Int){ const r2 = _gpsHM(u.x.s2.r); if(ex.gata == null) ex.gata = U.some(q => q.n === 1 && q.x.lin === u.x.lin && (!q.x.s2 || q.x.s2.d) && _gpsTuraDin(ex.dep, q.x.dep, q.x.lin) && Math.abs(q.st - ex.em) <= 35 && ex.Int[0] - q.b.r >= -15 && ex.Int[0] - q.b.r <= 35);
      if(!ex.gata && r2 != null && ex.Int[1] < r2 - 60) return 0; }
    if(!inDep){ const r2 = _gpsHM(u.x.s2.r); if(r2 != null && ex.Rs.some(m => m < r2 - 60)) return 10; }
    if(ex.ul < r + 60) return 0;
    if(inDep){ const q = R.filter(m => m >= r - 45 && m <= r + 60); if(q.length) return Math.min(...q.map(m => Math.min(6, Math.abs(m - r - 12) * 0.3)));   // cât de aproape de ora de sfârșit (retragerea ține până la ~1 oră)
      // [16.96] n-a intrat în depou și a mers mai departe pe linie (ex. 3853 pe 17/1: tura intră la 11:53, el a mers până la 14:41):
      // nu e tura lui — mai scump decât să sari tramvaiul și tura
      return (ex.Cm || []).some(c => c[1] > r + 60) ? 25 : 8; }
    if(ex.Rs.some(m => m < r - 20)) return 8;
    // schimbul la capăt: tramvaiul e la capătul schimbului pe la ora schimbului (ture vecine: cu câteva minute înainte / după)
    const cn = _gpsCapN(u.b.c), q = (ex.Cm || []).filter(c => cn && c[0] === cn && c[1] <= r + 15 && c[2] >= r - 25);
    return !cn ? 0 : q.length ? Math.min(...q.map(c => Math.min(4, Math.max(0, c[1] - r - 1, r - c[2] - 1) * 0.8))) : 2;
  };
  // [22.0] tura altui depou e ca a lui când: (a) depoul lui n-are deloc ture pe linia asta (27, 4, 23 ale Titanului); (b) din depoul turei n-a ieșit niciun
  // tramvai pe linia asta (29.12: turele 7, 9, 6, 8 pe 11 ale Bucureștii Noi au ieșit toate din Victoria; din cauza costului, toate turele se mutau cu una)
  const areL = new Set(T.map(x => x.dep + '|' + x.lin)), iesL = new Set(X.filter(ex => ex.l).map(ex => ex.dep + '|' + ex.l));
  const caProprie = (dep, tdep, lin) => _gpsTuraProprie(dep, tdep, lin) || (_gpsTuraDin(dep, tdep, lin) && (!areL.has(dep + '|' + lin) || (tdep !== 'titan' && !iesL.has(tdep + '|' + lin))));
  const pen = (ex, u) => ex.dep === '_' || caProprie(ex.dep, u.x.dep, u.x.lin) ? 0 : _gpsTuraDin(ex.dep, u.x.dep, u.x.lin) ? 5 : 12;   // [16.97] Titan pe linii
  const m = new Map(), luate = new Map(), cost = new Map();   // luate: tura → costul potrivirii · [17.2] cost: ieșirea → costul (pentru Mers live)
  // [16.89] pasul 1 — ordinea: pe o linie, tramvaiele unui depou ies în ordinea turelor, cu cam același avans (drumul până la capăt).
  // Ieșirile (sortate) se pun cap la cap cu turele (sortate), cu avansul comun ales între 0 și 30 min care se potrivește cel mai bine;
  // un tramvai nevăzut sau unul de rezervă se poate sări. Dimineața și după-amiaza separat (alt trafic, alt avans).
  const grup = {};
  for(const ex of X) if(ex.dep !== '_' && ex.l) (grup[ex.dep + '|' + ex.l + '|' + (ex.em < 660 ? 'd' : 'p')] = grup[ex.dep + '|' + ex.l + '|' + (ex.em < 660 ? 'd' : 'p')] || []).push(ex);
  const prop = [];
  // [17.6] același vagon face de obicei amândouă schimburile turei lui (foaia Depoului Dudești, 22.12: 1/1 cu 208, 4/1 cu 4024, 13/1 cu 415…):
  // la ieșirea de după-amiază, altă tură decât cea de dimineață costă mai mult, iar la tura lui câteva minute de întârziere contează mai puțin
  // (208 ieșit la 14:49 pe 1/1, de la 14:47, primea 13/1 până ieșeau și celelalte). Întâi se împart ieșirile de dimineață.
  const dim = new Map(), ALTA = 8, alta = (ex, u) => { const a = u.n === 2 && dim.get(ex.k.split('|')[0]); return a && a !== u.x.dep + '|' + u.x.k ? ALTA : 0; };
  const ace = (ex, u) => u.n === 2 && dim.get(ex.k.split('|')[0]) === u.x.dep + '|' + u.x.k ? 0.5 : 1;
  for(const [g, XE] of Object.entries(grup).sort((a, b) => (a[0].endsWith('|p') ? 1 : 0) - (b[0].endsWith('|p') ? 1 : 0))){
    const [dep, lin, jum] = g.split('|');
    const UT = U.filter(u => u.x.lin === lin && _gpsTuraDin(dep, u.x.dep, lin) && (u.st < 660) === (jum === 'd')).sort((a, b) => a.st - b.st);   // [16.97]
    XE.sort((a, b) => a.em - b.em);
    if(!UT.length) continue;
    const nX = XE.length, nU = UT.length, sarT = UT.map(u => _gpsTuraProprie(dep, u.x.dep, u.x.lin) || (u.x.dep !== 'titan' && caProprie(dep, u.x.dep, u.x.lin)) ? 6 : 1), SARX = 14, INF = 1e9;
    // [18.6] ieșirea aproximativă costă cu 3 mai mult la împărțire: tura o ia întâi vagonul cu ora sigură (pe 41, cele prinse târziu le luau turele)
    let best = null;
    for(let B = -5; B <= 30; B++){
      const dp = Array.from({ length: nX + 1 }, () => new Float64Array(nU + 1).fill(INF)), w = Array.from({ length: nX + 1 }, () => new Int8Array(nU + 1));
      dp[0][0] = 0;
      for(let i = 0; i <= nX; i++) for(let j = 0; j <= nU; j++){
        if(i === 0 && j === 0) continue;
        let v = INF, f = 0;
        if(i > 0 && j > 0){ const dd = tarz(XE[i - 1], UT[j - 1].st - XE[i - 1].em - B); if(Math.abs(dd) <= 15){ const c = dp[i - 1][j - 1] + Math.abs(dd) * (dd < 0 ? 1.5 : 1) * ace(XE[i - 1], UT[j - 1]) + pen(XE[i - 1], UT[j - 1]) + sfarsit(XE[i - 1], UT[j - 1]) + alta(XE[i - 1], UT[j - 1]) + (XE[i - 1].ap ? 3 : 0); if(c < v){ v = c; f = 1; } } }
        { const sx = i > 0 && XE[i - 1].ap ? 6 : SARX; if(i > 0 && dp[i - 1][j] + sx < v){ v = dp[i - 1][j] + sx; f = 2; } }   // [18.8] cel cu ora aproximativă se sare mai ușor decât să împingă de pe tură unul cu ora sigură
        if(j > 0 && dp[i][j - 1] + sarT[j - 1] < v){ v = dp[i][j - 1] + sarT[j - 1]; f = 3; }
        dp[i][j] = v; w[i][j] = f;
      }
      const cost = dp[nX][nU] + Math.abs(B - 8) * 0.6;   // avansul obișnuit (~8 min) contează mai ales când sunt puține tramvaie
      if(!best || cost < best.cost) best = { cost, B, w };
    }
    const p0 = prop.length;
    for(let i = nX, j = nU; i > 0 || j > 0;){
      const f = best.w[i][j];
      if(f === 1){ const ex = XE[i - 1], u = UT[j - 1], dd = tarz(ex, u.st - ex.em - best.B); prop.push({ ex, u, c: Math.abs(dd) * (dd < 0 ? 1.5 : 1) * ace(ex, u) + pen(ex, u) + sfarsit(ex, u) + alta(ex, u) }); if(u.n === 1 && prop[prop.length - 1].c <= 12) dim.set(ex.k.split('|')[0], u.x.dep + '|' + u.x.k); i--; j--; }
      else if(f === 2) i--; else j--;
    }
    // [19.9] ORDINEA INTRĂRILOR — împărțirea merge după ordinea ieșirilor; două vagoane ieșite aproape deodată pot fi ieșite pe dos (3886 și 3887 pe 24.12:
    // turele 1/10 și 4/10, de la 04:25 și 04:40, care intră în depou la 11:33 și 11:51). Dacă au intrat în depou clar în ordinea cealaltă, își schimbă turele.
    // Se face înainte de ieșirile de după-amiază, ca și schimbul 2 să pornească de la tura bună.
    if(jum === 'd'){
      const L = prop.slice(p0).filter(q => q.u.n === 1 && (!q.u.x.s2 || q.u.x.s2.d) && q.ex.Rs.length), intr = q => q.ex.Rs[q.ex.Rs.length - 1], dif = (q, u) => Math.abs(intr(q) - u.b.r - 12);
      const V = []; for(const a of L) for(const b of L){
        if(a.u.st >= b.u.st || a.u.x.dep !== b.u.x.dep || b.u.st - a.u.st > 20 || Math.abs(a.u.b.r - b.u.b.r) < 8) continue;
        if((intr(a) - intr(b)) * (a.u.b.r - b.u.b.r) >= 0 || Math.abs(intr(a) - intr(b)) < 8 || dif(a, b.u) > 25 || dif(b, a.u) > 25) continue;
        const s = dif(a, a.u) + dif(b, b.u) - dif(a, b.u) - dif(b, a.u); if(s >= 15) V.push([s, a, b]);
      }
      const F = new Set(); for(const [, a, b] of V.sort((x, y) => y[0] - x[0])){ if(F.has(a) || F.has(b)) continue; F.add(a); F.add(b); [a.u, b.u] = [b.u, a.u]; for(const q of [a, b]) if(q.c <= 12) dim.set(q.ex.k.split('|')[0], q.u.x.dep + '|' + q.u.x.k); }
    }
  }
  // o tură luată din două depouri (Titan din Dudești și din Giurgiu): rămâne la potrivirea mai bună
  prop.sort((a, b) => a.c - b.c);
  for(const p of prop){ if(m.has(p.ex.k) || luate.has(p.u.tk)) continue; m.set(p.ex.k, p.u.b); cost.set(p.ex.k, p.c); luate.set(p.u.tk, p.c); }
  // [16.88] pasul 2 — ce a rămas: tura cea mai apropiată, cea care pornește puțin după ieșire; o tură = un tramvai
  const Q = [];
  for(const ex of X){
    if(m.has(ex.k)) continue;
    for(const u of U){
      if(luate.has(u.tk) || (ex.lin.size && !ex.lin.has(u.x.lin))) continue;
      const d = tarz(ex, u.st - ex.em); if(d < -20 || d > 35) continue;
      Q.push({ ex, u, sc: (d >= 0 ? d : -1.5 * d) * ace(ex, u) + pen(ex, u) + sfarsit(ex, u) + alta(ex, u) });
    }
  }
  Q.sort((a, b) => a.sc - b.sc);
  for(const q of Q){ if(m.has(q.ex.k) || luate.has(q.u.tk)) continue; m.set(q.ex.k, q.u.b); cost.set(q.ex.k, q.sc); luate.set(q.u.tk, q.sc); }
  // pasul 3 — tramvaiele de dimineață rămase fără tură, la un depou, pe o linie, față de turele nedate care porniseră deja
  const rX = {}, rU = {}, pune = (o, k, q) => (o[k] = o[k] || []).push(q);
  for(const ex of X){ const b = m.get(ex.k); if(ex.dep !== '_' && ex.l && ex.em < 660 && (!b || (cost.get(ex.k) > 12 && b.x.lin === ex.l))) pune(rX, ex.dep + '|' + ex.l, ex); }
  for(const u of U) if(u.n === 1 && !(luate.get(u.tk) <= 12)) pune(rU, u.x.dep + '|' + u.x.lin, u);
  const laSch = (ex, u) => { const c = u.x.s2 && !u.x.s2.d && u.b.r != null ? _gpsCapN(u.b.c) : ''; return !!c && ex.Cm.some(q => q[0] === c && q[1] <= u.b.r + 10 && q[2] >= u.b.r - 15); };
  for(const [g, x] of Object.entries(rX)){
    const u = rU[g]; if(!u) continue;
    // [17.8] (a) ieșit mult după ora turei, dar la ora schimbului era chiar la capătul unde se face schimbul turei
    // (405 pe 22.12: ieșit la 07:55, la Romprim între 14:47 și 14:58; tura 9/1, de la 06:04, se schimbă la Romprim la 14:54)
    const P = []; for(const ex of x) for(const q of u) if(!m.has(ex.k) && !luate.has(q.tk) && ex.em >= q.st && ex.em - q.st <= 240 && laSch(ex, q)) P.push([ex, q]);
    for(const [ex, q] of P) if(P.filter(p => p[0] === ex || p[1] === q).length === 1){ m.set(ex.k, q.b); cost.set(ex.k, 6); luate.set(q.tk, 6); }
    // [18.3] un singur tramvai cu potrivire slabă și o singură tură rămasă, chiar a lui, fără alt vagon ieșit pe-aproape: e a lui (3885 pe 23.12: ieșit la 05:58, tura 13/10 de la 06:18)
    // [18.5] nu se mai numără vagonul ieșit mult după ora turei (ex. pe la 10, altul din Dudești pe linia 10): din cauza lui 3885 își pierdea tura
    const y = x.filter(ex => u.some(q => Math.abs(q.st - ex.em) <= (ex.ap ? 200 : 90))), x3 = y.length === 1 ? y : x, are0 = m.get(x3[0].k);
    if(x3.length === 1 && u.length === 1 && (are0 === u[0].b || (!luate.has(u[0].tk) && (!are0 || pen(x3[0], { x: are0.x }) >= 5))) && u[0].st - x3[0].em >= 0 && u[0].st - x3[0].em <= 25 && sfarsit(x3[0], u[0]) <= 2
      && !X.some(e => e !== x3[0] && e.dep === x3[0].dep && e.l === x3[0].l && e.em < 660 && Math.abs(e.em - x3[0].em) <= 25)){
      if(are0 && are0 !== u[0].b) luate.delete(are0.x.dep + '|' + are0.x.k + '|' + are0.n);   // avea, slab potrivită, o tură de la alt depou
      m.set(x3[0].k, u[0].b); cost.set(x3[0].k, 10); luate.set(u[0].tk, 10); continue; }
    // [17.4] (b) prin eliminare: un singur tramvai văzut târziu (fără oră de ieșire bună) și o singură tură
    if(x.length !== 1 || u.length !== 1 || !x[0].ap || cost.get(x[0].k) <= 12) continue;
    const d = x[0].em - u[0].st; if(d < 0 || d > 180 || sfarsit(x[0], u[0]) > 6) continue;
    m.set(x[0].k, u[0].b); cost.set(x[0].k, 10); luate.set(u[0].tk, 10);
  }
  // [18.4] ORDINEA PE LINIE — vagoanele merg unul după altul în ordinea turelor (… 8, 9, 10, 11 …, ca pe un inel). Două ture care pleacă la câteva
  // minute una de alta nu se pot deosebi după ora ieșirii: 401 și 415 pe 23.12 (10/1 de la 05:00, 21/1 de la 05:04) erau inversate, dar pe linie
  // 415 era între 9 și 11, iar 401 lângă 19 și 20. Se schimbă între ele doar dacă AMÂNDOUĂ ajung la locul lor, la mai multe ore ale dimineții.
  {
    const med = a => a.sort((x, y) => x - y)[a.length >> 1], peL = {};
    for(const ex of X){ const b = m.get(ex.k); if(b && b.n === 1 && ex.Cm.length > 1) (peL[b.x.lin] = peL[b.x.lin] || []).push(ex); }
    const nrT = ex => parseInt(m.get(ex.k).x.k, 10) || 0;
    const sir = t => { let bun = 0; const N = t.length; for(let k = 0; k < N; k++){ const L = []; for(let i = 0; i < N; i++){ const q = t[(k + i) % N]; let j = L.findIndex(z => z >= q); if(j < 0) j = L.length; L[j] = q; } if(L.length > bun) bun = L.length; } return bun; };   // câte ture sunt în ordine pe inel
    // câte locuri e departe tramvaiul e de locul turei nr q (între tura de dinainte și cea de după, pe inel, fără cele două comparate)
    const departe = (I, e, alt, q) => {
      const R = I.filter(z => z !== e && z !== alt), N = R.length, loc = I.filter(z => z !== alt).indexOf(e); let p = -1, u = -1, dp = 1e9, du = 1e9;
      R.forEach((z, i) => { const w = nrT(z); if(w === q) return; const x = (q - w + 100) % 100, y = (w - q + 100) % 100; if(x < dp){ dp = x; p = i; } if(y < du){ du = y; u = i; } });
      const cd = (a, b) => { const d = Math.abs(a - b) % N; return Math.min(d, N - d); };
      return Math.min(cd(loc, p + 1), cd(loc, u));
    };
    for(const LX of Object.values(peL)){
      if(LX.length < 8) continue;
      const nc = {}, dur = []; for(const ex of LX) ex.Cm.forEach((c, i) => { nc[c[0]] = (nc[c[0]] || 0) + 1; const u = ex.Cm[i + 1]; if(u && u[0] !== c[0] && u[1] > c[2]) dur.push(u[1] - c[2]); });
      const K = Object.keys(nc).sort((a, b) => nc[b] - nc[a]).slice(0, 2); if(K.length < 2 || dur.length < 5) continue;
      const jum = med(dur) || 60, ulL = Math.max(...LX.map(ex => ex.ul)), inel = [];
      for(const ref of [480, 540, 600, 660]) if(ref <= ulL){
        const P = []; for(const ex of LX){ const c = ex.Cm.filter(c => c[1] <= ref).pop(); if(!c || !K.includes(c[0]) || ref - c[2] > jum * 1.4 || ex.ul < ref - 15) continue; P.push([(c[0] === K[0] ? 0 : 1) + Math.min(0.99, Math.max(0, ref - c[2]) / (jum * 1.4)), ex]); }
        if(P.length >= 8) inel.push(P.sort((a, b) => b[0] - a[0]).map(q => q[1]));   // cel mai din față întâi
      }
      const bune = inel.filter(I => sir(I.map(nrT)) >= I.length * 0.75);   // doar unde ordinea se vede clar
      if(!bune.length || bune.length * 2 <= inel.length) continue;
      for(let pas = 0; pas < 4; pas++){
        let best = null;
        for(let i = 0; i < LX.length; i++) for(let j = i + 1; j < LX.length; j++){
          const a = LX[i], b = LX[j], A1 = m.get(a.k), B1 = m.get(b.k), sa = _gpsHM(A1.x.s1.i), sb = _gpsHM(B1.x.s1.i);
          if(a.dep !== b.dep || a.dep === '_' || Math.abs(sa - sb) > 15 || Math.abs(nrT(a) - nrT(b)) < 3 || pen(a, { x: B1.x }) >= 5 || pen(b, { x: A1.x }) >= 5) continue;
          if(sfarsit(a, { x: B1.x, n: 1, b: B1 }) >= 8 || sfarsit(b, { x: A1.x, n: 1, b: A1 }) >= 8) continue;
          let da = 0, n = 0, sum = 0;
          for(const I of bune){ if(!I.includes(a) || !I.includes(b)) continue; n++;
            const na = nrT(a), nb = nrT(b), v1 = departe(I, a, b, na), v2 = departe(I, b, a, nb), n1 = departe(I, a, b, nb), n2 = departe(I, b, a, na);
            sum += v1 + v2 - n1 - n2; if(v1 >= 3 && v2 >= 3 && n1 <= 1 && n2 <= 1) da++; }
          if(n && da * 2 > n && (!best || sum / n > best.s)) best = { a, b, A1, B1, s: sum / n };
        }
        if(!best) break;
        const ca = cost.get(best.a.k), cb = cost.get(best.b.k);
        m.set(best.a.k, best.B1); m.set(best.b.k, best.A1); cost.set(best.a.k, ca); cost.set(best.b.k, cb);
        luate.set(best.B1.x.dep + '|' + best.B1.x.k + '|1', ca); luate.set(best.A1.x.dep + '|' + best.A1.x.k + '|1', cb);
      }
    }
  }
  // [18.5] FĂRĂ TURĂ, DAR LA RÂND — turele merg la rând (1 2 3 4 5 …). Vagonul prins târziu de GPS (ieșit pe la 4 dimineața, fără semnal) n-are oră
  // de ieșire bună, dar pe linie e între doi vecini cu tura știută: dacă între ei lipsesc exact atâtea ture câte vagoane fără tură sunt, e tura lui.
  // Vagonul cu ora ieșirii sigură, dar departe de ora turei, a ieșit târziu din depou și nu mai intră la rând: nu se ghicește nimic.
  {
    const bun = ex => { const b = m.get(ex.k); return b && b.n === 1 && cost.get(ex.k) <= 12 ? parseInt(b.x.k, 10) || 0 : 0; }, peL = {};
    for(const ex of X) if(ex.em < 660 && ex.Cm.length > 1){ const b = m.get(ex.k), l = b && cost.get(ex.k) <= 12 ? (b.n === 1 ? b.x.lin : '') : ex.l; if(l) (peL[l] = peL[l] || []).push(ex); }
    for(const [lin, LX] of Object.entries(peL)){
      const TL = U.filter(u => u.n === 1 && u.x.lin === lin); if(LX.length < 8) continue;
      const nc = {}, dur = []; for(const ex of LX) ex.Cm.forEach((c, i) => { nc[c[0]] = (nc[c[0]] || 0) + 1; const u = ex.Cm[i + 1]; if(u && u[0] !== c[0] && u[1] > c[2]) dur.push(u[1] - c[2]); });
      const K = Object.keys(nc).sort((a, b) => nc[b] - nc[a]).slice(0, 2); if(K.length < 2 || dur.length < 5) continue;
      dur.sort((a, b) => a - b); const jum = dur[dur.length >> 1] || 60, ulL = Math.max(...LX.map(ex => ex.ul)), vot = new Map(), inele = [], vechi = [], mx = Math.max(0, ...TL.map(u => parseInt(u.x.k, 10) || 0)), dist = (a, b) => ((b - a) % mx + mx) % mx;
      for(const ref of [450, 480, 510, 540, 570, 600, 630, 660]) if(ref <= ulL){
        const P = []; for(const ex of LX){ const c = ex.Cm.filter(c => c[1] <= ref).pop(); if(!c || !K.includes(c[0]) || ref - c[2] > jum * 1.4 || ex.ul < ref - 15) continue; P.push([(c[0] === K[0] ? 0 : 1) + Math.min(0.99, Math.max(0, ref - c[2]) / (jum * 1.4)), ex]); }
        if(P.length >= 8) inele.push(P.sort((a, b) => b[0] - a[0]).map(q => q[1]));
      }
      if(inele.length < 2) continue;
      // [18.9] doi vecini din același depou, ieșiți la câteva minute unul de altul, inversați: ora ieșirii nu-i deosebește, rândul da
      // (41 pe 23.12: pe linie 4 · 3802 · 3820 · 3805 · 3812 …, iar după oră 3820 primise 8 și 3812 primise 6; turele pornesc la 6 minute una de alta)
      for(let pas = 0; pas < 6; pas++){
        let best = null;
        for(const x of LX) for(const y of LX){                                      // x: tura mai mare, dar merge ÎNAINTEA lui y
          if(x === y || x.dep !== y.dep || x.dep === '_' || x.ap || y.ap) continue;
          const qx = bun(x), qy = bun(y); if(!qx || !qy || qx <= qy || qx - qy > 6) continue;   // pe inel, după ultima tură vine iar prima (20 înaintea lui 2 e bine)
          const bx = m.get(x.k), by = m.get(y.k); if(bx.x.dep !== by.x.dep || Math.abs(_gpsHM(bx.x.s1.i) - _gpsHM(by.x.s1.i)) > 12 || Math.abs(x.em - y.em) > 6) continue;
          let n = 0, inv = 0;
          for(const I0 of inele){
            const I = I0.filter(ex => ex.dep === x.dep), N = I.length, i = I.indexOf(x), j = I.indexOf(y); if(i < 0 || j < 0 || N < 6) continue; n++;
            const d = (j - i + N) % N; if(d > 4 || d * 2 >= N) continue;
            let ok = true; for(let z = 1; z < d; z++){ const q = bun(I[(i + z) % N]); if(q && !I[(i + z) % N].ap && (q <= qy || q >= qx)) ok = false; }   // între ei doar ture dintre ale lor (sau neștiute)
            if(ok) inv++;
          }
          if(n < 3 || inv < n) continue;
          const sf = (e, b) => sfarsit(e, { x: b.x, n: 1, b }); if(sf(x, by) + sf(y, bx) > sf(x, bx) + sf(y, by) || Math.max(sf(x, by), sf(y, bx)) >= 8) continue;   // ora schimbului are ultimul cuvânt
          if(!best || qx - qy > best.d) best = { d: qx - qy, x, y, bx, by };
        }
        if(!best) break;
        const cx = cost.get(best.x.k), cy = cost.get(best.y.k), tk = b => b.x.dep + '|' + b.x.k + '|1';
        m.set(best.x.k, best.by); m.set(best.y.k, best.bx); luate.set(tk(best.by), cx); luate.set(tk(best.bx), cy);
      }
      // [18.8] întâi între vagoanele cu ora SIGURĂ, pe rândul depoului lor: câte vagoane cu ora aproximativă sunt între două sigure, atâtea ture lipsesc
      // între ele → se pun strict la rând, chiar dacă după oră primiseră altă tură (41 pe 23.12: între 4 și 12 erau șase vagoane și turele 5 6 7 8 10 11).
      const fix = new Set(), sig = ex => ex.ap && !fix.has(ex) ? 0 : bun(ex), pd = new Map();
      for(const d of new Set(LX.map(ex => ex.dep))) if(d !== '_') for(const I0 of inele){
        const I = I0.filter(ex => ex.dep === d && (!bun(ex) || m.get(ex.k).x.dep === d)), N = I.length; if(N < 6) continue;
        const tin = new Set(I.filter(sig).map(ex => sig(ex))), lb = TL.filter(u => u.x.dep === d && !tin.has(parseInt(u.x.k, 10)));
        const langa = (i, sens, a) => { for(let z = 1, n = 0; z < N && n < 3; z++){ const q = sig(I[((i + sens * z) % N + N) % N]); if(!q) continue; n++; const e = sens < 0 ? dist(q, a) : dist(a, q); if(e && e <= 6) return true; } return false; };
        for(let i = 0; i < N; i++){
          const a = sig(I[i]); if(!a || sig(I[(i + 1) % N])) continue;
          const G = []; let j = i + 1; while(j < i + N && !sig(I[j % N])) G.push(I[j++ % N]);
          const b = sig(I[j % N]); if(!b || a === b || G.length > 7 || G.some(ex => !ex.ap) || dist(a, b) > G.length + 5 || (!langa(i, -1, a) && !langa(j % N, 1, b))) continue;
          const nr = u => dist(a, parseInt(u.x.k, 10)), L = lb.filter(u => nr(u) > 0 && nr(u) < dist(a, b)).sort((x, y) => nr(x) - nr(y));
          if(L.length === G.length) G.forEach((ex, z) => { const w = pd.get(ex) || new Map(); w.set(L[z], (w.get(L[z]) || 0) + 1); pd.set(ex, w); });
        }
      }
      { const P = [], nI = inele.length;
        for(const [ex, w] of pd){ const [u, n] = [...w].sort((a, b) => b[1] - a[1])[0], tot = [...w.values()].reduce((a, b) => a + b, 0), d = ex.em - u.st; if(n >= 2 && n >= tot * 0.6 && n * 2 >= nI && d > -40 && d < 400 && sfarsit(ex, u) < 8) P.push([n, ex, u]); }
        for(const [n, ex, u] of P.sort((a, b) => b[0] - a[0])){
          if([...fix].some(e => m.get(e.k) === u.b) || P.some(p => p[2] === u && p[1] !== ex && p[0] === n)) continue;
          fix.add(ex); const are = m.get(ex.k); if(are === u.b){ cost.set(ex.k, Math.min(11, cost.get(ex.k))); continue; }
          if(are) luate.delete(are.x.dep + '|' + are.x.k + '|' + are.n);
          const z = X.find(q => q !== ex && m.get(q.k) === u.b); if(z){ m.delete(z.k); cost.delete(z.k); }
          m.set(ex.k, u.b); cost.set(ex.k, 11); luate.set(u.tk, 11);
        }
      }
      // tura dată după o oră de ieșire aproximativă, dar care pe linie nu e deloc la rândul ei (vecinii cu ora sigură au alte numere), nu e a lui
      for(const ex of LX){
        const q = ex.ap && !fix.has(ex) && bun(ex); if(!q) continue; let da = 0, n = 0;
        for(const I of inele){ const N = I.length, i = I.indexOf(ex); if(i < 0) continue; let a = 0, b = 0, pa = 0, pb = 0;
          for(let z = 1; z < N && !a; z++){ const e = I[(i - z + N) % N]; if(sig(e)){ a = bun(e); pa = z; } }
          for(let z = 1; z < N && !b; z++){ const e = I[(i + z) % N]; if(sig(e)){ b = bun(e); pb = z; } }
          if(!a || !b || a === b || dist(a, b) > 8 || pa > 3 || pb > 3) continue; n++;
          if(dist(a, q) >= dist(a, b) && Math.min(dist(q, a), dist(b, q)) >= 3) da++; }
        if(n >= 2 && da >= n * 0.75){ const b = m.get(ex.k), tk = b.x.dep + '|' + b.x.k + '|' + b.n; vechi.push([ex, b, tk, cost.get(ex.k), luate.get(tk)]); luate.delete(tk); m.delete(ex.k); cost.delete(ex.k); }
      }
      const lib = TL.filter(u => !(luate.get(u.tk) <= 12)), nI = inele.length;
      // [18.6] și pe rândul fiecărui depou: pe 41 vagoanele din București Noi / Victoria intră printre cele din Alexandria, iar între ale Alexandriei
      // ordinea se vede limpede (23.12: 28 ? 2 ? 4 ? ? ? 8 → 1, 3, 5, 6, 7). Vecinii vecinilor se caută mai departe, peste vagoanele fără tură.
      const deps = [...new Set(LX.map(ex => ex.dep))].filter(d => d !== '_' && TL.some(u => u.x.dep === d));
      for(const I0 of inele){ const vz = new Map();
        for(const dd of ['', ...deps]){
          const I = dd ? I0.filter(ex => ex.dep === dd && (!bun(ex) || m.get(ex.k).x.dep === dd)) : I0, lb = dd ? lib.filter(u => u.x.dep === dd) : lib, N = I.length; if(N < 6) continue;
          const langa = (i, sens, a) => { for(let z = 1, n = 0; z < N && n < 3; z++){ const q = bun(I[((i + sens * z) % N + N) % N]); if(!q) continue; n++; const d = sens < 0 ? dist(q, a) : dist(a, q); if(d && d <= 5) return true; } return false; };
          for(let i = 0; i < N; i++){
            const a = bun(I[i]); if(!a || bun(I[(i + 1) % N])) continue;
            const G = []; let j = i + 1; while(j < i + N && !bun(I[j % N])) G.push(I[j++ % N]);
            const b = bun(I[j % N]); if(!b || a === b || G.length > 3 || dist(a, b) > G.length + (dd ? 4 : 3) || !langa(i, -1, a) || !langa(j % N, 1, b)) continue;   // vecinii înșiși trebuie să fie la rând
            const L = lb.filter(u => { const q = parseInt(u.x.k, 10), d = dist(a, q); return d > 0 && d < dist(a, b); }).sort((x, y) => dist(a, parseInt(x.x.k, 10)) - dist(a, parseInt(y.x.k, 10)));
            if(L.length === G.length) G.forEach((ex, z) => { const e = vz.get(ex); if(e === undefined) vz.set(ex, L[z]); else if(e !== L[z]) vz.set(ex, null); });
          }
        }
        for(const [ex, u] of vz) if(u){ const w = vot.get(ex) || new Map(); w.set(u, (w.get(u) || 0) + 1); vot.set(ex, w); }
      }
      const P = [];
      for(const [ex, w] of vot){ const [u, n] = [...w].sort((a, b) => b[1] - a[1])[0], tot = [...w.values()].reduce((a, b) => a + b, 0); if(n < 2 || n < tot * 0.75 || n * 2 < nI) continue; P.push([n, ex, u]); }
      for(const [n, ex, u] of P.sort((a, b) => b[0] - a[0])){
        if(luate.get(u.tk) <= 12 || P.some(p => p[2] === u && p[1] !== ex && p[0] === n) || (ex.dep !== '_' && !_gpsTuraProprie(ex.dep, u.x.dep, lin))) continue;
        const d = ex.em - u.st; if(!ex.ap || d < -40 || d > 400 || sfarsit(ex, u) >= 8) continue;
        const are = m.get(ex.k); if(are) luate.delete(are.x.dep + '|' + are.x.k + '|' + are.n);
        const z = X.find(q => q !== ex && m.get(q.k) === u.b); if(z){ m.delete(z.k); cost.delete(z.k); }
        m.set(ex.k, u.b); cost.set(ex.k, 11); luate.set(u.tk, 11);
      }
      for(const [ex, b, tk, c, l] of vechi) if(!m.has(ex.k) && !luate.has(tk)){ m.set(ex.k, b); cost.set(ex.k, c); luate.set(tk, l); }   // rândul n-a arătat clar altă tură: rămâne cea veche
    }
  }
  // [17.7] vagonul ieșit după-amiaza a primit altă tură (sau niciuna), deși tura lui de dimineață a rămas nedată și pornește cam atunci:
  // și-o ia înapoi (22.12: 3865 pe 18/5 a ieșit înaintea lui 411 pe 16/5; în ordinea ieșirilor, 411 primea 5/5, iar 16/5 rămânea liberă)
  const dimT = new Map(); for(const ex of X){ const b = m.get(ex.k); if(b && b.n === 1) dimT.set(ex.k.split('|')[0], b.x.dep + '|' + b.x.k); }
  for(const ex of X){
    const a = ex.em >= 660 && dimT.get(ex.k.split('|')[0]), are = m.get(ex.k); if(!a || (are && (are.n === 1 || are.x.dep + '|' + are.x.k === a))) continue;
    const u = U.find(u => u.n === 2 && u.x.dep + '|' + u.x.k === a); if(!u || (ex.lin.size && !ex.lin.has(u.x.lin))) continue;
    const d = u.st - ex.em; if(d < -6 || d > 18) continue;
    // [17.9] tura dată unui vagon care n-a avut nicio tură dimineața, printr-o potrivire slabă (peste 12, nici nu se arată) sau unuia din alt
    // depou: întâietate are cel care a făcut-o dimineața (22.12: alt vagon de pe 5 ținea 16/5, iar 411 rămânea cu 5/5)
    if(luate.has(u.tk)){ const z = X.find(q => m.get(q.k) === u.b); if(!z || (dimT.has(z.k.split('|')[0]) && cost.get(z.k) <= 12 && pen(z, u) < 5)) continue; m.delete(z.k); cost.delete(z.k); }
    if(are) luate.delete(are.x.dep + '|' + are.x.k + '|' + are.n);
    const c = Math.abs(d - 8) * 0.5; m.set(ex.k, u.b); cost.set(ex.k, c); luate.set(u.tk, c);
  }
  // [20.5] VAGONUL ÎNTORS PE TURA LUI — a intrat în depou în timpul turei și a ieșit iar pe aceeași linie, înainte să se termine (140 pe 24.12: tura 14/1,
  // intrat la 10:13 în Depoul Victoria, apoi iar pe linia 1, fără tură). Își ia tura înapoi, dacă între timp n-a luat-o alt vagon.
  // [20.6] se face întâi (altfel primea tura altuia, 19.8), iar la urmă încă o dată, pentru cei la care nu era clar dacă au fost înlocuiți
  const intors = intai => {
    const are = ex => m.has(ex.k) && cost.get(ex.k) <= 12, pl = ex => ex.k.split('|')[0], P = [];
    const avea = q => { const b = m.get(q.k); return !!b && cost.get(q.k) - (b.n === 1 ? sfarsit(q, { x: b.x, n: 1, b }) : 0) <= 12; };   // intrarea în depou îi scumpise tura (ca la 19.8)
    // [20.6] INVERSATE — vagonul întors (244 pe 24.12: tura 7/11, intrat în depou și ieșit iar) primise schimbul 2 al altei ture (5/11), pentru că ieșise cam la ora ei,
    // iar vagonul care făcuse 5/11 dimineața (3897) rămânea cu 7/11. Fiecare își ia tura lui de dimineață.
    // Cât celălalt n-a ieșit încă, se așteaptă până la 15 minute după ora turei; dacă nu mai iese, tura rămâne la cel care a ieșit la ora ei.
    const dupa = ex => { const n = {}; for(const c of ex.Cm) if(c[3]) n[c[3]] = (n[c[3]] || 0) + 1; return (Object.entries(n).sort((a, b) => b[1] - a[1])[0] || [''])[0]; }, acumM = Math.max(0, ...X.map(q => q.ul));
    const dimin = ex => X.filter(q => pl(q) === pl(ex) && q.em < ex.em && avea(q) && m.get(q.k).n === 1).sort((a, b) => b.em - a.em)[0];
    for(const ex of X){
      const b = are(ex) && m.get(ex.k); if(!b || b.n !== 2 || !b.x.s2.d) continue;
      const ex0 = dimin(ex), x = ex0 && m.get(ex0.k).x; if(!x || x === b.x || x.lin !== b.x.lin || !x.s2 || x.s2.d) continue;   // tura lui merge mai departe fără intrare în depou
      const r2 = _gpsHM(x.s2.r), i2 = _gpsHM(b.x.s2.i), l = dupa(ex); if(r2 == null || i2 == null || ex.em > r2 - 60 || (l && l !== x.lin)) continue;
      const o0 = X.find(q => pl(q) !== pl(ex) && avea(q) && m.get(q.k).n === 1 && m.get(q.k).x === b.x); if(!o0) continue;   // cine a făcut dimineața tura primită
      const oe = X.find(q => pl(q) === pl(o0) && q.em > o0.em && q.em >= i2 - 35 && q.em <= i2 + 45 && [x.lin, ''].includes(dupa(q)));
      if(oe ? are(oe) && m.get(oe.k).x !== x : acumM > i2 + 15) continue;
      if(X.some(q => q !== oe && pl(q) !== pl(ex) && are(q) && m.get(q.k).x === x)) continue;   // tura lui o face acum altcineva
      const i0 = ex.em >= _gpsHM(x.s1.r) - 15 ? 2 : 1, s = i0 === 2 ? x.s2 : x.s1;
      m.set(ex.k, { x, n: i0, r: _gpsHM(s.r), c: capS(x, i0) }); cost.set(ex.k, 11); if(cost.get(ex0.k) > 12) cost.set(ex0.k, 11);
      if(oe){ m.set(oe.k, b); cost.set(oe.k, 8); }
    }
    for(const ex of X){
      if(are(ex)) continue;
      const ex0 = X.filter(q => q !== ex && pl(q) === pl(ex) && q.em < ex.em && avea(q)).sort((a, b) => b.em - a.em)[0]; if(!ex0) continue;
      const x = m.get(ex0.k).x, r1 = _gpsHM(x.s1.r), cap = x.s2 && !x.s2.d, i0 = m.get(ex0.k).n === 2 || (cap && ex.em >= r1 - 15) ? 2 : 1, s = i0 === 2 ? x.s2 : x.s1;
      const r = cap || i0 === 2 ? _gpsHM(x.s2.r) : r1; if(r == null || r1 == null || ex.em > r - 60) continue;   // tura e aproape gata: iese pentru altceva
      const n = {}; for(const c of ex.Cm) if(c[3]) n[c[3]] = (n[c[3]] || 0) + 1;
      if((Object.entries(n).sort((a, b) => b[1] - a[1])[0] || [''])[0] !== x.lin) continue;   // linia pe care merge după ieșire
      if(X.some(q => pl(q) !== pl(ex) && are(q) && m.get(q.k).x === x && (m.get(q.k).n === i0 || (m.get(q.k).n === 1 && cap)))) continue;   // altul îi face tura
      if(intai && X.some(q => pl(q) !== pl(ex) && !are(q) && q.dep === ex.dep && q.em < ex.em && q.em >= Math.min(...(ex0.Rm.length ? ex0.Rm : [ex.em])) && dupa(q) === x.lin && !dimin(q))) continue;   // poate altul a ieșit în locul lui
      P.push([ex, { x, n: i0, r: _gpsHM(s.r), c: capS(x, i0) }, ex0]);
    }
    for(const [ex, b, ex0] of P){ m.set(ex.k, b); cost.set(ex.k, 11); if(cost.get(ex0.k) > 12) cost.set(ex0.k, 11); }
  };
  intors(true);
  // [19.8] VAGONUL IEȘIT ÎN LOCUL ALTUIA — un vagon iese după-amiaza, în mijlocul schimbului 2, și nu se potrivește cu ora niciunei ture
  // (327 pe 23.12: dimineața 19/5, seara pe linia 1, în locul vagonului de pe 6/1). Primește tura vagonului care tocmai a intrat în depou înainte de
  // sfârșitul schimbului (același depou, aceeași linie). Dacă acela n-avea tură, ia tura rămasă fără vagon, numai când e una singură. Două variante = nu se ghicește.
  {
    const are = ex => m.has(ex.k) && cost.get(ex.k) <= 12, dupa = ex => { const n = {}; for(const c of ex.Cm) if(c[3]) n[c[3]] = (n[c[3]] || 0) + 1; return (Object.entries(n).sort((a, b) => b[1] - a[1])[0] || [''])[0]; };   // linia pe care merge după ieșire
    const intrat = (ex, t) => (ex.Rs || []).some(r => r >= t - 150 && r <= t + 45);
    // intrarea prea devreme în depou îi scumpise tura (sfarsit): aici tocmai ea arată că a fost înlocuit, deci nu se pune la socoteală
    const avea = q => { const b = m.get(q.k); return !!b && cost.get(q.k) - (b.n === 1 ? sfarsit(q, { x: b.x, n: 1, b }) : 0) <= 12; };
    const alSau = q => { const b = m.get(q.k); return b.n === 2 || (b.x.s2 && !b.x.s2.d) ? b.x : null; };   // tura pe care o avea după-amiaza
    const rest = X.filter(ex => ex.dep !== '_' && !are(ex)).map(ex => [ex, dupa(ex)]).filter(q => q[1]), P = [];
    for(const [ex, l] of rest){
      if(ex.em < 660) continue;
      const bun = x => { if(!x || !x.s2 || x.lin !== l || x.dep !== ex.dep) return false; const a = _gpsHM(x.s2.i), r = _gpsHM(x.s2.r); return a != null && r != null && ex.em >= a - 20 && ex.em <= r - 60; };
      const V = X.filter(q => q !== ex && q.dep === ex.dep && avea(q) && intrat(q, ex.em) && bun(alSau(q)) && q.Rs.every(r => r < _gpsHM(alSau(q).s2.r) - 60));
      if(V.length){ if(V.length === 1) P.push([ex, alSau(V[0])]); continue; }
      // cel intrat în depou n-avea tură: tura rămasă fără vagon
      if(rest.filter(q => q[0] !== ex && q[0].dep === ex.dep && q[1] === l && intrat(q[0], ex.em)).length !== 1) continue;
      const L = T.filter(x => bun(x) && !X.some(q => are(q) && (b => b.x === x && (b.n === 2 || !x.s2.d))(m.get(q.k))));
      if(L.length === 1) P.push([ex, L[0]]);
    }
    for(const [ex, x] of P){ if(P.some(q => q[0] !== ex && q[1] === x)) continue; m.set(ex.k, { x, n: 2, r: _gpsHM(x.s2.r), c: x.s2.c || '' }); cost.set(ex.k, 11); }
  }
  intors(false);
  if(T.length) A[zi] = { D, m, c: cost };   // indicatorii încă neîncărcați: încercăm iar data viitoare
  return m;
}
function _gpsSchimburi(t){
  if(t._sch) return t._sch;
  const M = _gpsAlocZi(t.zi), seg = [];
  for(const e of t.E){
    if(e[0] !== 'I') continue;
    const best = M.get(t.pl + '|' + e[1]); if(!best) continue;
    const m = _gpsMin(e[1]), tdep = best.x.dep;
    seg.push({ sch: best.n, tur: best.x.k, tdep, de: m, pana: best.r, c: best.c });
    // schimbul 2 care preia tramvaiul la capăt (nu din depou) e tot pe tramvaiul ăsta
    if(best.n === 1 && best.x.s2 && !best.x.s2.d){ const r2 = _gpsHM(best.x.s2.r); if(r2 != null) seg.push({ sch: 2, tur: best.x.k, tdep, de: best.r, pana: r2, c: best.x.s2.c || '', preia: best.c }); }
  }
  return t._sch = seg;
}
// <<< TURE-GPS
  const COST = 12;   // peste atât, potrivirea ieșirii cu tura e prea slabă ca s-o arătăm
  // db: db.json, ind: indicatorii aprobați ({ id: modificare }), v: gps/zi/<zi>, acum: secunde, nr(pl, h): numărul vagonului
  // [19.7] capătul e scris altfel în ture decât pe traseu: „Banu Manta” / „Bd. Banu Manta”, „Zețari” / „Zețarilor”, „București Noi” / „Depoul Bucurestii Noi”, „CFR” / „C.F.R.”
  const capScurt = s => _gpsCapN(s).replace(/^(bd|depoul?|cartier|pasaj) /, '').replace(/ /g, '').replace(/ii/g, 'i');
  const capAcelasi = (a, b) => { const x = capScurt(a), y = capScurt(b); return !!x && !!y && (x === y || (Math.min(x.length, y.length) >= 5 && (x.startsWith(y) || y.startsWith(x)))); };
  // [19.7] tura s-a terminat dacă a plecat la `ts` de la capătul `cap` (regula din 17.3, folosită și la fiecare citire GPS, fără să așteptăm recalcularea turelor)
  function gata(u, ts, cap) {
    const p = u && u.cs != null && Array.isArray(u.s) && u.s.length ? _gpsHM(u.s[u.s.length - 1][2]) : null; if (p == null || !(ts > 1e9)) return false;
    const m = _gpsMin(ts); return m >= p - 40 && m <= p + 15 && (!u.cs || capAcelasi(u.cs, cap));
  }
  // [23.8] ȘTAMPILA (cerută de autor): turul recunoscut la ieșirea din depou rămâne al vagonului. Turele se refac la 4 minute, de la zero, iar pe 30.12 vagoanele
  // 3838, 3893 și 3843 (linia 10) aveau turul dimineața și l-au pierdut până la prânz. Peste zi, pe linie, vagoanele se amestecă și nu se mai poate ghici.
  // st: { înmatriculare: { d: de când are turul, l: când l-a avut ultima dată (minute), o: turul } }, ținut de la o refacere la alta.
  // Corecturile trec înainte (dimineața turele se mai îndreaptă); ștampila ține doar locul unui tur care a dispărut, niciodată al unuia schimbat sau luat de altul.
  function stampila(st, out, v, zi, m) {
    for (const [pl, u] of Object.entries(out)) {
      const q = st[pl], o = { ...u }; delete o.f;
      st[pl] = { d: q && q.o && q.o.tdep === u.tdep && q.o.tur === u.tur ? q.d : m, l: m, o };
    }
    const luate = new Set(Object.values(out).map(u => u.tdep + '|' + u.tur)), per = { '1': '10', '10': '1' };   // 1 și 10: aceleași capete, STB le încurcă
    for (const [pl, q] of Object.entries(st).sort((a, b) => b[1].l - a[1].l)) {
      const o = q.o, S = o && o.s; if (out[pl] || !v || !v[pl] || !Array.isArray(S) || !S.length || luate.has(o.tdep + '|' + o.tur)) continue;
      const i = _gpsHM(S[0][1]), p = _gpsHM(S[S.length - 1][2]); if (i == null || p == null || m > p + 75) continue;
      if (q.l - q.d < 60 || q.l - i < 120) continue;                                 // ștampila e fermă după o oră cu același tur și două ore de la ora lui
      const t = _gpsTram(pl, v[pl], zi); if (!t.peLinie) continue;                   // e în depou
      const c = t.E.filter(e => e[0] === 'C').pop(); if (!c || (String(c[4]) !== o.lin && per[o.lin] !== String(c[4]))) continue;   // merge acum pe altă linie
      // a stat în depou peste o oră de când a avut turul: a ieșit pentru altceva
      const k = t.E.map(e => e[0]).lastIndexOf('I'), R = k > 0 ? t.E.slice(0, k).filter(e => e[0] === 'R').pop() : null;
      if (R && _gpsMin(t.E[k][1]) > q.l && t.E[k][1] - R[1] > 3600) continue;
      out[pl] = { ...o, st: 1 }; luate.add(o.tdep + '|' + o.tur);
      if (gata(o, c[2], c[3])) out[pl].f = 1;
    }
  }
  function calc(db, ind, v, zi, acum, nr, parc, st) {
    PARC = parc || {};   // [19.4]
    DB = {}; for (const d of _TMP_DEP) if (db[d]) DB[d] = JSON.parse(JSON.stringify(db[d]));
    const incl = new Set(Array.isArray(db._indInclus) ? db._indInclus : []);
    Object.values(ind || {}).filter(p => p && p.id && p.tip === 'tram' && !incl.has(p.id))
      .sort((a, b) => (a.aprobatLa || a.cand || 0) - (b.aprobatLa || b.cand || 0)).forEach(p => { try { _indAplicaUna(DB, p); } catch (e) {} });
    for (const d of Object.keys(DB)) DB[d] = _normDepou(DB[d]);
    _tempCache.clear(); GPS._tzm = {}; GPS._al = {}; GPS.zi = zi; GPS.D = { [zi]: { v } };
    const M = _gpsAlocZi(zi), C = (GPS._al[zi] || {}).c, out = {}, m = _gpsMin(acum);
    for (const [pl, x] of Object.entries(v || {})) {
      const t = _gpsTram(pl, x, zi); if (!t.peLinie) continue;                       // a intrat în depou
      const IT = t.E.filter(e => e[0] === 'I'); let I = IT.pop(); if (!I) continue;  // ieșirea de acum, nu și cea de dimineață
      // [18.3] a intrat puțin în depou și a ieșit iar în timpul aceleiași ture (4016 pe 23.12: 06:54, înapoi 07:49, iar 08:29): tura rămâne
      if (!M.get(pl + '|' + I[1]) && IT.length) { const J = IT.pop(), S = _gpsSchimburi({ pl, zi, E: [J] }); if (S.length && _gpsMin(I[1]) < S[S.length - 1].pana - 30) I = J; }
      const k = pl + '|' + I[1], b = M.get(k); if (!b || (C && C.get(k) > COST)) continue;
      const S = _gpsSchimburi({ pl, zi, E: [I] }); if (!S.length || m > S[S.length - 1].pana + 75) continue;   // retragerea ține până la ~1 oră
      out[pl] = { nr: String(nr(pl, (x && x.h) || {}) || ''), dep: t.dep, tdep: b.x.dep, lin: b.x.lin, tur: b.x.k,
        s: S.map(y => { const o = b.x['s' + y.sch] || {}; return [y.sch, o.i || '', o.r || '']; }) };
      // [17.6] linia turei e cea sigură, văzută azi la TPBI (minute adunate în lt): Mers live o crede și când STB îl dă pe altă linie (417 pe 41)
      { const lt = Object.entries((x && x.h && x.h.lt) || {}).sort((a, b) => b[1] - a[1])[0]; if (lt && lt[0] === 'l' + b.x.lin && lt[1] >= 30) out[pl].ls = 1;
        // [19.8] mutat pe altă linie peste zi: cele mai multe minute sunt ale turei de dimineață (327 pe 23.12: 19/5, apoi 6/1; STB îl dădea pe 11)
        else if (lt && Number(x.h.lt['l' + b.x.lin]) >= 30 && [...M].some(([q, y]) => q !== k && q.startsWith(pl + '|') && 'l' + y.x.lin === lt[0])) out[pl].ls = 1; }
      // [17.3] tura s-a terminat: a plecat de la capătul unde se încheie, între 40 min înainte și 15 min după ora de sfârșit
      // (altă cursă nu mai încape; dacă pleacă de la capăt mult după, încă lucrează și tura e greșită: 3896 pe 22.12)
      const U = S[S.length - 1], c = t.E.filter(e => e[0] === 'C' && e[1] >= I[1]).pop();
      out[pl].cs = U.c || '';   // [19.7] capătul unde se încheie tura
      if (c && gata(out[pl], c[2], c[3])) out[pl].f = 1;
    }
    if (st) stampila(st, out, v, zi, m);   // [23.8]
    GPS.D = {}; GPS._al = {}; GPS._tzm = {};
    return out;
  }
  return { calc, gata, capAcelasi };
})();
let _tureMem = { t: 0, r: null }, _tureDb = { t: 0, v: null }, _tureP = null;
async function _tureDbIa() {   // db.json, ținut 30 de minute; doar depourile de tramvai
  if (_tureDb.v && Date.now() - _tureDb.t < 30 * 60e3) return _tureDb.v;
  try {
    const r = await fetch('https://programstb.com/db.json', { cf: { cacheTtl: 900, cacheEverything: true } });
    if (!r.ok) throw new Error('db.json ' + r.status);
    const d = await r.json(); if (!d || !d.dudesti) throw new Error('db.json');
    delete d.autobuze; delete d.troleibuze; _tureDb = { t: Date.now(), v: d };
  } catch (e) { if (!_tureDb.v) throw e; }
  return _tureDb.v;
}
async function _tureRefa(env, zi) {
  const [db, ind, v, fl] = await Promise.all([_tureDbIa(), indicatoriPublic(env), getJSON(urlBroadcast(env, `gps/zi/${zi}.json`)), _gpsFlota()]);
  if (ind.status !== 200 || !('parc' in ind.corp)) throw new Error('indicatori ' + ind.status);   // fără ei am potrivi cu ore vechi
  // [23.8] ștampilele de la refacerea trecută (a oricărui server); dacă nu se pot citi, cele din memorie
  const inainte = await getJSON(urlBroadcast(env, 'gps/ture.json')).catch(() => _tureMem.r), st = inainte && inainte.zi === zi && inainte.st || {};
  const la = Date.now();
  const r = { zi, la, st, v: TURE_GPS.calc(db, ind.corp.aprobate, _gpsFaraTrol(v, _gpsFl.tb), zi, la / 1000, (pl, h) => fl.get(pl) || h.tl || h.t || '', (ind.corp.parc || {}).z, st) };
  await _fbPut(env, 'gps/ture', r).catch(() => {});
  return r;
}
// [20.4] vagoanele ieșite de curând din depou, scrise la fiecare citire GPS; ținute 20 s
let _iesMem = { t: 0, v: {} };
async function _iesiriIa(env) {
  if (Date.now() - _iesMem.t < 20e3) return _iesMem.v;
  const r = await getJSON(urlBroadcast(env, 'gps/iesiri.json')).catch(() => null);
  _iesMem = { t: Date.now(), v: r && r.v && Date.now() - r.t < 5 * 60e3 ? r.v : {} };
  return _iesMem.v;
}
// [17.3] vagoanele care se retrag, scrise la fiecare citire GPS; ținute 20 s
let _retMem = { t: 0, v: {} };
async function _retragIa(env) {
  if (Date.now() - _retMem.t < 20e3) return _retMem.v;
  const r = await getJSON(urlBroadcast(env, 'gps/retrag.json')).catch(() => null);
  _retMem = { t: Date.now(), v: r && r.v && Date.now() - r.t < 5 * 60e3 ? r.v : {} };
  return _retMem.v;
}
// [19.7] sensul din mers al vagoanelor unei linii (înmatriculare → 0 / 1), scris la fiecare citire GPS; ținut 20 s
let _sensMem = { t: 0, v: {} };
async function _sensIa(env, rid) {
  if (Date.now() - _sensMem.t > 20e3) {
    const r = await getJSON(urlBroadcast(env, 'gps/sens.json')).catch(() => null);
    _sensMem = { t: Date.now(), v: r && r.v && Date.now() - r.t < 5 * 60e3 ? r.v : {} };
  }
  const m = new Map(); for (const d of [0, 1]) for (const k of String(_sensMem.v[rid + '_' + d] || '').split(' ')) if (k) m.set(k, d);
  return m;
}
// [17.6] turele de acum pentru /live?r=, fără să le recalculăm acolo: din memorie sau din ce a scris ultimul server (cel mult 20 min vechi)
let _tureCit = { t: 0, r: null };
async function _tureUltime(env) {
  const bun = r => r && r.zi === _gpsZi(Date.now() / 1000) && Date.now() - r.la < 20 * 60e3;
  if (bun(_tureMem.r) && Date.now() - _tureMem.r.la < 6 * 60e3) return _tureMem.r.v || {};
  if (Date.now() - _tureCit.t > 60e3) _tureCit = { t: Date.now(), r: await getJSON(urlBroadcast(env, 'gps/ture.json')).catch(() => null) };
  return bun(_tureCit.r) ? _tureCit.r.v || {} : {};
}
async function tureLive(env) {
  const zi = _gpsZi(Date.now() / 1000), bun = r => r && r.zi === zi && Date.now() - r.la < 4 * 60e3;
  if (!bun(_tureMem.r) && Date.now() - _tureMem.t > 20e3) {
    // o singură refacere deodată; celelalte cereri o așteaptă pe ea
    _tureP = _tureP || (async () => {
      try {
        let r = await getJSON(urlBroadcast(env, 'gps/ture.json')).catch(() => null);   // poate a făcut-o deja alt server
        if (!bun(r)) r = await _tureRefa(env, zi);
        _tureMem.r = r;
      } finally { _tureMem.t = Date.now(); }
    })().finally(() => { _tureP = null; });
    await _tureP.catch(() => {});
  }
  const r = _tureMem.r, R = {};   // R: { înmatriculare: [depoul, linia, numărul] }
  const T = r && r.zi === zi && Date.now() - r.la <= 20 * 60e3 ? r.v || {} : {};
  // [19.7] turele se refac la 4 minute; aici vedem imediat dacă plecarea de la capăt a fost ultima (405 pe 23.12: R apărea abia după ~5 minute)
  for (const [pl, [fel, dep, lin, n, pt, pn]] of Object.entries(await _retragIa(env))) if (fel === 1 || (T[pl] && (T[pl].f || TURE_GPS.gata(T[pl], pt, pn)))) R[pl] = [dep, lin, n || 0];
  const I = await _iesiriIa(env);   // [20.4]
  if (!r || r.zi !== zi || Date.now() - r.la > 20 * 60e3) return { status: 200, corp: { ok: false, zi, v: {}, r: R, i: I } };   // mai bine fără ture decât cu unele vechi
  return { status: 200, corp: { ok: true, zi, la: r.la, v: T, r: R, i: I } };
}
// ══════════════════════════════════════════════════════════════
// [13.0] ORARUL OFICIAL (GTFS static TPBI) → „+3 / −2” lângă fiecare tramvai în Mers live.
// O dată pe zi (din cron) se citește BUCHAREST-REGION.zip, din stop_times.txt se păstrează doar
// cursele de tramvai (TRIP_LV_<ruta>_<sens>_<nr>) și se scriu în Firebase: orarTpbi/r<ruta> =
// { cursa: "stație:secunde|stație:secunde|…" } (secunde de la miezul nopții, pot trece de 86400).
// La /live?r=, fiecare tramvai primește cursa lui (din TPBI, după înmatriculare) și orarul ei;
// aplicația compară ora la care e acum pe traseu cu ora din orar.
// ══════════════════════════════════════════════════════════════
const ORAR_ZIP = 'https://gtfs.tpbi.ro/regional/BUCHAREST-REGION.zip';
const TRAM_NUME = new Set(['1','4','5','7','10','11','21','23','25','27','32','41','47','53','54','56']);
const TRAM_RID = new Set(Object.entries(GTFS_LINII).filter(([, n]) => TRAM_NUME.has(n)).map(([r]) => r));
async function _orarConstruieste(env) {
  const r = await fetch(ORAR_ZIP);
  if (!r.ok) throw new Error('zip ' + r.status);
  const z = new Uint8Array(await r.arrayBuffer()), dv = new DataView(z.buffer);
  let e = z.length - 22; while (e > 0 && dv.getUint32(e, true) !== 0x06054b50) e--;
  const n = dv.getUint16(e + 10, true); let c = dv.getUint32(e + 16, true), fS = null;
  for (let k = 0; k < n; k++) {
    const met = dv.getUint16(c + 10, true), csz = dv.getUint32(c + 20, true);
    const nl = dv.getUint16(c + 28, true), xl = dv.getUint16(c + 30, true), cl = dv.getUint16(c + 32, true), off = dv.getUint32(c + 42, true);
    const nume = new TextDecoder().decode(z.subarray(c + 46, c + 46 + nl));
    if (/(^|\/)stop_times\.txt$/.test(nume)) fS = { met, csz, off };
    c += 46 + nl + xl + cl;
  }
  if (!fS) throw new Error('fără stop_times.txt');
  const start = fS.off + 30 + dv.getUint16(fS.off + 26, true) + dv.getUint16(fS.off + 28, true);
  const raw = new Blob([z.subarray(start, start + fS.csz)]).stream();
  const rd = (fS.met === 8 ? raw.pipeThrough(new DecompressionStream('deflate-raw')) : raw).pipeThrough(new TextDecoderStream()).getReader();
  const sec = t => { const p = String(t).trim().split(':'); return p.length >= 2 ? (+p[0]) * 3600 + (+p[1]) * 60 + (+(p[2] || 0)) : NaN; };
  let col = null, rest = '', linii = 0;
  const pe = {};   // rid → trip → [[seq, sid, sec]]
  const linie = l => {
    if (!col) { const h = l.replace(/^﻿/, '').trim().split(','); col = { t: h.indexOf('trip_id'), a: h.indexOf('arrival_time'), d: h.indexOf('departure_time'), s: h.indexOf('stop_id'), q: h.indexOf('stop_sequence') }; return; }
    if (!l) return;
    linii++;
    let trip;
    if (col.t === 0) { const i = l.indexOf(','); trip = l.slice(0, i); } else trip = l.split(',')[col.t];
    if (trip.charCodeAt(0) === 34) trip = trip.replace(/"/g, '');
    const m = /^TRIP_[A-Z]+_([A-Za-z0-9]+)_/.exec(trip); if (!m || !TRAM_RID.has(m[1])) return;
    const f = l.replace(/"/g, '').split(','), t = sec(f[col.a] || f[col.d]); if (!isFinite(t)) return;
    ((pe[m[1]] = pe[m[1]] || {})[trip] = pe[m[1]][trip] || []).push([+f[col.q], f[col.s], t]);
  };
  while (true) {
    const { value, done } = await rd.read(); if (done) break;
    const buf = rest + value; let i = 0, j;
    while ((j = buf.indexOf('\n', i)) >= 0) { linie(buf.slice(i, j).replace(/\r$/, '')); i = j + 1; }
    rest = buf.slice(i);
  }
  if (rest) linie(rest.replace(/\r$/, ''));
  let curse = 0;
  for (const [rid, T] of Object.entries(pe)) {
    const o = {};
    for (const [trip, L] of Object.entries(T)) { L.sort((a, b) => a[0] - b[0]); o[trip] = L.map(x => x[1] + ':' + x[2]).join('|'); curse++; }
    await _fbPut(env, `orarTpbi/r${rid}`, o);
  }
  const meta = { la: Date.now(), linii, curse, rute: Object.keys(pe).length };
  await _fbPut(env, 'orarTpbi/_meta', meta);
  _orarMem.clear();
  return meta;
}

// ══════════════════════════════════════════════════════════════
// [15.23] TROLEIBUZELE ÎN MERS LIVE — traseele lor, făcute din GTFS-ul oficial TPBI.
// Pentru tramvaie traseele stau în live.json (făcut o dată, de mână). Pentru troleibuze le
// construim aici, în aceeași formă: { r: { <route_id>: { n, t:11, c, d: { <sens>: { h, s:[[stație, metri]],
// p:[[lat, lon]], L } } } }, s: { <stație>: [nume, lat, lon] } }. Pe fiecare sens luăm traseul (shape)
// folosit de cele mai multe curse, iar stațiile din stop_times.txt ale unei curse pe traseul acela.
// Se reface din cron cel mult o dată la 7 zile și se ține în Firebase (liveTb). Aplicația îl ia
// de la /live/rute-tb și îl adaugă la live.json.
// ══════════════════════════════════════════════════════════════
const TB_NUME_REZERVA = new Set(['61','62','63','65','66','69','70','72','73','74','76','79','85','86','90','91','92','93','95','96','97']);
function _zipIntrari(z) {
  const dv = new DataView(z.buffer, z.byteOffset, z.byteLength);
  let e = z.length - 22; while (e > 0 && dv.getUint32(e, true) !== 0x06054b50) e--;
  const n = dv.getUint16(e + 10, true); let c = dv.getUint32(e + 16, true); const out = {};
  for (let k = 0; k < n; k++) {
    const met = dv.getUint16(c + 10, true), csz = dv.getUint32(c + 20, true);
    const nl = dv.getUint16(c + 28, true), xl = dv.getUint16(c + 30, true), cl = dv.getUint16(c + 32, true), off = dv.getUint32(c + 42, true);
    const nume = new TextDecoder().decode(z.subarray(c + 46, c + 46 + nl)).split('/').pop();
    out[nume] = { met, csz, off };
    c += 46 + nl + xl + cl;
  }
  return { out, dv };
}
// citește un fișier din zip rând cu rând: cb(câmpuri, antet) — antetul e { coloană: index }
async function _zipCsv(z, dv, f, cb) {
  const start = f.off + 30 + dv.getUint16(f.off + 26, true) + dv.getUint16(f.off + 28, true);
  const raw = new Blob([z.subarray(start, start + f.csz)]).stream();
  const rd = (f.met === 8 ? raw.pipeThrough(new DecompressionStream('deflate-raw')) : raw).pipeThrough(new TextDecoderStream()).getReader();
  const split = l => {
    if (l.indexOf('"') < 0) return l.split(',');
    const o = []; let cur = '', q = false;
    for (let i = 0; i < l.length; i++) { const ch = l[i];
      if (q) { if (ch === '"') { if (l[i + 1] === '"') { cur += '"'; i++; } else q = false; } else cur += ch; }
      else if (ch === '"') q = true; else if (ch === ',') { o.push(cur); cur = ''; } else cur += ch; }
    o.push(cur); return o;
  };
  let H = null, rest = '';
  const linie = l => { if (!l) return; if (!H) { H = {}; split(l.replace(/^﻿/, '').trim()).forEach((x, i) => H[x.trim()] = i); return; } return cb(l, split, H); };
  while (true) {
    const { value, done } = await rd.read(); if (done) break;
    const buf = rest + value; let i = 0, j;
    while ((j = buf.indexOf('\n', i)) >= 0) { linie(buf.slice(i, j).replace(/\r$/, '')); i = j + 1; }
    rest = buf.slice(i);
  }
  if (rest) linie(rest.replace(/\r$/, ''));
}
const _tbDist = (a, b) => { const R = 6371000, r = Math.PI / 180, dla = (b[0] - a[0]) * r, dlo = (b[1] - a[1]) * r * Math.cos((a[0] + b[0]) / 2 * r); return R * Math.hypot(dla, dlo); };
async function _tbConstruieste(env) {
  const t0 = Date.now();
  const resp = await fetch(ORAR_ZIP);
  if (!resp.ok) throw new Error('zip ' + resp.status);
  const z = new Uint8Array(await resp.arrayBuffer());
  const { out: F, dv } = _zipIntrari(z);
  for (const n of ['routes.txt', 'trips.txt', 'stop_times.txt', 'stops.txt', 'shapes.txt']) if (!F[n]) throw new Error('lipsește ' + n);
  // 1. rutele de troleibuz
  const rute = {};
  await _zipCsv(z, dv, F['routes.txt'], (l, sp, H) => {
    const f = sp(l), tip = Number(f[H.route_type]), n = String(f[H.route_short_name] || '').trim();
    if (tip === 11 || (tip >= 800 && tip < 900) || (TB_NUME_REZERVA.has(n) && tip !== 0 && tip !== 900)) {
      rute[String(f[H.route_id]).trim()] = { n, c: String(f[H.route_color] || '').trim() || '1E88E5' };
    }
  });
  if (!Object.keys(rute).length) throw new Error('nicio rută de troleibuz în routes.txt');
  // 2. pe fiecare sens: traseul (shape) cu cele mai multe curse + o cursă pe el
  const num = {};   // rid|sens → shape → { n, trip, h }
  await _zipCsv(z, dv, F['trips.txt'], (l, sp, H) => {
    const f = sp(l), rid = String(f[H.route_id]).trim(); if (!rute[rid]) return;
    const k = rid + '|' + (String(f[H.direction_id] || '0').trim() || '0'), sh = String(f[H.shape_id] || '').trim(); if (!sh) return;
    const o = ((num[k] = num[k] || {})[sh] = num[k][sh] || { n: 0, trip: String(f[H.trip_id]).trim(), h: String(f[H.trip_headsign] || '').trim() });
    o.n++;
  });
  const ales = {}, tripAles = {}, shapeAles = new Set();
  for (const [k, M] of Object.entries(num)) {
    const [sh, o] = Object.entries(M).sort((a, b) => b[1].n - a[1].n)[0];
    ales[k] = { sh, trip: o.trip, h: o.h, curse: o.n }; tripAles[o.trip] = k; shapeAles.add(sh);
  }
  // 3. stațiile cursei alese
  const statiiCursa = {};
  await _zipCsv(z, dv, F['stop_times.txt'], (l, sp, H) => {
    let trip; if (H.trip_id === 0) { const i = l.indexOf(','); trip = l.slice(0, i).replace(/"/g, ''); } else trip = sp(l)[H.trip_id];
    const k = tripAles[trip]; if (!k) return;
    const f = sp(l); (statiiCursa[k] = statiiCursa[k] || []).push([Number(f[H.stop_sequence]), String(f[H.stop_id]).trim()]);
  });
  const statiiTrebuie = new Set(); Object.values(statiiCursa).forEach(L => L.forEach(x => statiiTrebuie.add(x[1])));
  const S = {};
  await _zipCsv(z, dv, F['stops.txt'], (l, sp, H) => {
    const f = sp(l), id = String(f[H.stop_id]).trim(); if (!statiiTrebuie.has(id)) return;
    S[id] = [String(f[H.stop_name] || '').trim(), Math.round(Number(f[H.stop_lat]) * 1e5) / 1e5, Math.round(Number(f[H.stop_lon]) * 1e5) / 1e5];
  });
  const forme = {};
  await _zipCsv(z, dv, F['shapes.txt'], (l, sp, H) => {
    const f = sp(l), sh = String(f[H.shape_id]).trim(); if (!shapeAles.has(sh)) return;
    (forme[sh] = forme[sh] || []).push([Number(f[H.shape_pt_sequence]), Number(f[H.shape_pt_lat]), Number(f[H.shape_pt_lon])]);
  });
  // 4. traseul rărit (un punct la ~40 m) + distanța fiecărei stații pe traseu
  const R = {};
  for (const [k, a] of Object.entries(ales)) {
    const [rid, sens] = k.split('|');
    const pts = (forme[a.sh] || []).sort((x, y) => x[0] - y[0]).map(x => [x[1], x[2]]).filter(x => isFinite(x[0]) && isFinite(x[1]));
    const st = (statiiCursa[k] || []).sort((x, y) => x[0] - y[0]).map(x => x[1]).filter(id => S[id]);
    if (pts.length < 2 || st.length < 2) continue;
    const cum = [0]; for (let i = 1; i < pts.length; i++) cum.push(cum[i - 1] + _tbDist(pts[i - 1], pts[i]));
    const p = [pts[0]]; let ult = 0;
    for (let i = 1; i < pts.length - 1; i++) if (cum[i] - cum[ult] >= 40) { p.push(pts[i]); ult = i; }
    p.push(pts[pts.length - 1]);
    // stația pe traseu: cel mai apropiat segment, mereu înaintea celei de dinainte
    let iMin = 0; const s = [];
    for (const id of st) {
      const q = [S[id][1], S[id][2]]; let best = null;
      for (let i = iMin; i < pts.length - 1; i++) {
        const A = pts[i], B = pts[i + 1], la = (A[0] + B[0]) / 2 * Math.PI / 180, kx = Math.cos(la);
        const ax = A[1] * kx, ay = A[0], bx = B[1] * kx, by = B[0], qx = q[1] * kx, qy = q[0];
        const dx = bx - ax, dy = by - ay, L2 = dx * dx + dy * dy, t = L2 ? Math.max(0, Math.min(1, ((qx - ax) * dx + (qy - ay) * dy) / L2)) : 0;
        const pr = [A[0] + (B[0] - A[0]) * t, A[1] + (B[1] - A[1]) * t], d = _tbDist(q, pr);
        if (!best || d < best.d) best = { d, i, m: cum[i] + _tbDist(A, pr) };
        if (best && d > best.d + 800 && i > best.i + 30) break;
      }
      if (!best) continue;
      iMin = best.i; s.push([id, Math.round(best.m)]);
    }
    if (s.length < 2) continue;
    const ru = (R[rid] = R[rid] || { n: rute[rid].n, t: 11, c: rute[rid].c, d: {} });
    ru.d[sens] = { h: a.h || (S[st[st.length - 1]] || [''])[0], s, p: p.map(x => [Math.round(x[0] * 1e5) / 1e5, Math.round(x[1] * 1e5) / 1e5]), L: Math.round(cum[cum.length - 1]) };
  }
  const folosite = new Set(); Object.values(R).forEach(ru => Object.values(ru.d).forEach(d => d.s.forEach(x => folosite.add(x[0]))));
  const s2 = {}; for (const id of folosite) s2[id] = S[id];
  const date = { v: 1, la: Date.now(), r: R, s: s2 };
  await _fbPut(env, 'liveTb', date);
  await _fbPut(env, 'liveTbMeta', { la: date.la, rute: Object.keys(R).length, linii: Object.values(R).map(x => x.n).sort((a, b) => (parseInt(a) || 0) - (parseInt(b) || 0)).join(','), statii: Object.keys(s2).length, ms: Date.now() - t0 });
  _tbMem.v = date; _tbMem.t = Date.now();
  return date;
}
const _tbMem = { v: null, t: 0 };
// din cron: o dată la 7 zile (sau dacă n-a fost făcut niciodată); după o eroare, reîncearcă după o oră
async function _tbPoate(env, fortat) {
  const m = await getJSON(urlBroadcast(env, 'liveTbMeta.json')).catch(() => null);
  if (!fortat && m && m.la && Date.now() - m.la < 7 * 864e5) return m;
  if (m && m.incerc && Date.now() - m.incerc < (fortat ? 5 * 60e3 : 60 * 60e3)) return m;
  await _fbPatch(env, 'liveTbMeta', { incerc: Date.now() }).catch(() => {});
  try { await _tbConstruieste(env); return await getJSON(urlBroadcast(env, 'liveTbMeta.json')).catch(() => null); }
  catch (e) { await _fbPatch(env, 'liveTbMeta', { eroare: String(e.message || e).slice(0, 200), erLa: Date.now() }).catch(() => {}); throw e; }
}
async function liveRuteTb(url, env) {
  if (url.searchParams.get('info')) return { status: 200, corp: { ok: true, meta: await getJSON(urlBroadcast(env, 'liveTbMeta.json')).catch(() => null) } };
  if (url.searchParams.get('refa')) { try { return { status: 200, corp: { ok: true, meta: await _tbPoate(env, true) } }; } catch (e) { return { status: 200, corp: { ok: false, eroare: String(e.message || e).slice(0, 200) } }; } }
  if (_tbMem.v && Date.now() - _tbMem.t < 3600e3) return { status: 200, corp: { ok: true, ..._tbMem.v } };
  const d = await getJSON(urlBroadcast(env, 'liveTb.json')).catch(() => null);
  if (!d || !d.r) return { status: 200, corp: { ok: false, eroare: 'Traseele troleibuzelor nu sunt încă făcute.' } };
  _tbMem.v = d; _tbMem.t = Date.now();
  return { status: 200, corp: { ok: true, ...d } };
}

// din cron: refacem orarul o dată la ~20 de ore (sau dacă n-a fost făcut niciodată)
async function _orarPoate(env) {
  try {
    const m = await getJSON(urlBroadcast(env, 'orarTpbi/_meta.json')).catch(() => null);
    if (m && m.la && Date.now() - m.la < 20 * 3600e3) return;
    if (m && m.incerc && Date.now() - m.incerc < 50 * 60e3) return;   // o încercare pe oră, dacă a crăpat
    await _fbPatch(env, 'orarTpbi/_meta', { incerc: Date.now() }).catch(() => {});
    await _orarConstruieste(env);
  } catch (e) { await _fbPatch(env, 'orarTpbi/_meta', { eroare: String(e.message || e).slice(0, 160), erLa: Date.now() }).catch(() => {}); }
}
const _orarMem = new Map();
async function _orarRuta(env, rid) {
  if (!env || !TRAM_RID.has(rid)) return null;
  const c = _orarMem.get(rid); if (c && Date.now() - c.t < 30 * 60e3) return c.v;
  let v = null; try { v = await getJSON(urlBroadcast(env, `orarTpbi/r${rid}.json`)); } catch (e) {}
  _orarMem.set(rid, { t: Date.now(), v: v || {} }); return v || {};
}
async function mersLive(url, env) {
  // [9.8] VERIFICARE: pozițiile din fluxul oficial TPBI (GTFS-Realtime), ca în aplicația lor.
  // /live/tpbi?l=7 → vehiculele liniei 7 de acolo, cu număr, sens și vechime.
  if (url.pathname === '/live/tpbi') {
    const cer = String(url.searchParams.get('l') || '').split(',').map(x => x.trim().toUpperCase()).filter(Boolean).slice(0, 12);
    const incercari = ['vehiclePositions', 'vehicle-positions', 'vehiclepositions', 'VehiclePositions'], stari = [];
    let buf = null, folosit = '';
    for (const n of incercari) {
      try {
        const r = await fetch('https://gtfs.tpbi.ro/api/gtfs-rt/' + n, { headers: { 'Accept': 'application/x-protobuf, application/json;q=0.5, */*' } });
        stari.push(n + ': ' + r.status);
        if (r.ok) { buf = new Uint8Array(await r.arrayBuffer()); folosit = n; break; }
      } catch (e) { stari.push(n + ': ' + String(e.message || e).slice(0, 60)); }
    }
    if (!buf) return { status: 200, corp: { ok: false, stari } };
    const acum = Math.round(Date.now() / 1000), lista = [];
    const fl = v => { const dv = new DataView(new ArrayBuffer(4)); dv.setUint32(0, v >>> 0, true); return Math.round(dv.getFloat32(0, true) * 1e5) / 1e5; };
    if (buf[0] === 0x7b) {   // JSON
      const d = JSON.parse(new TextDecoder().decode(buf));
      for (const e of (d.entity || d.entities || [])) { const v = e.vehicle; if (!v) continue; const t = v.trip || {}, vv = v.vehicle || {}, po = v.position || {};
        lista.push({ r: String(t.routeId ?? t.route_id ?? ''), d: t.directionId ?? t.direction_id, trip: t.tripId ?? t.trip_id ?? '', id: vv.id || '', lab: vv.label || '', nr: vv.licensePlate || vv.license_plate || '', la: po.latitude, lo: po.longitude, ts: Number(v.timestamp) || 0 }); }
    } else {
      for (const ent of _pbCampuri(buf, 0, buf.length).filter(x => x.f === 2 && x.t === 2)) {
        const vp = _pbCampuri(buf, ent.v[0], ent.v[1]).find(x => x.f === 4 && x.t === 2); if (!vp) continue;
        const o = { r: '', d: null, trip: '', id: '', lab: '', nr: '', la: null, lo: null, ts: 0 };
        for (const c of _pbCampuri(buf, vp.v[0], vp.v[1])) {
          if (c.f === 1 && c.t === 2) for (const x of _pbCampuri(buf, c.v[0], c.v[1])) { if (x.f === 1 && x.t === 2) o.trip = _pbTxt(buf, x.v); if (x.f === 5 && x.t === 2) o.r = _pbTxt(buf, x.v); if (x.f === 6 && x.t === 0) o.d = x.v; }
          if (c.f === 2 && c.t === 2) for (const x of _pbCampuri(buf, c.v[0], c.v[1])) { if (x.f === 1 && x.t === 5) o.la = fl(x.v); if (x.f === 2 && x.t === 5) o.lo = fl(x.v); }
          if (c.f === 5 && c.t === 0) o.ts = c.v;
          if (c.f === 8 && c.t === 2) for (const x of _pbCampuri(buf, c.v[0], c.v[1])) { if (x.f === 1 && x.t === 2) o.id = _pbTxt(buf, x.v); if (x.f === 2 && x.t === 2) o.lab = _pbTxt(buf, x.v); if (x.f === 3 && x.t === 2) o.nr = _pbTxt(buf, x.v); }
        }
        lista.push(o);
      }
    }
    const nume = r => GTFS_LINII[r] || ('cod ' + (r || '—'));
    const out = {};
    for (const x of lista) { const n = String(GTFS_LINII[x.r] || '').toUpperCase(); if (cer.length && !cer.includes(n)) continue;
      (out['linia ' + nume(x.r)] = out['linia ' + nume(x.r)] || []).push(`${x.lab || x.id || '—'} · nr ${x.nr || '—'} · sens ${x.d ?? '—'} · acum ${x.ts ? Math.max(0, acum - x.ts) + ' s' : '—'} · ${x.la},${x.lo} · cursa ${x.trip || '—'}`); }
    return { status: 200, corp: { ok: true, sursa: folosit, stari, vehicule: lista.length, cuLinie: lista.filter(x => x.r).length, faraCursaTinuteMinte: (_liveTp.v || []).filter(x => x.capat).length, exemplu: lista.slice(0, 2), linii: cer.length ? out : Object.keys(out).length } };
  }
  // [10.4] /live/traseu?l=7 — TOATE vehiculele aflate pe traseul liniei (cel mult 120 m de el), din
  // ambele surse (TPBI și STB), indiferent pe ce linie le declară. Așa vedem unde „se ascund” tramvaiele
  // pe care aplicația STB le arată pe linie, iar noi nu.
  if (url.pathname === '/live/traseu') {
    const ln = String(url.searchParams.get('l') || '').trim().toUpperCase();
    const raza = Math.min(400, Number(url.searchParams.get('raza')) || 120);
    if (!ln) return { status: 400, corp: { ok: false, eroare: 'Lipsește ?l=' } };
    let D; try { D = await (await fetch('https://programstb.com/live.json', { cf: { cacheTtl: 3600, cacheEverything: true } })).json(); }
    catch (e) { return { status: 200, corp: { ok: false, eroare: 'live.json: ' + String(e.message || e).slice(0, 80) } }; }
    const rid = Object.keys(D.r || {}).find(k => String(D.r[k].n).toUpperCase() === ln);
    if (!rid) return { status: 200, corp: { ok: false, eroare: 'linia nu e în live.json' } };
    const segs = []; for (const dk of Object.keys(D.r[rid].d || {})) { const P = D.r[rid].d[dk].p || []; for (let i = 0; i + 1 < P.length; i++) segs.push([P[i], P[i + 1], dk]); }
    const dist = (la, lo) => { let best = 1e9, sens = null;
      for (const [A, B, dk] of segs) { const ax = A[1] * 79620, ay = A[0] * 110540, bx = B[1] * 79620, by = B[0] * 110540, px = lo * 79620, py = la * 110540;
        const dx = bx - ax, dy = by - ay, L = dx * dx + dy * dy, t = L ? Math.max(0, Math.min(1, ((px - ax) * dx + (py - ay) * dy) / L)) : 0;
        const d = Math.hypot(px - ax - t * dx, py - ay - t * dy); if (d < best) { best = d; sens = dk; } }
      return [Math.round(best), sens]; };
    const acum = Math.round(Date.now() / 1000), nume = r => r == null || r === '' ? '—' : (GTFS_LINII[String(r)] || 'cod ' + r);
    const vechime = ts => ts ? Math.max(0, acum - (ts > 1e12 ? Math.round(ts / 1000) : ts)) + ' s' : '—';
    const [tp] = await Promise.all([_liveTpbi().catch(() => []), _liveVehicule().catch(() => []), _liveDataset().catch(() => null)]);
    const dinTpbi = [], dinStb = [], dinStb2 = [];
    for (const o of tp) { const [m, sk] = dist(o.la, o.lo); if (m <= raza) dinTpbi.push(`${o.lab || o.id || '—'} · linia ${nume(o.r)}${o.capat ? ' (la capăt)' : ''} · sens ${o.d ?? '—'} · nr ${o.nr || '—'} · ${m} m de traseu (pe sensul ${sk}) · acum ${vechime(o.ts)} · ${o.la},${o.lo}`); }
    const deLaStb = (arr, out) => { for (const x of arr || []) { const vh = (x && x.vehicle) || {}, tr = vh.trip || {}, vv = vh.vehicle || {}, po = vh.position || {};
      if (!isFinite(po.latitude) || !isFinite(po.longitude)) continue; const [m, sk] = dist(po.latitude, po.longitude); if (m > raza) continue;
      out.push(`${vv.label || vv.id || '—'} · linia ${nume(tr.routeId ?? tr.route_id)} · sens ${tr.directionId ?? tr.direction_id ?? '—'} · nr ${vv.license_plate || vv.licensePlate || '—'} · ${m} m (sensul ${sk}) · acum ${vechime(Number(vh.timestamp) || 0)} · ${po.latitude},${po.longitude}`); } };
    deLaStb(_liveRaw, dinStb); deLaStb(_liveDs.raw, dinStb2);
    return { status: 200, corp: { ok: true, linia: ln, raza, tpbi: dinTpbi, stb: dinStb, stbLista2: dinStb2 } };
  }
  if (url.pathname === '/live/test') {
    const t0 = Date.now(), v = await _liveVehicule();
    // [9.2] ?la=44.369&lo=26.088&raza=600: TOT ce trimite STB în jurul unui punct (ex. un capăt de linie),
    // din ambele liste, cu sau fără linie — ca să vedem ce se întâmplă cu tramvaiele care stau la capăt
    const pla = Number(url.searchParams.get('la')), plo = Number(url.searchParams.get('lo'));
    if (isFinite(pla) && isFinite(plo) && pla && plo) {
      await _liveDataset().catch(() => null);
      const raza = Math.min(3000, Number(url.searchParams.get('raza')) || 600), acum = Math.round(Date.now() / 1000);
      const dist = (a, b) => Math.round(Math.hypot((b - plo) * 79620, (a - pla) * 110540));
      const cod = r => r == null ? '—' : (GTFS_LINII[String(r)] ? 'linia ' + GTFS_LINII[String(r)] : 'cod ' + r);
      const scurt = x => { const vh = (x && x.vehicle) || {}, tr = vh.trip || {}, vv = vh.vehicle || {}, po = vh.position || {};
        const la = po.latitude, lo = po.longitude; if (!isFinite(la) || !isFinite(lo)) return null; const m = dist(la, lo); if (m > raza) return null;
        const ts = Number(vh.timestamp) || 0;
        return { m, txt: `${m} m · ${cod(tr.routeId ?? tr.route_id)} · sens ${tr.directionId ?? tr.direction_id ?? '—'} · GPS ${vv.label || vv.id || '—'} · nr ${vv.license_plate || vv.licensePlate || '—'} · evid ${vv.th_id || '—'} · acum ${ts ? Math.max(0, acum - (ts > 1e12 ? Math.round(ts / 1000) : ts)) + ' s' : '—'} · cursa ${tr.tripId || tr.trip_id || '—'}${vh.current_status != null || vh.currentStatus != null ? ' · stare ' + (vh.current_status ?? vh.currentStatus) : ''}` }; };
      const lista = arr => arr.map(scurt).filter(Boolean).sort((a, b) => a.m - b.m).map(x => x.txt).slice(0, 40);
      return { status: 200, corp: { ok: true, punct: [pla, plo], raza, pozitii: lista(_liveRaw), listaDoi: lista(_liveDs.raw || []),
        tinutMinte: _liveUltLinie.size, laCapatAcum: v.filter(x => !x.r && x.u).length } };
    }
    const peLinie = {}; for (const x of v) if (x.r) peLinie[x.r] = (peLinie[x.r] || 0) + 1;
    // [7.8] și starea listei a doua: câte vehicule au cod din evidență diferit de cel GPS
    const cuT = v.filter(x => x.t), cuO = v.filter(x => x.o != null);
    // [7.9] ?l=5,10,21: toate vehiculele de pe liniile astea, cu tot ce trimite STB despre ele
    const cer = String(url.searchParams.get('l') || '').split(',').map(x => x.trim().toUpperCase()).filter(Boolean).slice(0, 12);
    if (cer.length) {
      const cod = {}; for (const [k, n] of Object.entries(GTFS_LINII)) cod[k] = String(n).toUpperCase();
      const acum = Math.round(Date.now() / 1000), out = {};
      for (const x of v) { const n = cod[x.r || x.u]; if (!n || !cer.includes(n)) continue;
        (out['linia ' + n] = out['linia ' + n] || []).push(`${x.r ? '' : 'LA CAPĂT (fără cursă) · '}GPS ${x.p} · înmatriculare ${x.n || '—'} · evidență ${x.t || '—'}${x.o != null ? ' · ' + x.o + ' călători' : ''} · sens ${x.d} · acum ${Math.max(0, acum - x.ts)} s`); }
      return { status: 200, corp: { ok: true, dataset: { inLista: _liveDs.n0, eroare: _liveDs.err || '' }, vehicule: out, mostraDataset: _liveDs.mostra || '' } };
    }
    return { status: 200, corp: { ok: true, vehicule: v.length, cuLinie: v.filter(x => x.r).length, laCapat: v.filter(x => !x.r && x.u).length, faraLinie: v.filter(x => !x.r).length, linii: Object.keys(peLinie).length, ms: Date.now() - t0, exemplu: v.slice(0, 2),
      dataset: { inLista: _liveDs.m ? _liveDs.m.size : 0, eroare: _liveDs.err || '', cuCodDiferit: cuT.length, cuCalatori: cuO.length,
        exempleCod: cuT.slice(0, 25).map(x => `${x.r}: GPS ${x.p} → ${x.t} (${x.n})`) } } };
  }
  if (url.pathname === '/live/sosiri') {
    const s = String(url.searchParams.get('s') || '').replace(/[^0-9]/g, '').slice(0, 8);
    if (!s) return { status: 400, corp: { ok: false, eroare: 'Lipsește stația.' } };
    const c = _liveSos.get(s); if (c && Date.now() - c.t < 15000) return { status: 200, corp: c.corp };
    const r = await fetch(`${MOBI}/nextArrivals/${s}`, { headers: MOBI_HDR });
    if (!r.ok) throw new Error('mo-bi ' + r.status);
    const d = await r.json();
    const corp = { ok: true, nume: d && d.name || '', linii: ((d && d.lines) || []).map(l => ({ id: String(l.id), n: String(l.name || ''), d: Number(l.direction), a: l.arrivingTime == null ? null : Number(l.arrivingTime) })) };
    if (_liveSos.size > 300) _liveSos.clear();
    _liveSos.set(s, { t: Date.now(), corp });
    return { status: 200, corp };
  }
  const rt = String(url.searchParams.get('r') || '').replace(/[^0-9A-Za-z_]/g, '').slice(0, 12);   // [5.6] și liniile regionale (PV1_455)
  if (!rt) return { status: 400, corp: { ok: false, eroare: 'Lipsește linia.' } };
  const [vv, tp] = await Promise.all([_liveVehicule(), TRAM_RID.has(rt) ? _liveTpbi().catch(() => []) : []]); const orar = null;   // [13.3] fără orar (înaintare/întârziere scoasă)
  // [13.0] cursa fiecărui tramvai (din TPBI, după înmatriculare) + orarul ei, pentru „+3 / −2”
  const cursa = new Map(); for (const o of tp) if (o.trip && o.r === rt) { const k = _plNorm(o.nr); if (k) cursa.set(k, o.trip); }
  // [13.1] TPBI spune sigur pe ce linie e tramvaiul când îi dă o cursă (nu și la capăt, între curse — de
  // acolo veneau tramvaiele în plus din 9.9). Așa: (1) tramvaiul pe care mo-bi îl pune aici, dar TPBI îl are
  // în cursă pe ALTĂ linie, nu mai apare aici (ex. 184 dat de mo-bi pe 25); (2) tramvaiul din cursă pe linia
  // asta pe care mo-bi nu-l are (sau îl are pe altă linie) apare (ex. 130 lipsea de pe 1).
  // [20.4] TPBI dă uneori un tramvai pe o linie de autobuz (327 pe 24.12: pe 335, după Obor): cursa aia nu se ia în seamă, altfel tramvaiul dispare de peste tot
  const tpCursa = new Map(); for (const o of tp) if (o.trip && !o.capat) { const k = _plNorm(o.nr); if (k && !(!TRAM_RID.has(o.r) && /^B\d{5}$/.test(k) && Number(o.lab) > 0 && Number(o.lab) < 4100)) tpCursa.set(k, o); }
  const moNr = new Map(); for (const x of vv) { const k = _plNorm(x.n); if (k) moNr.set(k, x); }
  // [16.72] numărul de parc dat de TPBI pentru fiecare înmatriculare (ex. B15466 = 417), ca aplicația să știe că e sigur
  const tpLab = new Map(); for (const o of tp) { const k = _plNorm(o.nr), n = Number(o.lab); if (k && n > 0) tpLab.set(k, n); }
  // [17.5] tramvaie cu două aparate (417: tableta fără înmatriculare, pe linia 1, rămasă în urmă; aparatul vechi, B15466, pe care STB îl
  // dă pe 41): linia o luăm de la tabletă (cursa ei), iar poziția de la aparatul cu înmatriculare, cât e proaspătă.
  // Doar dacă aparatul vechi n-are el însuși cursă la TPBI și numărul e al unui singur tramvai.
  const nrPl = new Map(); for (const x of vv) { const k = _plNorm(x.n), n = Number(x.et) || Number(x.t) || tpLab.get(k) || 0; if (/^B\d{5}$/.test(k) && n > 0 && n < 4100) nrPl.set(n, nrPl.has(n) ? null : x); }
  const [turA, formA] = TRAM_RID.has(rt) ? await Promise.all([_tureUltime(env).catch(() => ({})), _lvFormeIa().catch(() => null)]) : [{}, null];   // [17.6] turele de acum
  const ridLin = n => [...TRAM_RID].find(r => GTFS_LINII[r] === n) || '';
  const tabPl = new Map();   // înmatricularea → cursa tabletei cu același număr
  for (const o of tp) { if (!_TRAM_RUTE.has(o.r)) continue;   // și la capăt, între curse (linia ținută minte)
    const k = _plNorm(o.nr), n = Number(o.lab) || Number(k) || 0, x = /^B\d/.test(k) ? null : nrPl.get(n); if (!x) continue;
    const kx = _plNorm(x.n), ox = tpCursa.get(kx), dt = Math.abs((o.ts || 0) - x.ts);
    if (!ox) { if (dt < 180) tabPl.set(kx, o); continue; }
    // [18.0] amândouă aparatele au cursă, pe linii diferite (411 pe 22.12: tableta pe 5, aparatul vechi pe 1): apărea pe amândouă.
    // Linia bună e cea a turei de azi (confirmată, neterminată); dacă nu știm tura, cea a tabletei
    if (!o.trip || o.capat || o.r === ox.r) continue;
    const u = turA[kx], rT = u && u.ls && !u.f ? ridLin(u.lin) : '';
    if (rT === ox.r) tpCursa.delete(k);
    else if ((rT === o.r && dt < 900) || dt < 180) { tpCursa.delete(kx); tabPl.set(kx, o); } }
  // [17.6] tableta tace o vreme (417 pe 22.12, 14:58), iar STB dă tramvaiul pe altă linie: rămâne pe linia turei lui, dacă TPBI a
  // confirmat-o azi (ls) și tramvaiul e pe șinele ei
  for (const [k, u] of Object.entries(turA)) {
    // [19.7] și după ce i s-a terminat tura, cât e pe șinele ei: 417 pe 23.12 se retrăgea pe linia 1, dar STB îl dădea pe 41 și dispărea
    const x = u && u.ls ? moNr.get(k) : null; if (!x || !x.r || !TRAM_RID.has(x.r) || tabPl.has(k)) continue;
    const rid = ridLin(u.lin), ox = tpCursa.get(k);
    if (ox && (ox.r === rid || x.ts - (ox.ts || 0) < 120)) continue;   // [18.0] cursa de la TPBI o credem, afară de una rămasă în urmă (411: poziție de acum 5–6 min)
    if (rid && (rid !== x.r || ox) && formA && formA[rid] && _lvDistForma(formA[rid], x.la, x.lo) <= 60) { tpCursa.delete(k); tabPl.set(k, { r: rid, d: null, lab: u.nr, trip: '' }); }
  }
  const lista = vv.filter(x => { if (x.r !== rt) return false; const k = _plNorm(x.n), o = tpCursa.get(k) || tabPl.get(k); return !(o && o.r && o.r !== rt); })
    .map(({ r, u, ud, alt, ...y }) => { const t = cursa.get(_plNorm(y.n)); if (t) { y.cu = t; if (orar && orar[t]) y.or = orar[t]; } const tl = tpLab.get(_plNorm(y.n)); if (tl) y.tl = tl; return y; });
  const deja = new Set(lista.map(y => _plNorm(y.n)).filter(Boolean));
  // [13.1] tramvaiele pe care STB le dă pe altă linie, dar care sunt fizic pe șinele acestei linii (neconfirmate)
  for (const x of vv) {
    if (!x.alt || !x.alt.includes(rt)) continue;
    const k = _plNorm(x.n); if (!k || deja.has(k)) continue;
    if (tpCursa.has(k) || tabPl.has(k)) continue;   // TPBI îl știe sigur (pe linia asta îl adaugă mai jos, cu cursa lui)
    const { r, u, ud, alt, ...y } = x;
    y.incert = 1; y.corectat = 1; y.rc = GTFS_LINII[r] || r || '';
    lista.push(y); deja.add(k);
  }
  // [17.5] tramvaiul văzut de aparatul vechi, pus pe linia tabletei ([17.6] sau a turei lui)
  for (const [k, o] of tabPl) {
    if (o.r !== rt || deja.has(k)) continue;
    const { r, u, ud, alt, ...y } = moNr.get(k);
    y.d = o.d != null ? Number(o.d) : null;   // [17.6] sensul dat de STB e al celeilalte linii
    if (!Number(y.t)) y.t = Number(o.lab) || 0;
    y.tl = Number(o.lab) || y.t; y.tp = 1; if (o.trip) y.cu = o.trip;
    lista.push(y); deja.add(k);
  }
  for (const [k, o] of tpCursa) {
    if (o.r !== rt || deja.has(k) || (_eIlfov(o.nr) && TRAM_RID.has(rt))) continue;   // [21.4]
    // [17.5] TPBI pune uneori autobuze și troleibuze pe curse de tramvai, după poziție (22.12: 6811 și 5240 pe linia 1; STB îl are pe
    // 6811 pe 335). Autobuzele de înlocuire adevărate vin de la STB pe linia de tramvai și sunt deja în listă.
    if (!/^B\d{5}$/.test(k) && !(Number(o.lab || k) > 0 && Number(o.lab || k) < 4100)) continue;
    if (Number(o.lab) >= 5000 && Number(o.lab) < 8000) continue;
    const m = moNr.get(k), nou = m && m.ts > o.ts, parc = Number(o.lab) > 0 ? Number(o.lab) : (m && m.t) || 0;
    // [16.72] TPBI trimite uneori și un „vehicul” fără înmatriculare (în loc de ea, tot numărul: 411, 417), pe altă
    // cursă, deși tramvaiul cu numărul ăsta e deja pe linie (B10984 = 411, B15466 = 417): nu-l mai punem a doua oară
    if (parc && !/^B\d/.test(k) && lista.some(y => Number(y.t) === parc || Number(y.tl) === parc)) continue;
    const y = { d: o.d != null ? Number(o.d) : null, p: (m && m.p) || o.lab || o.id, n: o.nr, la: nou ? m.la : o.la, lo: nou ? m.lo : o.lo, ts: nou ? m.ts : o.ts, tp: 1, cu: o.trip };
    if (parc) { y.t = parc; y.et = String(parc); }
    if (orar && orar[o.trip]) y.or = orar[o.trip];
    lista.push(y); deja.add(k);
  }
  // [19.7] sensul: întâi cel văzut din mers (sm = 1), apoi al cursei de la TPBI, abia la urmă cel dat de STB (rămâne uneori al cursei trecute)
  if (TRAM_RID.has(rt)) {
    const sens = await _sensIa(env, rt).catch(() => new Map());
    const dep = new Set(String(_sensMem.v.dep || '').split(' '));   // [19.9] intrate în depou
    for (let i = lista.length - 1; i >= 0; i--) if (dep.has(_plNorm(lista[i].n))) lista.splice(i, 1);
    for (const y of lista) {
      const s = sens.get(_plNorm(y.n)), c = /_([01])_\d+$/.exec(y.cu || '');
      if (s != null) { y.d = s; y.sm = 1; } else if (c) y.d = Number(c[1]);
    }
  }
  return { status: 200, corp: { ok: true, acum: Math.round(Date.now() / 1000), v: lista } };   // [10.4] fără TPBI, ca înainte de 9.9 (cerut de ea); _liveLinie rămâne doar pentru verificări
}

async function conversatie(request, env) {
  if (request.method !== 'POST') return { status: 405, corp: { ok: false, eroare: 'Doar POST' } };
  let c; try { c = await request.json(); } catch (e) { return { status: 400, corp: { ok: false, eroare: 'JSON invalid' } }; }
  const nr = nrCurat(c.nr), dev = String(c.dev || '').replace(/[^a-zA-Z0-9-]/g, '').slice(0, 64);
  // [15.07] și colegul blocat își poate scrie cu adminul (pe numărul blocat), chiar dacă n-a început adminul
  const _reg = await _dispInregistrat(env, nr, dev);
  let blocatAici = false;
  if (_reg) blocatAici = !!(await getJSON(urlBroadcast(env, `blocati/${nr}.json`)).catch(() => null));
  else { const bt = await _dispBlocat(env, dev).catch(() => null); blocatAici = !!(bt && String(bt.nr) === nr); }
  if (!_reg && !blocatAici) return { status: 403, corp: { ok: false, eroare: 'Telefonul nu e înregistrat pe numărul ăsta.' } };
  let cv; try { cv = await _convIa(env, nr); } catch (e) { return { status: 503, corp: { ok: false, eroare: 'Nu am putut citi mesajele. Încearcă din nou.' } }; }
  const blocLegit = _reg && !blocatAici && !!c.bloc && await _legitEBlocat(env, nr).catch(() => false);   // [22.2]
  // [7.0] colegul și-a închis conversația: vede doar ce vine după · [22.2] pe ecranul de blocare o vede toată
  const inchisC = blocLegit ? 0 : Number(cv && cv.inchisC) || 0;
  const mesaje = _convMesaje(cv).filter(x => x.la > inchisC), cititC = Number(cv && cv.cititC) || 0;
  if (c.actiune === 'inchide') {
    await _fbPut(env, `${CONV}/${nr}/inchisC`, Date.now()).catch(() => {});
    return { status: 200, corp: { ok: true } };
  }
  if (c.actiune === 'fisier') {
    const id = String(c.id || '').replace(/[^a-z0-9]/gi, '').slice(0, 30);
    const f = id ? await getJSON(urlBroadcast(env, `${CONVF}/${nr}/${id}.json`)).catch(() => null) : null;
    if (!f || !f.d) return { status: 404, corp: { ok: false, eroare: 'Fișierul nu mai există.' } };
    return { status: 200, corp: { ok: true, tip: f.tip, nume: f.nume, d: f.d } };
  }
  const deLaAdmin = mesaje.filter(x => x.de === 'a');
  const deschisa = deLaAdmin.length > 0 || blocatAici || blocLegit;   // [15.07]
  if (c.actiune === 'stare') {
    // [4.0] + ultimul mesaj, ca telefonul să știe dacă a apărut ceva nou fără să aducă tot firul
    const ult = deLaAdmin.length ? mesaje[mesaje.length - 1] : null;
    return { status: 200, corp: { ok: true, total: deschisa ? mesaje.length : 0, blocat: blocatAici, ...(blocatAici || blocLegit ? { poate: true } : {}), necitite: deLaAdmin.filter(x => x.la > cititC).length,
      ultim: ult ? ult.la : 0, ultimDe: ult ? ult.de : '', ultimText: ult ? (String(ult.t || '') || (ult.f ? '📎 ' + ult.f.nume : '')).slice(0, 120) : '' } };
  }
  if (c.actiune === 'citeste') {
    if (deschisa) await _fbPut(env, `${CONV}/${nr}/cititC`, Date.now()).catch(() => {});
    return { status: 200, corp: { ok: true, mesaje: deschisa ? mesaje.map(x => ({ de: x.de, t: x.t, la: x.la, ...(x.f ? { f: x.f } : {}) })) : [] } };
  }
  if (c.actiune === 'scrie') {
    if (!deschisa) return { status: 400, corp: { ok: false, eroare: 'Adminului îi scrii din „Scrie-i adminului”.' } };
    const text = _convText(c.text);
    const fv = c.fisier ? _convFisierValid(c.fisier) : null;
    if (fv && fv.eroare) return { status: 400, corp: { ok: false, eroare: fv.eroare } };
    if (!text && !fv) return { status: 400, corp: { ok: false, eroare: 'Scrie mesajul.' } };
    if (!(await _limitaZi(env, 'conv', nr, 60))) return { status: 429, corp: { ok: false, eroare: 'Ai trimis deja 60 de mesaje azi. Încearcă mâine.' } };   // [4.0] 30 → 60
    if (fv && !(await _limitaZi(env, 'convF', nr, 20))) return { status: 429, corp: { ok: false, eroare: 'Ai trimis deja 20 de fișiere azi. Încearcă mâine.' } };
    const fis = fv ? await _convPuneFisier(env, nr, fv) : null;
    const m = await _convAdauga(env, nr, 'c', text, fis);
    await _fbPut(env, `${CONV}/${nr}/cititC`, Date.now()).catch(() => {});
    await _anuntaAdminii(env, '💬 ' + nr + (blocatAici ? ' (blocat) ți-a scris' : ' ți-a răspuns'), (text || ('📎 ' + fis.nume)).slice(0, 120), 'conv-' + nr).catch(() => 0);
    return { status: 200, corp: { ok: true, la: m.la } };
  }
  return { status: 400, corp: { ok: false, eroare: 'Acțiune necunoscută' } };
}
// Ce ține despre un număr: căile din Firebase (pentru „Descarcă” și „Șterge”).
const CAI_NR = ['backup', 'backupIstoric', 'stats', 'push', 'proprietar'];
async function _stergeNr(env, nr, singur) {
  // [7.3] toate căile într-o singură cerere (înainte ~10), plus agenda și accesele
  const m = {}; for (const c of [...CAI_NR, CONV, CONVF, 'acces', ...(singur ? ['agenda'] : []), SCOSI, SCOSI_D]) m[`${c}/${nr}`] = null;   // [7.4] agenda e a adminului · [21.6] și copia celui scos
  try { await _fbPatch(env, '', m); }
  catch (e) { for (const c of CAI_NR) await _fbPut(env, `${c}/${nr}`, null).catch(() => {}); await _convStergeTot(env, nr); }
  try { const cn = await getJSON(urlBroadcast(env, `${CHATN}/${nr}.json`)); if (cn && cn.uid) await _fbPut(env, `${CHATU}/${cn.uid}`, null); } catch (e) {}   // [4.2]
  await _fbPut(env, `${CHATN}/${nr}`, null).catch(() => {});
  for (const col of ['trimiteri', 'raportOre', 'mesajeAdmin']) {
    const d = await getJSON(urlBroadcast(env, col + '.json')).catch(() => null) || {};
    for (const [id, x] of Object.entries(d)) if (x && x.nr === nr) {
      await _fbPut(env, `${col}/${id}`, null).catch(() => {});
      if (col === 'trimiteri') await _fbPut(env, `trimiteriFisiere/${id}`, null).catch(() => {});
      if (col === 'raportOre') await _fbPut(env, `raportOrePoza/${id}`, null).catch(() => {});
    }
  }
}
async function dateleMele(request, env) {
  let c; try { c = await request.json(); } catch (e) { return { status: 400, corp: { ok: false, eroare: 'JSON invalid' } }; }
  const nr = nrCurat(c.nr), dev = String(c.dev || '').replace(/[^a-zA-Z0-9-]/g, '').slice(0, 64);
  if (!(await _dispInregistrat(env, nr, dev))) return { status: 403, corp: { ok: false, eroare: 'Doar telefonul înregistrat pe numărul ăsta poate cere datele.' } };
  if (c.actiune === 'sterge') {
    // [12.4] înainte de ștergere: depoul și telefonul, ca adminul să știe cine a fost (rămâne în „Rezolvate recent”)
    let dep = '', tel = '';
    try { const st = await getJSON(urlBroadcast(env, `stats/${nr}.json`)); dep = String((st && st.depot) || ''); const d = st && st.disp && st.disp[dev]; tel = String((d && (d.platforma || '')) || ''); } catch (e) {}
    let nume = ''; try { const ag = await getJSON(urlBroadcast(env, `agenda/${nr}.json`)); nume = String((ag && (ag.nume || ag.n)) || ''); } catch (e) {}
    // [15.26] Telefoanele de pe număr se țin minte (doar amprenta), ca adminul să-l poată bloca și după ștergere.
    try {
      const { disp } = _normalizeaza(await getJSON(urlBroadcast(env, `proprietar/${nr}.json`)).catch(() => null));
      const h = {}; for (const d of [dev, ...Object.keys(disp || {})]) if (d) h[await _dispAmprenta(d)] = 1;
      await _fbPut(env, `${STERSE}/${nr}`, { la: Date.now(), dep, tel, nume, h });
    } catch (e) {}
    await _stergeNr(env, nr, true);
    await _rezScrie(env, { fel: 'nu', nr, cine: 'coleg', ce: 'și-a șters singur datele din cloud', citat: [nume, dep, tel].filter(Boolean).join(' · ').slice(0, 120) }).catch(() => {});
    await _anuntaAdminii(env, '🗑 Date șterse', `${nr}${nume ? ' (' + nume + ')' : ''} și-a șters singur datele din cloud`, 'date-sterse').catch(() => 0);
    return { status: 200, corp: { ok: true, sters: true } };
  }
  const out = { numar: nr, descarcatLa: new Date().toISOString() };
  for (const cale of CAI_NR) {
    let v = await getJSON(urlBroadcast(env, `${cale}/${nr}.json`)).catch(() => null);
    if (cale === 'push' && v) v = { telefoaneCuNotificari: Object.keys(v.subs || {}).length || (v.sub ? 1 : 0) };   // cheile tehnice nu
    if (v !== null && v !== undefined) out[cale] = v;
  }
  for (const col of ['trimiteri', 'raportOre', 'mesajeAdmin']) {
    const d = await getJSON(urlBroadcast(env, col + '.json')).catch(() => null) || {};
    const ale = Object.values(d).filter(x => x && x.nr === nr);
    if (ale.length) out[col] = ale;
  }
  try { const m = _convMesaje(await _convIa(env, nr)); if (m.length) out.conversatieCuAdminul = m.map(x => ({ de: x.de === 'a' ? 'admin' : 'eu', text: x.t, la: x.la })); } catch (e) {}   // [3.8]
  return { status: 200, corp: { ok: true, date: out } };
}
// Numerele care n-au mai deschis aplicația de 6 luni: se șterg din cloud, câte 3 pe rulare.
async function _sterge6Luni(env, log) {
  const azi = _aziRo();
  try {
    if ((await getJSON(urlBroadcast(env, 'config/sterse6luni.json'))) === azi) return;
    const prag = Date.now() - 182 * 864e5;
    // [2.7] Dacă vreuna din citiri eșuează, NU ștergem nimic azi: înainte o
    // citire picată lăsa decizia doar pe cealaltă sursă și putea șterge oameni activi.
    const [st, bk, pr] = await Promise.all([getJSON(urlBroadcast(env, 'stats.json')), getJSON(urlBroadcast(env, 'backup.json')), getJSON(urlBroadcast(env, 'proprietar.json'))]);
    if (!st || !bk) { log('Ștergere 6 luni: date incomplete, sar azi'); return; }
    const timp = v => { if (v == null || v === '') return 0; const n = Number(v); if (Number.isFinite(n) && n > 0) return n < 1e12 ? n * 1000 : n; const t = Date.parse(v); return Number.isFinite(t) ? t : 0; };
    const ultim = {};
    const pune = (nr, t) => { ultim[nr] = Math.max(ultim[nr] || 0, t || 0); };
    for (const [nr, x] of Object.entries(st || {})) pune(nr, timp(x && x.ultimaVizita));
    for (const [nr, x] of Object.entries(bk || {})) { pune(nr, timp(x && x.ts)); pune(nr, timp(x && (x.updated || x.updat))); }
    for (const [nr, x] of Object.entries(pr || {})) { const { disp } = _normalizeaza(x); for (const d of Object.values(disp || {})) pune(nr, timp(d && (d.ultima || d.la))); }
    const vechi = Object.entries(ultim).filter(([nr, t]) => t && t < prag).map(([nr]) => nr);
    // [7.3] unul pe rulare: ștergerea unui număr costă ~8 cereri, trei nu mai încăpeau în limită
    for (const nr of vechi.slice(0, 1)) await _stergeNr(env, nr);
    // [2.7] cel mult 30 pe zi
    const cate = Number(await getJSON(urlBroadcast(env, `limite/sterse6luni/${azi}.json`)).catch(() => 0)) || 0;
    await _fbPut(env, `limite/sterse6luni/${azi}`, cate + Math.min(1, vechi.length)).catch(() => {});
    if (vechi.length <= 1 || cate + 1 >= 30) await _fbPut(env, 'config/sterse6luni', azi).catch(() => {});
    if (vechi.length) log(`6 luni fără activitate: șters ${vechi[0]}`);
  } catch (e) { log('Ștergere 6 luni: ' + e.message); }
}


// ══════════════════════════════════════════════════════════════
// [2.0] CERERI DE PE ECRANELE „NUMĂR DEJA FOLOSIT” ȘI „ACCES BLOCAT”
// Telefonul care scrie NU e înregistrat pe număr (de aceea scrie), deci nu-l
// putem verifica. Mesajul ține și codul telefonului: adminul îl poate pune pe
// număr dintr-o apăsare. Ce poate face un străin: cel mult să-ți trimită o
// cerere, pe care o vezi și o ignori.
// ══════════════════════════════════════════════════════════════
async function cerereAdmin(request, env) {
  let c; try { c = await request.json(); } catch (e) { return { status: 400, corp: { ok: false, eroare: 'JSON invalid' } }; }
  const nr = nrCurat(c.nr), dev = String(c.dev || '').replace(/[^a-zA-Z0-9-]/g, '').slice(0, 64);
  const motiv = ['ocupat', 'blocat'].includes(c.motiv) ? c.motiv : '';
  if (!nr || !dev || !motiv) return { status: 400, corp: { ok: false, eroare: 'Lipsește numărul.' } };
  if (!(await _limitaZi(env, 'cerere-ip', _ipCheie(request), 20))) return { status: 429, corp: { ok: false, eroare: 'Prea multe cereri azi. Așteaptă răspunsul adminului.' } };
  if (!(await _limitaZi(env, 'cerere', dev.slice(0, 40), 6))) return { status: 429, corp: { ok: false, eroare: 'Ai trimis deja mai multe cereri azi. Așteaptă răspunsul adminului.' } };
  const info = {};
  if (motiv === 'ocupat') {
    const { locuri, disp } = _normalizeaza(await getJSON(urlBroadcast(env, `proprietar/${nr}.json`)).catch(() => null));
    if (disp[dev]) return { status: 200, corp: { ok: true, aprobat: true } };
    const la = Object.values(disp).map(x => Number(x && x.la) || 0).filter(Boolean);
    info.telefoane = Object.keys(disp).length; info.locuri = locuri; info.din = la.length ? Math.min(...la) : 0;
    // [15.04] dovezi pentru admin: ce știm despre telefoanele de acum și despre cel care cere
    try {
      const T = _astCeTrimite(c, request);
      const st = await getJSON(urlBroadcast(env, `stats/${nr}.json`)).catch(() => null);
      info.dv = Object.entries(disp).slice(0, 4).map(([k, d]) => { const sd = (st && st.disp && st.disp[k]) || {};
        return { plat: (d && d.plat) || sd.platforma || '', inst: d && typeof d.inst === 'boolean' ? d.inst : (typeof sd.instalat === 'boolean' ? sd.instalat : null),
          ultima: Number(d && (d.ultima || d.la)) || 0, la: Number(d && d.la) || 0,
          ip: T.ip && d && d.ip ? (d.ip === T.ip ? 1 : 0) : null, amp: T.amp && d && d.amp ? (d.amp === T.amp ? 1 : 0) : null }; });
      info.nou = { inst: T.inst, sch: T.sch, baza: T.baza };
      if (T.dep) { const V = await _foaieVerifica(env, nr, T.dep, T.baza, T.sch); if (!V.necitit) { info.nou.peFoaie = !!V.peFoaie; info.nou.areFoaie = !!V.areFoaie; info.nou.schFoaie = (V.schFoaie || []).join('/'); } }
      info.depVechi = (st && st.depot) || '';
      const ss = await _seStergeDate(env, nr, T, disp).catch(() => 0); if (ss) info.seSterge = ss;   // [15.08]
    } catch (e) {}
  } else {
    let b = await getJSON(urlBroadcast(env, `blocati/${nr}.json`)).catch(() => null);
    // [2.9] telefonul poate fi blocat definitiv prin alt număr (cel blocat inițial)
    if (!b) { const bt = await _dispBlocat(env, dev).catch(() => null); if (bt) { b = bt; info.nrBlocat = String(bt.nr); } }
    if (!b) return { status: 200, corp: { ok: true, aprobat: true } };
    info.motivBlocare = _txt(b.motiv, 120);
  }
  const fel = ['telefon_nou', 'al_doilea', 'altceva'].includes(c.fel) ? c.fel : 'altceva';
  const text = String(c.text == null ? '' : c.text).replace(/[\u0000-\u0009\u000b-\u001f]/g, ' ').trim().slice(0, 600);
  // o singură cerere deschisă pe telefon + număr: a doua o înlocuiește pe prima
  const toate = await getJSON(urlBroadcast(env, 'mesajeAdmin.json')).catch(() => null) || {};
  const vechi = Object.entries(toate).find(([id, x]) => x && x.cerere && x.nr === nr && x.dev === dev);
  const id = vechi ? vechi[0] : _id12();
  let Tc = {}; try { Tc = _astCeTrimite(c, request); } catch (e) {}
  await _fbPut(env, `mesajeAdmin/${id}`, { cerere: motiv, nr, dev, fel, text, la: Date.now(), plat: _txt(c.plat, 20), dep: _txt(c.dep, 20), v: _txt(c.v, 10), ...info,
    ...(Tc.amp ? { ampT: Tc.amp } : {}), instT: !!Tc.inst });   // [16.22] modelul telefonului, pus pe dispozitiv la „Mută” / „Adaugă”
  if (motiv === 'ocupat' && !vechi) await _istTelNoteaza(env, nr, { fa: 'cerere', fel, plat: _txt(c.plat, 20) });   // [15.11]
  const ce = motiv === 'ocupat' ? ({ telefon_nou: 'și-a schimbat telefonul', al_doilea: 'vrea încă un telefon', altceva: 'număr ocupat' }[fel]) : 'e blocat';
  await _anuntaAdminii(env, (motiv === 'ocupat' ? '📵 ' : '🔒 ') + nr + ' — ' + ce, text ? text.slice(0, 120) : 'Rezolvi din panou, De rezolvat.', 'cerere-admin').catch(() => 0);
  return { status: 200, corp: { ok: true } };
}
// Telefonul întreabă dacă s-a rezolvat (cât stă pe ecranul de așteptare).
// ══════════════════════════════════════════════════════════════
// [2.9] BLOCAREA DEFINITIVĂ PRINDE ȘI TELEFONUL
// Blocarea era doar pe număr: cine băga alt număr intra din nou. Acum, la
// blocarea definitivă, telefoanele numărului se notează în blocatiDisp/<amprentă>
// (amprenta telefonului, nu codul lui — codul e ca o parolă). Un telefon notat e
// blocat pe orice număr, cât timp numărul inițial e blocat definitiv: deblocarea
// numărului (din orice loc) sau trecerea pe „număr greșit” îl eliberează singură.
// ══════════════════════════════════════════════════════════════
async function _dispAmprenta(dev) { return (await hashJeton('bloc:' + dev)).slice(0, 24); }
async function _blocDispNoteaza(env, nr, devs) {
  let n = 0;
  for (const d of devs || []) {
    const dev = String(d || '').replace(/[^a-zA-Z0-9-]/g, '').slice(0, 64); if (!dev) continue;
    await _fbPut(env, `blocatiDisp/${await _dispAmprenta(dev)}`, { nr, la: Date.now() }).catch(() => {});
    n++;
  }
  return n;
}
// Telefoanele înregistrate acum pe număr.
async function _blocDispNumar(env, nr) {
  const { disp } = _normalizeaza(await getJSON(urlBroadcast(env, `proprietar/${nr}.json`)).catch(() => null));
  let n = await _blocDispNoteaza(env, nr, Object.keys(disp || {}));
  // [15.26] Fără telefoane pe număr (și-a șters datele): blocăm telefoanele ținute minte
  // la ștergere; dacă nu sunt, pe cele din istoricul numărului.
  if (!n) {
    const st = await getJSON(urlBroadcast(env, `${STERSE}/${nr}.json`)).catch(() => null);
    let hs = Object.keys((st && st.h) || {});
    if (!hs.length) hs = Object.keys(await getJSON(urlBroadcast(env, `istNr/${nr}.json`)).catch(() => null) || {}).filter(k => k[0] === 'd').map(k => k.slice(1));
    for (const h of hs.slice(0, 10)) {
      if (!/^[a-zA-Z0-9_-]{4,64}$/.test(h)) continue;
      await _fbPut(env, `blocatiDisp/${h}`, { nr, la: Date.now() }).catch(() => {}); n++;
    }
  }
  if (n) await _fbPut(env, `blocati/${nr}/telefoane`, n).catch(() => {});
  return n;
}
// Întoarce blocarea (cu numărul inițial) dacă telefonul e blocat definitiv; altfel null.
async function _dispBlocat(env, dev) {
  if (!dev) return null;
  const h = await _dispAmprenta(dev);
  const rec = await getJSON(urlBroadcast(env, `blocatiDisp/${h}.json`));
  // [15.30] telefonul blocat singur de admin (a încercat mai multe numere): blocat orice număr ar pune
  if (rec && rec.tel) return { fel: 'definitiv', motiv: rec.motiv || 'Telefonul ăsta a fost blocat de admin.', la: rec.la || 0, nr: String(rec.nr || ''), prinTelefon: true, doarTel: true };
  if (!rec || !rec.nr) return null;
  const b = await getJSON(urlBroadcast(env, `blocati/${nrCurat(rec.nr)}.json`));
  if (b && b.fel === 'definitiv') return Object.assign({}, b, { nr: String(rec.nr), prinTelefon: true });
  await _fbPut(env, `blocatiDisp/${h}`, null).catch(() => {});      // numărul a fost deblocat între timp
  return null;
}
async function blocatDisp(request, env) {
  let c; try { c = await request.json(); } catch (e) { return { status: 400, corp: { ok: false } }; }
  const nr = nrCurat(c.nr), dev = String(c.dev || '').replace(/[^a-zA-Z0-9-]/g, '').slice(0, 64);
  if (!dev) return { status: 400, corp: { ok: false } };
  try {
    // Telefonul deschide aplicația cu un număr blocat definitiv: îl notăm și pe el.
    if (nr) {
      const b = await getJSON(urlBroadcast(env, `blocati/${nr}.json`));
      if (b && b.fel === 'definitiv') {
        const h = await _dispAmprenta(dev);
        if (!(await getJSON(urlBroadcast(env, `blocatiDisp/${h}.json`)))) await _blocDispNoteaza(env, nr, [dev]);
        return { status: 200, corp: { ok: true, blocat: Object.assign({}, b, { nr }) } };
      }
    }
    return { status: 200, corp: { ok: true, blocat: await _dispBlocat(env, dev) } };
  } catch (e) { return { status: 503, corp: { ok: false, eroare: 'Nu am putut verifica.' } }; }
}

async function cerereStare(request, env) {
  let c; try { c = await request.json(); } catch (e) { return { status: 400, corp: { ok: false } }; }
  const nr = nrCurat(c.nr), dev = String(c.dev || '').replace(/[^a-zA-Z0-9-]/g, '').slice(0, 64);
  if (!nr || !dev) return { status: 400, corp: { ok: false } };
  if (c.motiv === 'blocat') {
    // [2.9] o citire picată nu mai înseamnă „deblocat”; și telefonul trebuie să fie liber
    try {
      const b = await getJSON(urlBroadcast(env, `blocati/${nr}.json`));
      const bt = await _dispBlocat(env, dev);
      return { status: 200, corp: { ok: true, aprobat: !b && !bt } };
    } catch (e) { return { status: 200, corp: { ok: true, aprobat: false } }; }
  }
  const { disp } = _normalizeaza(await getJSON(urlBroadcast(env, `proprietar/${nr}.json`)).catch(() => null));
  return { status: 200, corp: { ok: true, aprobat: !!disp[dev] } };
}

async function _anuntaAdminii(env, titlu, text, tag, url) {   // [16.32] + url: ce deschide notificarea
  if (!env.VAPID_PUBLIC || !env.VAPID_PRIVATE) return 0;
  let lista = null;
  try { lista = await getJSON(urlBroadcast(env, 'config/adminNotif.json')); } catch (e) { return 0; }
  if (!lista || typeof lista !== 'object') return 0;
  const vapid = { subject: 'mailto:programstb@example.com', publicKey: env.VAPID_PUBLIC, privateKey: env.VAPID_PRIVATE };
  // [4.3] sufix unic: fiecare cerere / mesaj / eroare rămâne separat în bara de notificări
  const payload = JSON.stringify({ title: titlu, body: text, tag: (tag || 'admin') + '-' + Date.now().toString(36), url: url || './' });
  let trimise = 0;
  for (const nr of Object.keys(lista)) {
    if (!lista[nr]) continue;
    try {
      const u = await getJSON(urlBroadcast(env, `push/${nr}.json`));
      if (!u) continue;
      const r = await trimiteToate(env, nr, u, payload, { TTL: 86400, urgency: 'high' }, vapid);
      trimise += r.trimise || 0;
    } catch (e) {}
  }
  return trimise;
}

async function numarNou(request, env) {
  if (request.method !== 'POST') return { status: 405, corp: { ok: false, eroare: 'Doar POST' } };
  if (!(await _limitaZi(env, 'numarnou-ip', _ipCheie(request), 20))) return { status: 429, corp: { ok: false, eroare: 'Prea multe încercări azi.' } };
  let c;
  try { c = await request.json(); } catch (e) { return { status: 400, corp: { ok: false, eroare: 'JSON invalid' } }; }
  const nr  = nrCurat(c.nr);
  const dev = String(c.dev || '').replace(/[^a-zA-Z0-9-]/g, '').slice(0, 64);
  if (!nr || !dev) return { status: 400, corp: { ok: false, eroare: 'Lipsește numărul sau telefonul' } };

  let b = null;
  try { b = await getJSON(urlBroadcast(env, `blocati/${nr}.json`)); }
  catch (e) { return { status: 503, corp: { ok: false, eroare: 'Nu am putut verifica. Încearcă din nou.' } }; }
  if (!b) return { status: 200, corp: { ok: false, stare: 'neblocat', eroare: 'Numărul nu mai e blocat.' } };
  if (b.fel === 'definitiv') return { status: 403, corp: { ok: false, stare: 'definitiv', eroare: 'Blocarea e definitivă. Poți doar să-i scrii adminului.' } };   // [2.1]
  if (!(await _telefonulAreVoie(env, nr, dev))) {
    await new Promise(r => setTimeout(r, 400));
    return { status: 403, corp: { ok: false, eroare: 'Telefonul ăsta nu e înregistrat pe numărul ' + nr } };
  }

  if (c.tip === 'gata') {
    // Telefonul s-a mutat pe numărul aprobat: curățăm numărul vechi.
    if (!b.aprobat || b.aprobat.dev !== dev) return { status: 200, corp: { ok: false, eroare: 'Nicio mutare aprobată' } };
    // [14.6] întâi curățenia (cât încă se vede aprobarea), apoi ridicăm blocarea
    const curatat = await _curataNumarVechi(env, nr, nrCurat(b.aprobat.nr), dev);
    await fetch(urlBroadcast(env, `blocati/${nr}.json`), { method: 'DELETE' }).catch(() => {});
    if (curatat !== 'sters' && curatat !== 'eliberat') {
      await fetch(urlBroadcast(env, `push/${nr}.json`), { method: 'DELETE' }).catch(() => {});
      await fetch(urlBroadcast(env, `proprietar/${nr}/disp/${dev}.json`), { method: 'DELETE' }).catch(() => {});
    }
    return { status: 200, corp: { ok: true, ...(curatat ? { curatat } : {}) } };
  }

  // tip: 'cere'
  const nou = nrCurat(c.nou);
  if (!nou || nou.length < 4 || nou.length > 6 || nou === nr) return { status: 400, corp: { ok: false, eroare: 'Număr nou greșit' } };
  if (b.aprobat) return { status: 200, corp: { ok: false, eroare: 'Ai deja o mutare aprobată. Deschide aplicația din nou.' } };
  let bNou = null;
  try { bNou = await getJSON(urlBroadcast(env, `blocati/${nou}.json`)); } catch (e) {}
  if (bNou) return { status: 200, corp: { ok: false, eroare: `Și ${nou} e blocat.` } };
  let prop = null;
  try { prop = await getJSON(urlBroadcast(env, `proprietar/${nou}.json`)); } catch (e) { return { status: 503, corp: { ok: false, eroare: 'Nu am putut citi telefonele numărului. Încearcă din nou.' } }; }
  const { locuri, disp } = _normalizeaza(prop);
  if (!disp[dev] && Object.keys(disp).length >= locuri && Object.keys(disp).length > 0) {
    return { status: 200, corp: { ok: false, stare: 'ocupat', eroare: `${nou} e deja folosit pe alt telefon.` } };
  }
  const cerere = { nr: nou, la: Date.now(), dev };
  const r = await fetch(urlBroadcast(env, `blocati/${nr}/cerere.json`), {
    method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(cerere)
  });
  if (!r.ok) return { status: 502, corp: { ok: false, eroare: 'Nu am putut salva cererea' } };
  // Adminul află pe loc — altfel cererea putea sta zile întregi neobservată.
  try {
    await _anuntaAdminii(env, '🔒 Cerere de aprobare',
      `${nr} (blocat) cere să treacă pe numărul ${nou}. Deschide panoul de admin → Colegi blocați.`, 'cerere-nr-' + nr);
  } catch (e) {}
  return { status: 200, corp: { ok: true, cerere } };
}

// ══════════════════════════════════════════════════════════════
// PANOUL DE ADMIN — verificarea se face AICI, nu în telefon
//
// Până acum parola era scrisă în index.html, fișier public pe GitHub:
// oricine îl deschidea putea intra în panou și trimite anunțuri tuturor
// colegilor. Acum parola stă ca secret în Cloudflare, iar aplicația doar
// întreabă workerul „e bună?". Codul nu se poate citi de nicăieri.
//
// Comparația e făcută în timp constant, ca să nu se poată ghici parola
// măsurând cât durează răspunsul.
// ══════════════════════════════════════════════════════════════
function paroleEgale(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  if (a.length !== b.length) return false;
  let dif = 0;
  for (let i = 0; i < a.length; i++) dif |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return dif === 0;
}

// ── JETOANE DE TELEFON (intrare cu amprenta) ──
// În Firebase păstrăm doar amprenta criptografică a jetonului, niciodată
// jetonul în clar: dacă cineva citește baza, tot nu poate intra cu el.
async function hashJeton(j) {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(j));
  return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
}

function idJeton(j) { return j.slice(0, 16); }

// ══════════════════════════════════════════════════════════════
// [v11.13] RESPONSABILI DE REPARTIZARE
//
// Câte un om de la fiecare depou poate urca singur repartizarea lunară, fără
// parola de admin. Primește un cod scurt (ex. K7M2-Q9XP), legat de numărul
// lui și de depourile lui. Cu codul poate face DOAR două lucruri: să intre
// (verifica) și să urce repartizarea pentru depourile lui — fără ștergere.
// În Firebase stă doar amprenta (hash) codului, în /repartitori/<id>.
// Regula Firebase: "repartitori": { ".read": false, ".write": false }.
// ══════════════════════════════════════════════════════════════
const REP_ALFABET = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
function codRepCurat(x) {
  const c = String(x || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
  return /^[A-Z0-9]{8}$/.test(c) ? c : null;
}
async function idRep(cod) { return (await hashJeton('rep:' + cod)).slice(0, 16); }
async function repartitorValid(env, cod) {
  try {
    const id = await idRep(cod);
    const r = await fetch(urlBroadcast(env, `repartitori/${id}.json`), { headers: { 'Cache-Control': 'no-cache' } });
    if (!r.ok) return 'necunoscut';
    const d = await r.json().catch(() => null);
    if (!d || !d.hash) return 'nu';
    if (!paroleEgale(await hashJeton('rep:' + cod), String(d.hash))) return 'nu';
    // [v11.15] Cu `await`: un fetch lăsat neașteptat se taie în Cloudflare
    // când pleacă răspunsul, deci „folosit ultima oară" nu se scria niciodată.
    try {
      await fetch(urlBroadcast(env, `repartitori/${id}/ultima.json`), {
        method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(Date.now())
      });
    } catch (e) {}
    return { id, nr: d.nr || '', nume: d.nume || '', depouri: Array.isArray(d.depouri) ? d.depouri : [],
      drepturi: _drepturi(d.drepturi), autobaze: _autobaze(d.autobaze),
      vechi: Array.isArray(d.vechi) ? d.vechi.map(String).slice(-10) : [] };
  } catch (e) { return 'necunoscut'; }
}

// [FIX v12.9] Întoarce 'da' / 'nu' / 'necunoscut', nu doar adevărat-fals.
// Înainte, ORICE eșec — Firebase pică o secundă, rețeaua sughiță — ieșea ca
// „jeton invalid", aplicația primea 401 și ȘTERGEA jetonul din telefon pe
// veci. De aici venea „intrarea cu amprenta nu rămâne activă": o singură
// eroare trecătoare desființa înregistrarea și trebuia iar parola.
// „necunoscut" înseamnă doar că n-am putut verifica acum; jetonul rămâne.
// [v14.4] Motivul exact al eșecului ajunge în `_motivJeton`, ca panoul să
// spună CE a stricat verificarea în loc de „nu am putut". Cauza tipică:
// nodul `adminJetoane` e închis în regulile Firebase, iar worker-ul n-are
// `FB_SECRET` setat în Cloudflare, deci nu trece de reguli.
let _motivJeton = '';
async function jetonValid(env, jeton, out) {
  _motivJeton = '';
  if (!jeton || jeton.length < 32 || !/^[0-9a-f]+$/.test(jeton)) return 'nu';
  let r;
  try {
    r = await fetch(urlBroadcast(env, `adminJetoane/${idJeton(jeton)}.json`), { headers: { 'Cache-Control': 'no-cache' } });
  } catch (e) {
    _motivJeton = 'nu am ajuns la Firebase (' + (e.message || 'rețea') + ')';
    return 'necunoscut';
  }
  if (r.status === 401 || r.status === 403) {
    _motivJeton = `Firebase refuză citirea lui adminJetoane (${r.status})` +
      (env.FB_SECRET ? ' — verifică FB_SECRET și regulile' : ' — FB_SECRET nu e setat în Cloudflare');
    return 'necunoscut';
  }
  if (r.status >= 500) { _motivJeton = `Firebase indisponibil (${r.status})`; return 'necunoscut'; }
  if (!r.ok) { _motivJeton = `Firebase a răspuns ${r.status}`; return 'necunoscut'; }
  let d;
  try { d = await r.json(); } catch (e) { _motivJeton = 'răspuns ilizibil de la Firebase'; return 'necunoscut'; }
  if (d === null) return 'nu';                // jetonul chiar a fost anulat din panou
  if (!d || !d.hash) return 'nu';
  const h = await hashJeton(jeton);
  if (!paroleEgale(h, String(d.hash))) return 'nu';
  if (out) out.d = d;          // [2.3] ca admin() să vadă dacă jetonul e al adminului 2
  // Reînnoim ultima folosire, ca să vezi în panou care telefon mai e activ
  fetch(urlBroadcast(env, `adminJetoane/${idJeton(jeton)}/ultima.json`), {
    method: 'PUT', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(Date.now())
  }).catch(() => {});
  return 'da';
}

// ══════════════════════════════════════════════════════════════
// [2.5] ZILE PE ALTE DEPOURI
// Telefonul ține programul fiecărui depou pe care s-a completat ceva: teste,
// depou schimbat, programe de colegi aduse cu versiuni vechi. Adminul le poate
// șterge. Ștergerea se ține minte în backup/<nr>/sterse/<depou> = momentul ei:
// la fiecare salvare a telefonului, zilele mai vechi de momentul ăla nu mai
// intră în cloud, iar telefonul primește `curata` și le șterge și el.
// Zilele completate DUPĂ ștergere (ex. s-a mutat chiar acolo) rămân.
// ══════════════════════════════════════════════════════════════
function _bkZile(v) {
  if (!v) return null;
  let o; try { o = typeof v === 'string' ? JSON.parse(v) : v; } catch (e) { return null; }
  return o && typeof o === 'object' ? o : null;
}
function _bkIso(k) { const p = String(k).split('-').map(Number); return p.length === 3 && p[0] ? `${p[0]}-${String(p[1]).padStart(2, '0')}-${String(p[2]).padStart(2, '0')}` : ''; }
function _bkRezumat(o) {
  const x = { zile: 0, prima: null, ultima: null, luni: {} };
  for (const [zi, v] of Object.entries(o || {})) {
    if (!v || typeof v !== 'object' || !v.t || v.t === 'gol') continue;
    const z = _bkIso(zi); if (!z) continue;
    x.zile++;
    const l = z.slice(0, 7); x.luni[l] = (x.luni[l] || 0) + 1;
    if (!x.prima || z < x.prima) x.prima = z;
    if (!x.ultima || z > x.ultima) x.ultima = z;
  }
  return x;
}
// [2.5.1] Unde lucrează omul. Înainte câștiga depoul „marcat" de telefon, iar
// versiunile vechi îl marcau greșit (ex. Dudești cu o zi, deși are 32 la Titan).
// Acum, în ordine: 1) depoul pe a cărui repartizare (luna asta sau trecută)
// apare numărul lui; 2) depoul cu cele mai multe zile în ultimele 60 de zile;
// 3) abia apoi marcajul telefonului.
function _bkLucru(depouri, marcat, peFoaie) {
  const D = Object.entries(depouri || {});
  if (!D.length) return { lucru: null, motiv: null };
  const foaie = D.filter(([dep]) => (peFoaie || []).includes(dep)).sort((a, b) => b[1].zile - a[1].zile);
  if (foaie.length) return { lucru: foaie[0][0], motiv: 'foaie' };
  const prag = new Date(Date.now() - 60 * 864e5).toISOString().slice(0, 7);
  const recent = x => Object.entries(x.luni || {}).filter(([l]) => l >= prag).reduce((a, [, v]) => a + v, 0);
  let best = null, bestN = 0;
  for (const [dep, x] of D) { const n = recent(x); if (n > bestN || (n === bestN && n > 0 && dep === marcat)) { best = dep; bestN = n; } }
  if (best) return { lucru: best, motiv: 'zile' };
  if (marcat && depouri[marcat]) return { lucru: marcat, motiv: 'marcat' };
  return { lucru: D.sort((a, b) => b[1].zile - a[1].zile)[0][0], motiv: 'zile' };
}
// Numerele de pe repartizările urcate, luna asta și luna trecută: { depou: Set(nr) }.
async function _repNumere(env, strict) {
  const a = acumRo().data; const [an, lu] = a.split('-').map(Number);
  const luni = [`${an}-${String(lu).padStart(2, '0')}`, lu === 1 ? `${an - 1}-12` : `${an}-${String(lu - 1).padStart(2, '0')}`];
  const out = {};
  await Promise.all(DEPOURI.flatMap(dep => luni.map(async l => {
    try {
      const u = urlBroadcast(env, `repartizare/${dep}/${l}/lunara.json`);
      const k = await getJSON(u + (u.includes('?') ? '&' : '?') + 'shallow=true');
      if (k && typeof k === 'object') { out[dep] = out[dep] || new Set(); Object.keys(k).forEach(n => out[dep].add(n)); }
    } catch (e) { if (strict) throw e; }
  })));
  return out;
}
function _peFoaie(rep, nr) { return Object.keys(rep || {}).filter(dep => rep[dep].has(String(nr))); }
// Programul pe depouri + depoul unde lucrează.
function _bkProgram(b, peFoaie) {
  const d = (b && b.data) || {};
  const obiecte = {}, depouri = {};
  for (const dep of DEPOURI) {
    const o = _bkZile(d['p2026_' + dep]); if (!o) continue;
    const x = _bkRezumat(o);
    if (x.zile) { obiecte[dep] = o; depouri[dep] = x; }
  }
  const marcat = (b && (b.depotLucru || b.depotPropriu)) || null;
  const { lucru, motiv } = _bkLucru(depouri, marcat, peFoaie);
  return { obiecte, depouri, lucru, motiv, marcat, peFoaie: peFoaie || [] };
}
// Semnătura unei zile lucrate (tur/linie/oră); liberele și CO nu contează la „copie".
function _bkSemn(v) {
  if (!v || typeof v !== 'object' || !['zl', 'we', 'sarb'].includes(v.t)) return null;
  const m = v._manual || {};
  if (!v.r && !m.tur && !m.linie) return null;
  return [v.r || '', m.tur || '', m.linie || '', m.i || '', v.s || ''].join('|');
}
// A e copia lui B dacă cel puțin 80% din zilele lucrate ale lui A (minim 5) sunt identice în B.
function _bkECopie(oA, oB) {
  let n = 0, egal = 0;
  for (const [zi, v] of Object.entries(oA || {})) {
    const sa = _bkSemn(v); if (!sa) continue;
    n++;
    if (oB && _bkSemn(oB[zi]) === sa) egal++;
  }
  return n >= 5 && egal >= 0.8 * n;
}
// Ziua A[dep] e copia programului lui Y dacă se potrivesc turele (vezi _bkECopie)
// și Y e „proprietarul" acelui program: l-a ales în telefon sau are mai multe zile acolo.
function _bkECopieDe(A, dep, Y) {
  const a = A.obiecte[dep], y = Y.obiecte[dep];
  if (!a || !y || !Y.depouri[dep] || !A.depouri[dep]) return false;
  if (A.marcat === dep ? !(Y.depouri[dep].zile > A.depouri[dep].zile) : !(Y.marcat === dep || Y.depouri[dep].zile > A.depouri[dep].zile)) return false;
  return _bkECopie(a, y);
}
// Depoul unde lucrează, fără depourile care sunt copia programului altcuiva.
function _bkFinal(p, copii) {
  p.copii = copii || {};
  const fara = Object.fromEntries(Object.entries(p.depouri).filter(([d]) => !p.copii[d]));
  const L = _bkLucru(Object.keys(fara).length ? fara : p.depouri, p.marcat, p.peFoaie);
  p.lucru = L.lucru; p.motiv = L.motiv;
  return p;
}
// Analiza completă pentru un singur om: repartizarea + copiile din programele colegilor.
async function _bkAnaliza(env, nr, bOpt, strict) {
  const [tot, R] = await Promise.all([getJSON(urlBroadcast(env, 'backup.json')).catch(e => { if (strict) throw e; return null; }), _repNumere(env, strict).catch(e => { if (strict) throw e; return {}; })]);
  const b = bOpt || (tot && tot[nr]);
  const p = _bkProgram(b, _peFoaie(R, nr));
  const copii = {};
  for (const dep of Object.keys(p.depouri)) {
    for (const [alt, bb] of Object.entries(tot || {})) {
      if (alt === String(nr) || !bb || !bb.data || !bb.data['p2026_' + dep]) continue;
      const o = _bkZile(bb.data['p2026_' + dep]); if (!o) continue;
      const Y = { marcat: bb.depotLucru || bb.depotPropriu || null, obiecte: { [dep]: o }, depouri: { [dep]: _bkRezumat(o) } };
      if (_bkECopieDe(p, dep, Y)) { copii[dep] = alt; break; }
    }
  }
  return _bkFinal(p, copii);
}
function _bkRecalc(b) {
  let zile = 0;
  for (const v of Object.values(b.data || {})) {
    if (typeof v !== 'string' || !v.startsWith('{')) continue;
    try { zile += Object.keys(JSON.parse(v)).length; } catch (e) {}
  }
  b.zile = zile;
  if (Array.isArray(b.depots)) b.depots = b.depots.filter(d => b.data['p2026_' + d]);
}
// Scoate din `data` zilele depourilor șterse de admin, mai vechi de momentul ștergerii.
function _bkAplicaSterse(data, sterse) {
  let scoase = 0;
  for (const [dep, ts] of Object.entries(sterse || {})) {
    if (!DEPOURI.includes(dep)) continue;
    if (Date.now() - Number(ts) > 60 * 864e5) continue;      // [2.7] după 60 de zile nu mai aplicăm ștergerea
    const k = 'p2026_' + dep;
    if (data[k] == null) continue;
    const o = _bkZile(data[k]); if (!o) continue;
    for (const zi of Object.keys(o)) {
      const z = o[zi];
      if (!(z && typeof z === 'object' && Number(z._m) > Number(ts))) { delete o[zi]; scoase++; }
    }
    if (Object.keys(o).length) data[k] = JSON.stringify(o); else delete data[k];
  }
  return scoase;
}

// ══════════════════════════════════════════════════════════════
// [2.3] ADMIN 2 — un coleg cu acces la tot panoul, cu codul LUI (nu parola).
//
// Codul (9 caractere, ex. K7M-42Q-9XD) e făcut de worker și se arată o singură
// dată. În Firebase stă doar amprenta (hash) lui, în adminJetoane/_admini2/<nr>
// — nod deja închis în reguli, ca nimeni să nu-și poată scrie singur un cod.
// `gen` crește la „Cod nou”: jetoanele de amprentă vechi ale lui nu mai merg.
// Tot ce schimbă el se scrie în adminJetoane/_jurnal/<nr>.
// Doar adminul principal (parola sau jetonul lui) poate face/scoate admini.
// ══════════════════════════════════════════════════════════════
const ADM2_CALE = 'adminJetoane/_admini2';
const ADM2_JURNAL = 'adminJetoane/_jurnal';
function codAdm2Curat(x) {
  const c = String(x || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
  return /^[A-Z0-9]{9}$/.test(c) ? c : null;
}
function _adm2CodNou() {
  const b = crypto.getRandomValues(new Uint8Array(9));
  return [...b].map(x => REP_ALFABET[x % REP_ALFABET.length]).join('');
}
function _adm2Afisat(c) { return c.slice(0, 3) + '-' + c.slice(3, 6) + '-' + c.slice(6); }
function _adm2Opriri(o) { o = o || {}; return { definitiv: !!o.definitiv, sterge: !!o.sterge, fortat: !!o.fortat }; }
async function _adm2Toti(env) {
  const r = await fetch(urlBroadcast(env, ADM2_CALE + '.json'), { headers: { 'Cache-Control': 'no-cache' } });
  if (!r.ok) return 'necunoscut';
  return (await r.json().catch(() => null)) || {};
}
async function _adm2DinCod(env, cod) {
  try {
    const toti = await _adm2Toti(env);
    if (toti === 'necunoscut') return 'necunoscut';
    const h = await hashJeton('adm2:' + cod);
    for (const [nr, a] of Object.entries(toti)) {
      if (a && a.hash && paroleEgale(h, String(a.hash))) return Object.assign({ nr }, a, { opriri: _adm2Opriri(a.opriri) });
    }
    return null;
  } catch (e) { return 'necunoscut'; }
}
async function _adm2Citeste(env, nr) {
  try {
    const r = await fetch(urlBroadcast(env, `${ADM2_CALE}/${nr}.json`), { headers: { 'Cache-Control': 'no-cache' } });
    if (!r.ok) return 'necunoscut';
    const a = await r.json().catch(() => null);
    return a ? Object.assign({ nr: String(nr) }, a, { opriri: _adm2Opriri(a.opriri) }) : null;
  } catch (e) { return 'necunoscut'; }
}
// Jetoanele de amprentă ale unui admin 2 (la „Cod nou” și „Taie accesul” pleacă toate).
async function _adm2StergeJetoane(env, nr) {
  let d = null;
  try { d = await getJSON(urlBroadcast(env, 'adminJetoane.json')); } catch (e) {}
  let n = 0;
  for (const [id, v] of Object.entries(d || {})) {
    if (id.startsWith('_')) continue;
    if (v && String(v.adm2 || '') === String(nr)) { await _fbPut(env, `adminJetoane/${id}`, null).catch(() => {}); n++; }
  }
  return n;
}
async function _adm2Scrie(env, nr, cerere, extra) {
  const id = Date.now().toString(36) + Math.random().toString(36).slice(2, 5);
  const e = { la: Date.now(), a: String(cerere.actiune || '').slice(0, 40) };
  const tinta = nrCurat(cerere.nr);
  if (tinta) e.t = tinta;
  const x = extra || _adm2Detaliu(cerere);
  if (x) e.x = String(x).slice(0, 120);
  await _fbPut(env, `${ADM2_JURNAL}/${nr}/${id}`, e).catch(() => {});
}
function _adm2Detaliu(c) {
  switch (c.actiune) {
    case 'blocheaza': case 'blocareFel': return c.fel === 'definitiv' ? 'definitiv' : 'numar';
    case 'repartizare': case 'stergeRepartizare': return [c.depou, c.luna].filter(Boolean).join(' ');
    case 'bandaSeteaza': return c.banda ? _txt(c.banda.text, 80) : 'oprită';
    case 'versiuneMinima': return c.min == null || c.min === '' ? 'oprită' : String(c.min);
    case 'cerereRezolva': return String(c.fa || '');
    case 'asteptareRezolva': return [c.nr, c.fa].filter(Boolean).join(' ');
    case 'respingereAnuleaza': return String(c.nr || '');   // [16.45]
    case 'blocheazaGrup': return (Array.isArray(c.numere) ? c.numere : []).join(', ');
    case 'alerteNrRezolva': return String(c.fa || '');
    case 'nrCorect': return String(c.nr || '');
    case 'legitScoate': return (Array.isArray(c.numere) ? c.numere : []).join(', ');   // [21.6]
    case 'stergeDepouDinBackup': return (Array.isArray(c.deps) ? c.deps : [c.dep]).join(', ');
    case 'felicitarePune': return _txt(c.srb || c.titlu || c.text || 'poză', 80);   // [23.1]
    case 'anunt': case 'anuntEcran': return _txt(c.titlu || c.text || c.mesaj, 80);
    case 'mesajAdminCitit': return c.raspuns ? 'răspuns' : '';
    case 'legitDecide': return String(c.decizie || '');   // [16.33] ok / alta / nu
    case 'dispLegitDecide': return String(c.decizie || '');
    case 'legitNume': return _txt(c.nume, 60);   // [16.62]
    case 'indicatoriPropune': case 'indicatoriAproba': case 'indicatoriRespinge': case 'indicatoriAnuleaza':
      return String(c.dep || c.depou || c.bazaNume || '');
    case 'parcPune': return c.scoate ? '(scos)' : `${String(c.de || '').slice(0, 10)} – ${String(c.pana || '').slice(0, 10)}`;   // [19.4]
  }
  return '';
}

// ══════════════════════════════════════════════════════════════
// [4.1] REZOLVATE RECENT — ce s-a rezolvat din „De rezolvat”, cine și când.
// Contextul (textul cererii, numărul) se citește ÎNAINTE de acțiune, pentru că
// acțiunea îl șterge. Se scrie doar dacă acțiunea a reușit. 30 de zile.
// ══════════════════════════════════════════════════════════════
const REZ_CALE = 'adminJetoane/_rezolvate', REZ_ZILE = 30;
const REZ_ACTIUNI = new Set(['blocheazaTelefon', 'istUita', 'mutaColeg', 'aprobaNumar', 'respingeNumar', 'cerereRezolva', 'asteptareRezolva', 'nrCorect', 'blocheazaGrup', 'alerteNrRezolva', 'mesajAdminCitit', 'eroareRezolvata', 'convRezolvat',
  'indicatoriAproba', 'indicatoriRespinge', 'raportOreInchide', 'trimiteGata', 'legitDecide', 'dispLegitDecide', 'respingereAnuleaza']);   // [16.33] + legitimațiile · [16.45] + respingere anulată
const _rzT = (t, n) => String(t == null ? '' : t).replace(/\s+/g, ' ').trim().slice(0, n || 140);
async function _rezContext(env, c) {
  const a = c.actiune, g = cale => getJSON(urlBroadcast(env, cale)).catch(() => null);
  const idc = x => String(x || '').replace(/[^a-z0-9]/g, '').slice(0, 20);
  if (a === 'aprobaNumar' || a === 'respingeNumar') {
    const nr = nrCurat(c.nr), b = nr ? await g(`blocati/${nr}.json`) : null;
    const nou = b && b.cerere ? nrCurat(b.cerere.nr) : '';
    return { fel: a === 'aprobaNumar' ? 'ok' : 'nu', nr, ce: a === 'aprobaNumar' ? `număr nou aprobat${nou ? ' → ' + nou : ''}` : `cerere de număr nou respinsă${nou ? ' (' + nou + ')' : ''}` };
  }
  if (a === 'cerereRezolva' || a === 'mesajAdminCitit') {
    const id = idc(c.id), m = id ? await g(`mesajeAdmin/${id}.json`) : null;
    if (!m) return null;
    const tel = _rzT(m.model || m.telefon || m.disp || '', 30);
    let ce;
    if (a === 'cerereRezolva') ce = c.fa === 'muta' ? `mutat pe telefonul nou${tel ? ' (' + tel + ')' : ''}` : c.fa === 'adauga' ? `adăugat și pe telefonul nou${tel ? ' (' + tel + ')' : ''}` : 'deblocat';
    else ce = m.cerere ? 'cerere ignorată' : (c.raspuns ? 'mesaj — i-ai răspuns' : 'mesaj citit');
    return { fel: (a === 'mesajAdminCitit' && m.cerere) ? 'nu' : 'ok', nr: nrCurat(m.nr) || '', ce, citat: _rzT(m.text, 160) };
  }
  if (a === 'asteptareRezolva') {   // [15.04]
    const nr = nrCurat(c.nr), dev = String(c.dev || '').replace(/[^a-zA-Z0-9-]/g, '').slice(0, 64);
    const x = nr && dev ? await g(`${AST}/${nr}/${dev}.json`) : null; if (!x) return null;
    const de = { foaie: 'nu era pe foaie', schimb: 'alt schimb decât pe foaie', schimbari: 'prea multe numere schimbate' }[x.motiv] || '';
    if (c.fa === 'muta') return { fel: 'ok', nr, ce: `mutat la ${IND_NUME[c.dep] || c.dep}${c.baza ? ' · ' + c.baza : ''} și aprobat`, citat: [IND_NUME[x.dep] || x.dep, de].filter(Boolean).join(' · ') };
    return { fel: c.fa === 'aproba' ? 'ok' : 'nu', nr, ce: c.fa === 'aproba' ? 'număr în așteptare — aprobat' : 'număr în așteptare — respins', citat: [IND_NUME[x.dep] || x.dep, de].filter(Boolean).join(' · ') };
  }
  if (a === 'respingereAnuleaza') {   // [16.45]
    const nr = nrCurat(c.nr), dev = String(c.dev || '').replace(/[^a-zA-Z0-9-]/g, '').slice(0, 64);
    const x = nr && dev ? await g(`${AST}/${nr}/${dev}.json`) : null; if (!x || !x.respins) return null;
    return { fel: 'ok', nr, ce: 'respingere anulată — telefonul poate încerca din nou numărul', citat: _rzT(x.plat || '', 30) };
  }
  if (a === 'istUita') return { fel: 'ok', nr: nrCurat(c.a) || '', ce: `urma ștearsă: ${nrCurat(c.b) || ''} încercat din greșeală pe același telefon` };   // [15.22]
  if (a === 'mutaColeg') return { fel: 'ok', nr: nrCurat(c.nr) || '', ce: `mutat de admin la ${IND_NUME[c.dep] || c.dep}${c.baza ? ' · ' + c.baza : ''} (după foaie)` };   // [15.15]
  if (a === 'nrCorect') return { fel: 'ok', nr: nrCurat(c.nr) || '', ce: c.fa === false ? 'scos din „numere corecte”' : 'marcat „număr corect” (nu e pe foaie)' };
  if (a === 'blocheazaTelefon') { const L = (Array.isArray(c.numere) ? c.numere : []).map(nrCurat).filter(Boolean); return { fel: 'nu', nr: L[L.length - 1] || '', ce: `telefon blocat (a încercat ${L.join(', ')})` }; }   // [15.30]
  if (a === 'blocheazaGrup') { const L = (Array.isArray(c.numere) ? c.numere : []).map(nrCurat).filter(Boolean); return { fel: 'nu', nr: L[0] || '', ce: `blocate împreună (același telefon): ${L.join(', ')}` }; }
  if (a === 'alerteNrRezolva') {
    const id = String(c.id || '').replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 40), x = id ? await g(`alerteNr/${id}.json`) : null; if (!x) return null;
    const L = Object.keys(x.numere || {});
    return c.fa === 'ok' ? { fel: 'ok', nr: L[L.length - 1] || '', ce: `numere schimbate — marcat „e în regulă” (${L.join(', ')})` }
      : c.fa === 'altcineva' ? { fel: 'ok', nr: x.blocat ? nrCurat(x.blocat.incearca) : '', ce: `nu e telefonul lui ${x.blocat ? x.blocat.nr : ''} — numărul aprobat` }
      : { fel: 'nu', nr: x.blocat ? nrCurat(x.blocat.incearca) : '', ce: `telefonul blocat al lui ${x.blocat ? x.blocat.nr : ''} — numărul ${x.blocat ? x.blocat.incearca : ''} respins` };
  }
  if (a === 'eroareRezolvata') {
    const ids = (Array.isArray(c.ids) ? c.ids : [c.id]).map(idc).filter(Boolean);
    const e = ids.length ? await g(`erori/${ids[0]}.json`) : null;
    return { fel: 'ok', nr: '', ce: ids.length > 1 ? `${ids.length} erori rezolvate` : 'eroare rezolvată', citat: e ? _rzT(e.msg, 120) : '' };
  }
  if (a === 'convRezolvat') {
    const nr = nrCurat(c.nr); let citat = '';
    try { const m = _convMesaje(await _convIa(env, nr)); const u = m[m.length - 1]; if (u) citat = (u.de === 'a' ? 'tu: ' : 'el: ') + _rzT(u.t, 120); } catch (e) {}
    return { fel: 'ok', nr, ce: 'conversație marcată rezolvată', citat };
  }
  if (a === 'indicatoriAproba' || a === 'indicatoriRespinge') {
    const id = String(c.id || '').replace(/[^A-Za-z0-9_-]/g, '').slice(0, 40), p = id ? await g(`indicatori/${id}.json`) : null;
    const loc = p ? (IND_NUME[p.dep] || p.dep || '') + (p.bazaNume ? ' · ' + p.bazaNume : (p.baza ? ' · ' + p.baza : '')) : '';
    const din = p && p.valabilDin ? String(p.valabilDin).split('-').reverse().join('.') : '';
    return { fel: a === 'indicatoriAproba' ? 'ok' : 'nu', nr: '', ce: `${loc ? loc + ' · ' : ''}indicatori ${a === 'indicatoriAproba' ? 'aprobați' : 'respinși'}${din ? ' (din ' + din + ')' : ''}`,
      citat: p && p.de ? 'propuși de ' + _rzT(p.de.nume || p.de.nr || '', 40) : '' };
  }
  if (a === 'raportOreInchide' || a === 'trimiteGata') {
    const ids = (Array.isArray(c.ids) ? c.ids : []).map(idc).filter(Boolean);
    const d = await g(a === 'raportOreInchide' ? 'raportOre.json' : 'trimiteri.json') || {};
    const x = d[ids[0]] || null, nr = x ? nrCurat(x.nr) || '' : '';
    if (a === 'raportOreInchide') return { fel: 'ok', nr, ce: `raport de ore ${c.corectat ? 'corectat' : 'închis'}${ids.length > 1 ? ' (' + ids.length + ')' : ''}`, citat: x ? _rzT(`L${x.linie || '?'} T${x.tur || '?'}${x.text ? ' — ' + x.text : ''}`, 120) : '' };
    return { fel: 'ok', nr, ce: `${x && x.tip === 'ind' ? 'indicatori trimiși' : 'foaie trimisă'} — marcat gata${ids.length > 1 ? ' (' + ids.length + ')' : ''}`, citat: x ? _rzT((x.bazaNume || x.baza || '') + (x.luna ? ' · ' + x.luna : ''), 80) : '' };
  }
  // [16.33] 🪪 decizia pe poza legitimației (ce s-a citit pe card, citit înainte ca poza să se șteargă)
  if (a === 'legitDecide') {
    const nr = nrCurat(c.nr), d = String(c.decizie || ''); if (!nr) return null;
    const ci = await g(`${LEGIT_AST}/${nr}/citit.json`) || {};
    const citat = ci.fluturas ? 'poză cu fluturașul' : (Array.isArray(ci.numere) && ci.numere.length ? 'pe card: ' + ci.numere.slice(0, 4).join(', ') : 'pe card nu s-a citit niciun număr') + (ci.nume ? ' · ' + ci.nume : '');
    if (d === 'ok') return { fel: 'ok', nr, ce: ci.fluturas ? 'verificat cu fluturașul' : 'legitimație verificată din poză', citat: _rzT(citat, 100) };
    if (d === 'alta') return { fel: 'alta', nr, ce: 'legitimație — i s-a cerut altă poză', citat: _rzT(citat, 100) };
    if (d === 'nu') return { fel: 'nu', nr, ce: 'legitimație — poza nu era a lui, telefonul scos de pe număr', citat: _rzT(citat, 100) };
    return null;
  }
  if (a === 'dispLegitDecide') {
    const nr = nrCurat(c.nr), d = String(c.decizie || ''), dev = String(c.dev || '').replace(/[^a-zA-Z0-9-]/g, '').slice(0, 64);
    if (!nr || !dev || d === 'vazut') return null;
    const plat = String(await g(`${DISP_LEG}/${nr}/${dev}/plat.json`) || '');
    const ce = { da: 'dispozitiv nou cu legitimația — aprobat', nu: 'dispozitiv nou cu legitimația — refuzat', scoate: 'dispozitiv intrat cu legitimația — scos de pe număr' }[d];
    return ce ? { fel: d === 'da' ? 'ok' : 'nu', nr, ce, ...(plat ? { citat: _rzT(plat, 40) } : {}) } : null;
  }
  return null;
}
async function _rezScrie(env, ctx, adm2) {
  const la = Date.now(), id = la.toString(36) + Math.random().toString(36).slice(2, 6);
  await _fbPut(env, `${REZ_CALE}/${id}`, Object.assign({ la, cine: adm2 ? String(adm2.nr) : 'admin' }, ctx)).catch(() => {});
}
async function _rezLista(env) {
  const d = await getJSON(urlBroadcast(env, `${REZ_CALE}.json`)).catch(() => null) || {};
  const prag = Date.now() - REZ_ZILE * 864e5, lista = [];
  for (const [id, x] of Object.entries(d)) {
    if (!x || Number(x.la || 0) < prag) { await _fbPut(env, `${REZ_CALE}/${id}`, null).catch(() => {}); continue; }
    lista.push(Object.assign({ id }, x));
  }
  lista.sort((a, b) => b.la - a.la);
  return lista.slice(0, 60);
}
// Acțiuni care doar citesc: nu intră în jurnal.
const ADM2_CITIRE = new Set(['telefoaneBlocate', 'verifica', 'cineSunt', 'jetoane', 'indicatoriLista', 'indicatoriMele', 'repStare', 'anunturiCitite', 'felicitariLista', 'felicitareCauta',
  'raportOreLista', 'raportOrePoza', 'legitLista', 'trimiteriLista', 'trimiteFisier', 'repIncarcateLista', 'repIncarcatFisier', 'colegiNoi', 'eroriLista', 'mesajeAdminLista', 'convLista', 'convCiteste', 'convFisier',
  'repartitori', 'programeLuni', 'asteptareLista', 'nrAprobate', 'statsToate', 'securitate', 'alerteNrLista', 'nrLegate', 'istTel', 'adminNotif', 'adminNotifProba', 'utilizatori', 'rezumatBaza', 'copiiBackup',
  'dispozitive', 'dispLegitLista', 'dispLegitPoza', 'respinseLista', 'respinseToate', 'arhive', 'agenda', 'legitNever', 'toateDispozitivele', 'cauta', 'fisa', 'programBrut', 'blocati', 'depouriStraine', 'convStare', 'rezolvateLista', 'chatCine', 'rulareStare', 'echipajeZile', 'gpsZi']);
// Doar adminul principal.
const ADM2_INTERZIS = new Set(['adminiLista', 'adminNou', 'adminCodNou', 'adminTaie', 'adminOpriri', 'adminJurnal', 'stergeToateDispozitivele']);
// Acțiuni care nu se pot face pe numărul unui admin.
const ADM2_PROTEJAT = new Set(['blocheaza', 'blocareFel', 'stergeUtilizator', 'reseteazaDispozitiv', 'stergeDispozitiv',
  'scoateLoc', 'readuBackup', 'recupereaza', 'pushStergeNr', 'stergeDepouDinBackup',
  'adaugaLoc', 'aprobaNumar', 'respingeNumar', 'propuneNumar', 'adminNotif', 'cerereRezolva', 'fisa', 'dispozitive', 'programBrut', 'testPush']);

async function admin(request, env) {
  if (request.method !== 'POST') {
    return { status: 405, corp: { ok: false, eroare: 'Doar POST' } };
  }
  if (!env.ADMIN_PASS) {
    return { status: 500, corp: { ok: false, eroare: 'ADMIN_PASS nu e configurat în Cloudflare' } };
  }

  let cerere;
  try { cerere = await request.json(); }
  catch (e) { return { status: 400, corp: { ok: false, eroare: 'Cerere invalidă' } }; }

  // Intrarea se poate face cu parola SAU cu un jeton de telefon, pe care îl
  // primești o singură dată, după ce ai dat parola corect. Jetonul e legat de
  // telefon, se poate anula oricând din panou, iar parola nu se salvează
  // nicăieri pe telefon — asta e toată ideea.
  const cuParola = paroleEgale(String(cerere.parola || ''), String(env.ADMIN_PASS));
  let stareJeton = 'nu';
  const jd = {};
  if (!cuParola && cerere.jeton) {
    stareJeton = await jetonValid(env, String(cerere.jeton), jd);
  }
  const cuJeton = stareJeton === 'da';

  // Nu am putut verifica jetonul (Firebase indisponibil). 503, nu 401:
  // aplicația trebuie să înțeleagă „încearcă mai târziu", nu „ești dat afară".
  if (!cuParola && stareJeton === 'necunoscut') {
    return { status: 503, corp: { ok: false,
      eroare: 'Nu am putut verifica jetonul' + (_motivJeton ? ': ' + _motivJeton : '. Încearcă din nou.') } };
  }

  // [2.3] Admin 2: cu jetonul lui de amprentă sau cu codul lui.
  let adm2 = null;
  if (cuJeton && jd.d && jd.d.adm2) {
    const a = await _adm2Citeste(env, String(jd.d.adm2));
    if (a === 'necunoscut') return { status: 503, corp: { ok: false, eroare: 'Nu am putut verifica accesul. Încearcă din nou.' } };
    if (!a || Number(a.gen || 1) !== Number(jd.d.gen || 1)) {
      return { status: 401, corp: { ok: false, jetonAnulat: true, eroare: 'Accesul de admin a fost oprit.' } };
    }
    adm2 = a;
  }
  if (!cuParola && !cuJeton) {
    const cod = codAdm2Curat(cerere.adm2 || cerere.parola);
    if (cod) {
      const a = await _adm2DinCod(env, cod);
      if (a === 'necunoscut') return { status: 503, corp: { ok: false, eroare: 'Nu am putut verifica codul. Încearcă din nou.' } };
      if (a) adm2 = a;
    }
  }

  // [v11.13] Responsabil de repartizare: intră cu codul lui (trimis ca `rep`,
  // sau scris în câmpul de parolă). Are voie doar la urcarea repartizării.
  let rep = null;
  if (!cuParola && !cuJeton) {
    const cod = codRepCurat(cerere.rep || cerere.parola);
    if (cod) {
      const v = await repartitorValid(env, cod);
      if (v === 'necunoscut') return { status: 503, corp: { ok: false, eroare: 'Nu am putut verifica codul. Încearcă din nou.' } };
      if (v && v !== 'nu') rep = v;
    }
  }
  if (rep) {
    if (cerere.actiune === 'verifica') {
      return { status: 200, corp: { ok: true, rol: 'repartitor', nr: rep.nr, nume: rep.nume, depouri: rep.depouri, drepturi: rep.drepturi, autobaze: rep.autobaze } };
    }
    // [v11.29] indicatorii de ore: doar cu dreptul „ind", doar pentru depoul lui
    if (cerere.actiune === 'indicatoriPropune' || cerere.actiune === 'indicatoriMele') {
      if (!rep.drepturi.ind) return { status: 403, corp: { ok: false, eroare: 'Codul tău nu are drept la indicatori.' } };
      return await indicatoriActiune(env, cerere, { rep });
    }
    if ((cerere.actiune !== 'repartizare' && cerere.actiune !== 'repFisierSalveaza') || !rep.drepturi.rep) {   // [15.38] + păstrarea foii urcate
      return { status: 403, corp: { ok: false, eroare: 'Cu codul tău nu ai voie la asta.' } };
    }
    const dep = String(cerere.depou || '').trim().toLowerCase();
    if (!rep.depouri.includes(dep)) {
      return { status: 403, corp: { ok: false, eroare: `Poți urca doar pentru: ${rep.depouri.join(', ') || '—'}.` } };
    }
    cerere.inlocuieste = false;          // responsabilul nu poate șterge luna
    cerere._urcatDe = rep.nr || rep.id;
    cerere._dinRep = true;               // [7.4] fără ștergeri de rânduri
    // [7.4] responsabilul unei autobaze marchează ca urcată doar autobaza lui
    if (dep === 'autobuze' && rep.autobaze.length && cerere.baze && typeof cerere.baze === 'object')
      cerere.baze = Object.fromEntries(Object.entries(cerere.baze).filter(([k]) => rep.autobaze.includes(k)));
  }

  if (!cuParola && !cuJeton && !rep && !adm2) {
    // Mică întârziere, ca încercările repetate să nu fie ieftine
    await new Promise(r => setTimeout(r, 400));
    // `jetonAnulat` spune limpede aplicației că jetonul chiar nu mai e bun și
    // poate fi șters din telefon. Fără el, ștergea și la erori trecătoare.
    return {
      status: 401,
      corp: {
        ok: false,
        jetonAnulat: !!cerere.jeton,
        eroare: cerere.jeton ? 'Jeton anulat sau expirat' : 'Parolă greșită'
      }
    };
  }

  // Un jeton nu poate crea alte jetoane: pentru asta trebuie parola.
  // [2.3] Adminul 2, intrat cu codul lui, își poate face jeton pentru amprentă.
  if (cerere.actiune === 'jetonNou' && !cuParola && !(adm2 && !cuJeton)) {
    // [v4.5] `cerereParola`: aplicația știe că nu e o respingere a accesului și
    // nu mai scoate toată sesiunea de amprentă din cauza unei singure acțiuni.
    return { status: 401, corp: { ok: false, cerereParola: true, eroare: 'Pentru asta trebuie parola.' } };
  }

  // [2.3] Ce are voie adminul 2
  if (adm2) {
    const a = cerere.actiune;
    if (ADM2_INTERZIS.has(a)) return { status: 403, corp: { ok: false, eroare: 'Doar adminul principal poate face asta.' } };
    const o = adm2.opriri;
    if (o.definitiv && (a === 'blocheaza' || a === 'blocareFel') && cerere.fel === 'definitiv')
      return { status: 403, corp: { ok: false, eroare: 'Blocarea definitivă e oprită pentru tine. Folosește „număr greșit”.' } };
    if (o.sterge && (a === 'stergeUtilizator' || a === 'stergeToateDispozitivele' || a === 'stergeDepouDinBackup' || a === 'convSterge' || a === 'legitScoate'))   // [21.6] + scoaterea celor neverificați
      return { status: 403, corp: { ok: false, eroare: 'Ștergerea datelor e oprită pentru tine.' } };
    if (o.fortat && a === 'versiuneMinima')
      return { status: 403, corp: { ok: false, eroare: 'Actualizarea obligatorie e oprită pentru tine.' } };
    if (ADM2_PROTEJAT.has(a)) {
      let tinta = nrCurat(cerere.nr);
      if (a === 'cerereRezolva') {          // numărul e în cerere, nu în ce trimite panoul
        const id = String(cerere.id || '').replace(/[^a-z0-9]/g, '').slice(0, 20);
        const m = id ? await getJSON(urlBroadcast(env, `mesajeAdmin/${id}.json`)).catch(() => null) : null;
        tinta = m ? nrCurat(m.nr) : null;
      }
      let principal = null;
      try { principal = await getJSON(urlBroadcast(env, 'config/adminPrincipal.json')); } catch (e) {}
      const toti = await _adm2Toti(env).catch(() => ({}));
      if (tinta && (String(principal || '') === tinta || (toti && toti !== 'necunoscut' && toti[tinta] && tinta !== adm2.nr)))
        return { status: 403, corp: { ok: false, eroare: 'Nu poți face asta pe numărul unui admin.' } };
    }
    cerere.de = 'admin 2 · ' + adm2.nr;
    cerere._urcatDe = 'admin 2 · ' + adm2.nr;
    // ultima folosire
    await _fbPut(env, `${ADM2_CALE}/${adm2.nr}/ultima`, Date.now()).catch(() => {});
  }

  // [4.1] contextul pentru „Rezolvate recent”, citit înainte ca acțiunea să șteargă cererea
  const _rezCtx = REZ_ACTIUNI.has(cerere.actiune) ? await _rezContext(env, cerere).catch(() => null) : null;
  const rez = await (async () => { switch (cerere.actiune) {
    case 'rezolvateLista': return { status: 200, corp: { ok: true, lista: await _rezLista(env) } };   // [4.1]
    // [21.8] ❄ zilele de parc de sărbătoare: ce tură și-a trecut fiecare coleg CU MÂNA LUI (zilele puse automat din foaia lunară nu intră:
    // foaia e pe turele obișnuite). Întoarce { z: { zi: [[nr, depoul, „3/25”, schimbul sau 0]] } }, doar pentru tramvaie
    case 'echipajeZile': {
      const zile = [...new Set(Array.isArray(cerere.zile) ? cerere.zile : [])].filter(z => /^\d{4}-\d{2}-\d{2}$/.test(String(z))).slice(0, 31);
      if (!zile.length) return { status: 400, corp: { ok: false, eroare: 'Lipsesc zilele' } };
      let backup; try { backup = await getJSON(urlBroadcast(env, 'backup.json')); } catch (e) { return { status: 503, corp: { ok: false, eroare: 'Nu am putut citi programele. Încearcă din nou.' } }; }
      const chei = zile.map(z => [z, z.split('-').map(Number).join('-')]), z = Object.fromEntries(zile.map(x => [x, []]));
      const tura = v => {
        if (!v || typeof v !== 'object' || v._auto) return '';
        const m = v.t === 'fractie' ? v.fr : v._manual, c = (v.t === 'zl' || v.t === 'we') && v.r ? String(v.r) : (v.t === 'zl' || v.t === 'we' || v.t === 'fractie') && m && m.tur && m.linie ? m.tur + '/' + m.linie : '';
        return /^\d+[a-z]?\/[a-z]?\d+$/i.test(c.replace(/\s+/g, '')) ? c.replace(/\s+/g, '').toUpperCase() : '';
      };
      for (const [nr, b] of Object.entries(backup || {})) {
        const d = (b && b.data) || {}, bun = {};   // aceeași zi în două depouri: rămâne ce a scris ultima dată
        for (const dep of DEPOURI) {
          const s = d['p2026_' + dep]; if (!s || dep === 'autobuze' || dep === 'troleibuze') continue;
          if (typeof s === 'string' && !chei.some(([, k]) => s.includes('"' + k + '"'))) continue;
          const o = _bkZile(s); if (!o) continue;
          for (const [zi, k] of chei) { const v = o[k]; if (!v || typeof v !== 'object' || v.t === 'gol' || v._auto) continue; const la = Number(v._m) || 0; if (!bun[zi] || la > bun[zi].la) bun[zi] = { la, dep, v }; }
        }
        for (const [zi, x] of Object.entries(bun)) { const c = tura(x.v); if (c) z[zi].push([nr, x.dep, c, x.v.s === 1 || x.v.s === 2 ? x.v.s : 0]); }
      }
      return { status: 200, corp: { ok: true, z } };
    }
    case 'gpsZi': return { status: 200, corp: await _gpsZiCiteste(env, String(cerere.zi || '')) };   // [16.73] foaia de parcurs GPS
    case 'rulareStare': return { status: 200, corp: { ok: true, rulare: await getJSON(urlBroadcast(env, 'adminJetoane/_rulare.json')).catch(() => null) } };   // [4.3]
    case 'chatCine': {   // [4.2] cine a scris un mesaj în chat
      const uid = String(cerere.uid || '').replace(/[^A-Za-z0-9]/g, '').slice(0, 64);
      if (!uid) return { status: 400, corp: { ok: false, eroare: 'Lipsește id-ul de chat.' } };
      const u = await getJSON(urlBroadcast(env, `${CHATU}/${uid}.json`)).catch(() => null);
      if (!u) return { status: 200, corp: { ok: true, gasit: false } };
      if (u.neconfirmat || !u.nr) {   // [15.02]
        const nrS = nrCurat(u.nr);
        const ag = nrS ? await getJSON(urlBroadcast(env, `agenda/${nrS}.json`)).catch(() => null) : null;
        return { status: 200, corp: { ok: true, gasit: true, neconfirmat: true, nr: nrS || '', nume: (ag && ag.nume) || '', depot: u.dep || '', la: u.la || 0, v: u.v || '', plat: u.plat || '', inst: u.inst === true ? true : (u.inst === false ? false : null) } };
      }
      const nr = nrCurat(u.nr);
      const [st, cn, ag] = await Promise.all([getJSON(urlBroadcast(env, `stats/${nr}.json`)).catch(() => null),
        getJSON(urlBroadcast(env, `${CHATN}/${nr}.json`)).catch(() => null), getJSON(urlBroadcast(env, `agenda/${nr}.json`)).catch(() => null)]);
      let ultima = 0, v = st && st.versiune || '', plat = st && st.platforma || '';
      for (const d of Object.values((st && st.disp) || {})) if (d && Number(d.ts) > ultima) { ultima = Number(d.ts); v = d.versiune || v; plat = d.platforma || plat; }
      return { status: 200, corp: { ok: true, gasit: true, nr, chat: cn || null, depot: (st && st.depot) || (cn && cn.dep) || '', ultima, ultimaZi: (st && st.ultimaVizita) || '',
        v, plat, nume: (ag && ag.nume) || '' } };
    }
    // ── [2.3] Cine e intrat (rol) — panoul îl întreabă la deschidere ──
    case 'cineSunt': {
      if (adm2) {
        if (Date.now() - Number(adm2.intrat || 0) > 15 * 60000) {
          await _fbPut(env, `${ADM2_CALE}/${adm2.nr}/intrat`, Date.now()).catch(() => {});
          await _adm2Scrie(env, adm2.nr, { actiune: 'intrare' });
        }
        return { status: 200, corp: { ok: true, rol: 'admin2', nr: adm2.nr, opriri: adm2.opriri } };
      }
      const eu = nrCurat(cerere.eu);
      if (eu && (cuParola || cuJeton)) await _fbPut(env, 'config/adminPrincipal', eu).catch(() => {});
      return { status: 200, corp: { ok: true, rol: 'admin' } };
    }

    // ── [2.5] Zile pe alte depouri ──
    case 'depouriStraine': {
      const doarNr = nrCurat(cerere.nr);
      let tot = null;
      try { tot = await getJSON(urlBroadcast(env, 'backup.json')); }
      catch (e) { return { status: 502, corp: { ok: false, eroare: 'Nu am putut citi programele.' } }; }
      const R = await _repNumere(env);
      const P = {};
      for (const [nr, b] of Object.entries(tot || {})) { try { P[nr] = _bkProgram(b, _peFoaie(R, nr)); } catch (e) {} }
      // copiile se caută doar la cei cu mai multe depouri (ceilalți n-au ce șterge)
      for (const [nr, p] of Object.entries(P)) {
        if (Object.keys(p.depouri).length < 2) { p.copii = {}; continue; }
        const copii = {};
        for (const dep of Object.keys(p.depouri)) {
          for (const [alt, q] of Object.entries(P)) { if (alt !== nr && _bkECopieDe(p, dep, q)) { copii[dep] = alt; break; } }
        }
        _bkFinal(p, copii);
      }
      const lista = [];
      for (const [nr, p] of Object.entries(P)) {
        if (doarNr && nr !== doarNr) continue;
        const straine = [];
        for (const [dep, x] of Object.entries(p.depouri)) {
          if (dep === p.lucru) continue;
          straine.push({ dep, zile: x.zile, prima: x.prima, ultima: x.ultima, copieDe: (p.copii || {})[dep] || null, peFoaie: p.peFoaie.includes(dep) });
        }
        if (straine.length) lista.push({ nr, lucru: p.lucru, motiv: p.motiv, straine });
      }
      lista.sort((a, b) => (b.straine.some(x => x.copieDe) - a.straine.some(x => x.copieDe)) || (b.straine.reduce((s, x) => s + x.zile, 0) - a.straine.reduce((s, x) => s + x.zile, 0)));
      return { status: 200, corp: { ok: true, lista } };
    }
    case 'stergeDepouDinBackup': {
      const nr = nrCurat(cerere.nr);
      if (!nr) return { status: 400, corp: { ok: false, eroare: 'Număr de serviciu lipsă' } };
      let b;
      try { b = await getJSON(urlBroadcast(env, `backup/${nr}.json`)); }
      catch (e) { return { status: 502, corp: { ok: false, eroare: 'Nu am putut citi programul lui.' } }; }
      if (!b || !b.data) return { status: 404, corp: { ok: false, eroare: 'N-are program în cloud.' } };
      let p;
      try { p = await _bkAnaliza(env, nr, b, true); }
      catch (e) { return { status: 503, corp: { ok: false, eroare: 'Nu am putut verifica repartizarea și programele colegilor. Încearcă din nou.' } }; }
      const vrea = (Array.isArray(cerere.deps) ? cerere.deps : [cerere.dep]).map(x => String(x || '').toLowerCase()).filter(x => DEPOURI.includes(x));
      const deps = vrea.filter(d => d !== p.lucru && !p.peFoaie.includes(d));
      if (!deps.length) return { status: 400, corp: { ok: false, eroare: vrea.length ? 'Ăsta e depoul unde lucrează (sau e pe repartizarea lui) — nu se șterge.' : 'Alege depoul.' } };
      try { await _copieZilnica(env, nr, b); } catch (e) {}       // ca să se poată readuce din „Copii de siguranță"
      const acum = Date.now();
      let zile = 0;
      b.sterse = Object.assign({}, b.sterse && typeof b.sterse === 'object' ? b.sterse : {});
      for (const dep of deps) {
        zile += (p.depouri[dep] && p.depouri[dep].zile) || 0;
        delete b.data['p2026_' + dep];
        b.sterse[dep] = acum;
      }
      _bkRecalc(b);
      const r = await fetch(urlBroadcast(env, `backup/${nr}.json`), { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(b) });
      if (!r.ok) { const t = await r.text().catch(() => ''); return { status: 502, corp: { ok: false, eroare: `Firebase ${r.status} ${t.slice(0, 120)}` } }; }
      return { status: 200, corp: { ok: true, nr, deps, zile, lucru: p.lucru } };
    }

    // ── [2.3] Administratori (doar adminul principal) ──
    case 'adminiLista': {
      const toti = await _adm2Toti(env);
      if (toti === 'necunoscut') return { status: 502, corp: { ok: false, eroare: 'Nu am putut citi lista.' } };
      let jet = null;
      try { jet = await getJSON(urlBroadcast(env, 'adminJetoane.json')); } catch (e) {}
      const tel = {};
      for (const [id, v] of Object.entries(jet || {})) if (!id.startsWith('_') && v && v.adm2) tel[v.adm2] = (tel[v.adm2] || 0) + 1;
      const lista = Object.entries(toti).map(([nr, a]) => ({ nr, creat: a.creat || 0, codLa: a.codLa || 0, ultima: a.ultima || 0,
        opriri: _adm2Opriri(a.opriri), telefoane: tel[nr] || 0 })).sort((x, y) => x.creat - y.creat);
      return { status: 200, corp: { ok: true, lista } };
    }
    case 'adminNou': case 'adminCodNou': {
      const nr = nrCurat(cerere.nr);
      if (!nr) return { status: 400, corp: { ok: false, eroare: 'Scrie numărul de serviciu.' } };
      const vechi = await _adm2Citeste(env, nr);
      if (vechi === 'necunoscut') return { status: 502, corp: { ok: false, eroare: 'Nu am putut verifica. Încearcă din nou.' } };
      if (cerere.actiune === 'adminNou' && vechi) return { status: 409, corp: { ok: false, eroare: `${nr} e deja admin. Dacă a pierdut codul, apasă „Cod nou”.` } };
      if (cerere.actiune === 'adminCodNou' && !vechi) return { status: 404, corp: { ok: false, eroare: `${nr} nu mai e admin.` } };
      const eu = nrCurat(cerere.eu);
      if (eu && eu === nr) return { status: 400, corp: { ok: false, eroare: 'Ăsta e numărul tău.' } };
      if (eu) await _fbPut(env, 'config/adminPrincipal', eu).catch(() => {});
      const cod = _adm2CodNou();
      const a = vechi ? { hash: vechi.hash, gen: vechi.gen, creat: vechi.creat, ultima: vechi.ultima || 0, opriri: vechi.opriri } :
        { creat: Date.now(), ultima: 0, gen: 0, opriri: _adm2Opriri() };
      a.hash = await hashJeton('adm2:' + cod);
      a.gen = Number(a.gen || 0) + 1;
      a.codLa = Date.now();
      const r = await fetch(urlBroadcast(env, `${ADM2_CALE}/${nr}.json`), { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(a) });
      if (!r.ok) { const d = await r.text().catch(() => ''); return { status: 502, corp: { ok: false, eroare: `Firebase ${r.status} ${d.slice(0, 120)}` } }; }
      if (vechi) await _adm2StergeJetoane(env, nr);
      // Codul în clar se întoarce O SINGURĂ DATĂ.
      return { status: 200, corp: { ok: true, nr, cod: _adm2Afisat(cod) } };
    }
    case 'adminTaie': {
      const nr = nrCurat(cerere.nr);
      if (!nr) return { status: 400, corp: { ok: false, eroare: 'Număr lipsă' } };
      await _fbPut(env, `${ADM2_CALE}/${nr}`, null);
      const n = await _adm2StergeJetoane(env, nr);
      await _fbPut(env, `config/adminNotif/${nr}`, null).catch(() => {});
      await _adm2Scrie(env, nr, { actiune: 'scos' });
      return { status: 200, corp: { ok: true, nr, telefoane: n } };
    }
    case 'adminOpriri': {
      const nr = nrCurat(cerere.nr);
      const a = nr ? await _adm2Citeste(env, nr) : null;
      if (!a || a === 'necunoscut') return { status: 404, corp: { ok: false, eroare: 'Nu mai e admin.' } };
      const o = _adm2Opriri(cerere.opriri);
      await _fbPut(env, `${ADM2_CALE}/${nr}/opriri`, o);
      return { status: 200, corp: { ok: true, nr, opriri: o } };
    }
    case 'adminJurnal': {
      const nr = nrCurat(cerere.nr);
      if (!nr) return { status: 400, corp: { ok: false, eroare: 'Număr lipsă' } };
      let d = null;
      try { d = await getJSON(urlBroadcast(env, `${ADM2_JURNAL}/${nr}.json`)); } catch (e) {}
      const lista = Object.values(d || {}).filter(x => x && x.la).sort((a, b) => b.la - a.la).slice(0, 200);
      return { status: 200, corp: { ok: true, nr, lista } };
    }

    // ── Jeton nou pentru telefonul ăsta (cere parola) ──
    case 'jetonNou': {
      const jeton = [...crypto.getRandomValues(new Uint8Array(32))]
        .map(b => b.toString(16).padStart(2, '0')).join('');
      const hash = await hashJeton(jeton);
      const r = await fetch(urlBroadcast(env, `adminJetoane/${idJeton(jeton)}.json`), {
        method: 'PUT', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          hash, creat: Date.now(), ultima: Date.now(),
          nume: String(cerere.nume || 'telefon').slice(0, 40),
          ...(adm2 ? { adm2: adm2.nr, gen: Number(adm2.gen || 1) } : {})
        })
      });
      if (!r.ok) {
        const d = await r.text().catch(() => '');
        return { status: 502, corp: { ok: false, eroare: `Firebase ${r.status} ${d.slice(0, 120)}` } };
      }
      // Jetonul în clar se întoarce O SINGURĂ DATĂ, acum; nu se mai poate citi.
      return { status: 200, corp: { ok: true, jeton, id: idJeton(jeton), rol: adm2 ? 'admin2' : 'admin', nr: adm2 ? adm2.nr : undefined } };
    }

    // ── Ce telefoane pot intra fără parolă ──
    case 'jetoane': {
      const r = await fetch(urlBroadcast(env, 'adminJetoane.json'), { headers: { 'Cache-Control': 'no-cache' } });
      const d = r.ok ? (await r.json().catch(() => null)) : null;
      const lista = Object.entries(d || {})
        .filter(([id, v]) => !id.startsWith('_') && (adm2 ? String((v && v.adm2) || '') === adm2.nr : true))
        .map(([id, v]) => ({
        id, nume: (v && v.nume) || 'telefon', adm2: (v && v.adm2) || '',
        creat: (v && v.creat) || 0, ultima: (v && v.ultima) || 0
      })).sort((a, b) => b.ultima - a.ultima);
      return { status: 200, corp: { ok: true, lista } };
    }

    // ── Anulează accesul unui telefon ──
    case 'jetonSterge': {
      const id = String(cerere.id || '').slice(0, 16);
      if (!id || !/^[0-9a-f]{16}$/.test(id)) return { status: 400, corp: { ok: false, eroare: 'Lipsește id-ul' } };
      if (adm2) {
        let v = null;
        try { v = await getJSON(urlBroadcast(env, `adminJetoane/${id}.json`)); } catch (e) {}
        if (!v || String(v.adm2 || '') !== adm2.nr) return { status: 403, corp: { ok: false, eroare: 'Poți scoate doar telefoanele tale.' } };
      }
      const r = await fetch(urlBroadcast(env, `adminJetoane/${id}.json`), { method: 'DELETE' });
      if (!r.ok) {
        const d = await r.text().catch(() => '');
        return { status: 502, corp: { ok: false, eroare: `Firebase ${r.status} ${d.slice(0, 120)}` } };
      }
      return { status: 200, corp: { ok: true, id } };
    }

    case 'verifica':
      return { status: 200, corp: adm2 ? { ok: true, rol: 'admin2', nr: adm2.nr } : { ok: true } };

    // ── [v11.13] Responsabili de repartizare ──
    case 'repartitorNou': {
      const nr = nrCurat(cerere.nr);
      if (!nr) return { status: 400, corp: { ok: false, eroare: 'Scrie numărul de serviciu.' } };
      const depouri = (Array.isArray(cerere.depouri) ? cerere.depouri : []).map(x => String(x).toLowerCase()).filter(x => DEPOURI.includes(x));
      if (!depouri.length) return { status: 400, corp: { ok: false, eroare: 'Alege cel puțin un depou.' } };
      const b = crypto.getRandomValues(new Uint8Array(8));
      const cod = [...b].map(x => REP_ALFABET[x % REP_ALFABET.length]).join('');
      const id = await idRep(cod);
      const r = await fetch(urlBroadcast(env, `repartitori/${id}.json`), {
        method: 'PUT', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ hash: await hashJeton('rep:' + cod), nr, nume: String(cerere.nume || '').slice(0, 40),
          depouri, creat: Date.now(), ultima: 0, autobaze: depouri.includes('autobuze') ? _autobaze(cerere.autobaze) : [],
          drepturi: { rep: !(cerere.drepturi && cerere.drepturi.rep === false), ind: !!(cerere.drepturi && cerere.drepturi.ind) } })
      });
      if (!r.ok) { const d = await r.text().catch(() => ''); return { status: 502, corp: { ok: false, eroare: `Firebase ${r.status} ${d.slice(0, 120)}` } }; }
      // Codul în clar se întoarce O SINGURĂ DATĂ.
      return { status: 200, corp: { ok: true, id, cod: cod.slice(0, 4) + '-' + cod.slice(4), nr, depouri } };
    }
    case 'indicatoriPropune': case 'indicatoriLista': case 'indicatoriAproba':
    case 'indicatoriRespinge': case 'indicatoriAnuleaza': case 'indicatoriAscunde':
    case 'indicatoriSfarsit': case 'indicatoriDefinitiv':
      return await indicatoriActiune(env, cerere, { admin: true });
    case 'parcPune': return await parcPune(env, cerere);   // [19.4]
    // [v11.34] Cod nou pentru același responsabil (a pierdut codul, telefon nou).
    // Codul vechi nu mai merge; drepturile, depourile și istoricul rămân.
    // ── [1.0] Foile urcate pe luni (și numerele de pe foaie, pentru acoperire) ──
    case 'repStare': {
      const luni = (Array.isArray(cerere.luni) ? cerere.luni : []).filter(l => /^\d{4}-\d{2}$/.test(l)).slice(0, 3);
      const cuNumere = /^\d{4}-\d{2}$/.test(cerere.cuNumere || '') ? cerere.cuNumere : '';
      const out = {};
      for (const dep of DEPOURI) {
        out[dep] = {};
        for (const l of luni) out[dep][l] = await _repStareLuna(env, dep, l, l === cuNumere);
      }
      let amintit = null;
      try { amintit = await getJSON(urlBroadcast(env, 'config/repAmintit.json')); } catch (e) {}
      let oprit = null;
      try { oprit = await getJSON(urlBroadcast(env, 'config/repAmintireOprita.json')); } catch (e) {}
      return { status: 200, corp: { ok: true, stare: out, amintit: amintit || {}, amintireOprita: !!oprit } };
    }
    case 'repAminteste': {
      const luna = /^\d{4}-\d{2}$/.test(cerere.luna || '') ? cerere.luna : null;
      if (!luna) return { status: 400, corp: { ok: false, eroare: 'Luna lipsește' } };
      const dep = (Array.isArray(cerere.depouri) ? cerere.depouri : []).map(String).filter(d => DEPOURI.includes(d));
      const bazeLipsa = Array.isArray(cerere.bazeLipsa) ? _autobaze(cerere.bazeLipsa) : undefined;
      const r = await _repAminteste(env, dep, luna, bazeLipsa);
      return { status: 200, corp: { ok: true, ...r } };
    }
    case 'repAmintireOprita': {
      await fetch(urlBroadcast(env, 'config/repAmintireOprita.json'), { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(cerere.oprita ? true : null) });
      return { status: 200, corp: { ok: true } };
    }
    // ── [1.0] Câți au citit fiecare anunț ──
    case 'anunturiCitite': {
      const u = urlBroadcast(env, 'anuntCitit.json');
      let d = null;
      try { d = await getJSON(u); } catch (e) {}
      const out = {};
      for (const [id, v] of Object.entries(d || {})) out[id] = v && typeof v === 'object' ? Object.keys(v) : [];
      return { status: 200, corp: { ok: true, citite: out } };
    }
    // ── [1.0] Actualizare forțată ──
    case 'versiuneMinima': {
      const min = cerere.min === null || cerere.min === '' ? null : String(cerere.min).trim();
      if (min !== null && !/^\d{1,3}\.\d{1,3}$/.test(min)) return { status: 400, corp: { ok: false, eroare: 'Scrie versiunea ca 1.0' } };
      await fetch(urlBroadcast(env, 'config/versiuneMinima.json'), { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(min) });
      return { status: 200, corp: { ok: true, min } };
    }
    // ── [12.7] Radio: posturile găsite nefuncționale la verificarea din panou (ascunse tuturor) ──
    case 'radioStricate': {
      const l = (Array.isArray(cerere.lista) ? cerere.lista : []).map(x => String(x || '').slice(0, 300)).filter(x => /^https:\/\//.test(x)).slice(0, 600);
      await _fbPut(env, 'config/radioStricate', { la: Date.now(), l });
      return { status: 200, corp: { ok: true, n: l.length } };
    }
    // ── [1.2] Banda de avertizare ──
    case 'stireAscunde': {   // [16.2] o știre fără legătură: o ascunde la toți
      const id = String(cerere.id || '').replace(/[^a-z0-9]/g, '').slice(0, 20);
      if (!id) return { status: 400, corp: { ok: false, eroare: 'Lipsește id-ul' } };
      await _fbPut(env, `stiriAscunse/${id}`, Date.now());
      return { status: 200, corp: { ok: true } };
    }
    case 'bandaSeteaza': {
      const b = cerere.banda;
      if (!b) { await _fbPut(env, 'config/banda', null); return { status: 200, corp: { ok: true, banda: null } }; }
      const v = { text: _txt(b.text, 200), tip: ['ore', 'mesaj'].includes(b.tip) ? b.tip : 'text', culoare: ['galben', 'rosu', 'albastru', 'tricolor'].includes(b.culoare) ? b.culoare : 'galben', miscare: ['plimba', 'fix', 'palpaie'].includes(b.miscare) ? b.miscare : 'plimba',   /* [15.52] */
        tinta: (Array.isArray(b.tinta) ? b.tinta : ['all']).map(String).filter(d => d === 'all' || DEPOURI.includes(d)).slice(0, 12), la: Date.now() };
      if (!v.text) return { status: 400, corp: { ok: false, eroare: 'Scrie textul benzii.' } };
      if (!v.tinta.length) v.tinta = ['all'];
      await _fbPut(env, 'config/banda', v);
      return { status: 200, corp: { ok: true, banda: v } };
    }
    // ── [1.2] Ore greșite semnalate de colegi ──
    case 'raportOreLista': {
      const d = await getJSON(urlBroadcast(env, 'raportOre.json')).catch(() => null) || {};
      return { status: 200, corp: { ok: true, lista: Object.entries(d).map(([id, x]) => Object.assign({ id }, x)).sort((a, b) => b.la - a.la) } };
    }
    case 'raportOrePoza': {
      const id = String(cerere.id || '').replace(/[^a-z0-9]/g, '').slice(0, 20);
      const p = id ? await getJSON(urlBroadcast(env, `raportOrePoza/${id}.json`)).catch(() => null) : null;
      return { status: 200, corp: { ok: true, poza: p || null } };
    }
    case 'raportOreInchide': {
      const ids = (Array.isArray(cerere.ids) ? cerere.ids : []).map(x => String(x).replace(/[^a-z0-9]/g, '').slice(0, 20)).filter(Boolean).slice(0, 50);
      const d = await getJSON(urlBroadcast(env, 'raportOre.json')).catch(() => null) || {};
      const anunt = new Map();
      for (const id of ids) {
        const x = d[id];
        if (x && cerere.corectat) anunt.set(x.nr, x);
        await _fbPut(env, `raportOre/${id}`, null).catch(() => {});
        await _fbPut(env, `raportOrePoza/${id}`, null).catch(() => {});
      }
      let trimise = 0;
      for (const [nr, x] of anunt) trimise += await _pushLa(env, nr, '✓ Ora a fost corectată', `L${x.linie} T${x.tur}${x.sch ? ' sch ' + x.sch : ''} — mulțumim că ai anunțat!`, 'raport-ore');
      return { status: 200, corp: { ok: true, trimise } };
    }
    // ── [15.38] Foile urcate (PDF / JSON), păstrate ca să le poți deschide din nou ──
    case 'repFisierSalveaza': {
      const luna = /^\d{4}-\d{2}$/.test(cerere.luna || '') ? cerere.luna : '';
      const depou = String(cerere.depou || '').trim().toLowerCase();
      if (!luna || !DEPOURI.includes(depou)) return { status: 400, corp: { ok: false, eroare: 'Trebuie luna și depoul.' } };
      if (typeof cerere.date !== 'string' || cerere.date.length < 20) return { status: 400, corp: { ok: false, eroare: 'Fișier gol.' } };
      if (cerere.date.length > TRIMITE_MAX_FISIER) return { status: 413, corp: { ok: false, eroare: 'Fișierul e prea mare ca să-l păstrez (cel mult 7 MB).' } };
      const tip = /^(application\/pdf|application\/json)$/.test(cerere.tip) ? cerere.tip : 'application/octet-stream';
      const nume = _txt(cerere.nume, 100) || (tip === 'application/pdf' ? 'foaie.pdf' : 'foaie.json');
      const marime = Math.round(cerere.date.length * 0.75);
      const baze = (cerere.baze && typeof cerere.baze === 'object') ? Object.keys(cerere.baze).filter(k => BAZA_RE.test(k)).slice(0, 12) : [];
      // același fișier urcat de două ori: îl păstrez o singură dată (cu data nouă)
      const tot = await getJSON(urlBroadcast(env, `${INC_CALE}.json`)).catch(() => null) || {};
      const vechi = Object.entries(tot).find(([, x]) => x && x.nume === nume && x.marime === marime && x.depou === depou && x.luna === luna);
      const id = vechi ? vechi[0] : _id12();
      const meta = { la: Date.now(), nume, tip, marime, luna, depou, oameni: Math.max(0, Math.min(9999, Number(cerere.oameni) || 0)), de: String(cerere._urcatDe || 'admin').slice(0, 40) };
      if (baze.length) meta.baze = baze;
      if (/^\d{4}-\d{2}-\d{2}$/.test(cerere.zi || '')) meta.zi = cerere.zi;
      try {
        if (!vechi) await _fbPut(env, `${INC_FIS}/${id}`, cerere.date);
        await _fbPut(env, `${INC_CALE}/${id}`, meta);
      } catch (e) { return { status: 502, corp: { ok: false, eroare: 'Nu s-a putut păstra fișierul. (' + e.message + ')' } }; }
      return { status: 200, corp: { ok: true, id, acelasi: !!vechi } };
    }
    case 'repIncarcateLista': {
      const d = await getJSON(urlBroadcast(env, `${INC_CALE}.json`)).catch(() => null) || {};
      return { status: 200, corp: { ok: true, pastrare: PASTRARE_ZILE, lista: Object.entries(d).filter(([, x]) => x).map(([id, x]) => Object.assign({ id }, x)).sort((a, b) => b.la - a.la) } };
    }
    case 'repIncarcatFisier': {
      const id = String(cerere.id || '').replace(/[^a-z0-9]/g, '').slice(0, 20);
      const date = id ? await getJSON(urlBroadcast(env, `${INC_FIS}/${id}.json`)).catch(() => null) : null;
      if (!date) return { status: 404, corp: { ok: false, eroare: 'Fișierul nu mai există (a expirat sau a fost șters).' } };
      return { status: 200, corp: { ok: true, date } };
    }
    case 'repIncarcatSterge': {
      const id = String(cerere.id || '').replace(/[^a-z0-9]/g, '').slice(0, 20);
      if (!id) return { status: 400, corp: { ok: false, eroare: 'Lipsește id-ul' } };
      await _fbPatch(env, '', { [`${INC_CALE}/${id}`]: null, [`${INC_FIS}/${id}`]: null });
      return { status: 200, corp: { ok: true } };
    }
    // ── [1.2] Foi și poze trimise de colegi ──
    case 'trimiteriLista': {
      const d = await getJSON(urlBroadcast(env, 'trimiteri.json')).catch(() => null) || {};
      // [15.38] care mai au fișierele pe server (cele descărcate înainte de 15.38 nu le mai au)
      const uf = urlBroadcast(env, 'trimiteriFisiere.json');
      const are = await getJSON(uf + (uf.includes('?') ? '&' : '?') + 'shallow=true').catch(() => null) || {};
      return { status: 200, corp: { ok: true, pastrare: PASTRARE_ZILE, lista: Object.entries(d).filter(([id, x]) => x && !x.incomplet).map(([id, x]) => { const o = Object.assign({ id, areFisiere: !!are[id] }, x); delete o.tok; return o; }).sort((a, b) => b.la - a.la) } };
    }
    case 'trimiteFisier': {
      const id = String(cerere.id || '').replace(/[^a-z0-9]/g, '').slice(0, 20), k = Number(cerere.k) || 0;
      const date = id ? await getJSON(urlBroadcast(env, `trimiteriFisiere/${id}/${k}.json`)).catch(() => null) : null;
      if (!date) return { status: 404, corp: { ok: false, eroare: 'Fișierul nu mai există (a fost descărcat sau a expirat).' } };
      return { status: 200, corp: { ok: true, date } };
    }
    case 'trimiteDescarcat': {
      const id = String(cerere.id || '').replace(/[^a-z0-9]/g, '').slice(0, 20);
      if (!id) return { status: 400, corp: { ok: false, eroare: 'Lipsește id-ul' } };
      // [15.38] fișierele rămân pe server (se șterg singure după PASTRARE_ZILE sau cu „🗑”)
      await _fbPut(env, `trimiteri/${id}/descarcat`, Date.now()).catch(() => {});
      return { status: 200, corp: { ok: true } };
    }
    case 'trimiteSterge': {   // [15.38] ștergere de mână, din „Primite”
      const ids = (Array.isArray(cerere.ids) ? cerere.ids : [cerere.id]).map(x => String(x || '').replace(/[^a-z0-9]/g, '').slice(0, 20)).filter(Boolean).slice(0, 50);
      if (!ids.length) return { status: 400, corp: { ok: false, eroare: 'Lipsește id-ul' } };
      const sterg = {}; for (const id of ids) { sterg[`trimiteriFisiere/${id}`] = null; sterg[`trimiteri/${id}`] = null; }
      await _fbPatch(env, '', sterg);
      return { status: 200, corp: { ok: true, sterse: ids.length } };
    }
    case 'trimiteGata': {
      const ids = (Array.isArray(cerere.ids) ? cerere.ids : []).map(x => String(x).replace(/[^a-z0-9]/g, '').slice(0, 20)).filter(Boolean).slice(0, 50);
      const d = await getJSON(urlBroadcast(env, 'trimiteri.json')).catch(() => null) || {};
      const anunt = new Map();
      for (const id of ids) {
        const x = d[id]; if (x && cerere.anunta !== false) anunt.set(x.nr, x);
        // [15.38] nu se mai șterge: trece în „Primite — păstrate”
        if (x) await _fbPut(env, `trimiteri/${id}/gata`, Date.now()).catch(() => {});
      }
      let trimise = 0;
      for (const [nr, x] of anunt) trimise += await _pushLa(env, nr, x.tip === 'ind' ? '✓ Indicatorii au fost actualizați' : '✓ Foaia a fost urcată',
        `${x.bazaNume || x.baza}${x.luna ? ' · ' + x.luna : ''} — mulțumim că ai trimis-o!`, 'trimiteri');
      return { status: 200, corp: { ok: true, trimise } };
    }
    // ── [1.2] Colegi noi: primul telefon înregistrat pe număr în ultimele N zile ──
    case 'colegiNoi': {
      const zile = Math.min(60, Math.max(1, Number(cerere.zile) || 7)), prag = Date.now() - zile * 864e5;
      const pr = await getJSON(urlBroadcast(env, 'proprietar.json')).catch(() => null) || {};
      const out = [];
      for (const [nr, v] of Object.entries(pr)) {
        const { disp } = _normalizeaza(v);
        const la = Math.min(...Object.values(disp || {}).map(x => Number(x && x.la) || Infinity));
        if (isFinite(la) && la >= prag) out.push({ nr, la });
      }
      out.sort((a, b) => b.la - a.la);
      return { status: 200, corp: { ok: true, lista: out } };
    }
    // ── [1.6] Erori raportate de telefoane ──
    case 'eroriLista': {
      const d = await getJSON(urlBroadcast(env, 'erori.json')).catch(() => null) || {};
      const prag = Date.now() - 30 * 864e5;
      return { status: 200, corp: { ok: true, lista: Object.entries(d).filter(([k, x]) => x && x.ultima > prag).map(([id, x]) => Object.assign({ id }, x, { normal: !!x.normal || ERORI_NORMALE.test(String(x.msg || '')) })).sort((a, b) => b.ultima - a.ultima) } };   // [4.1] lista „normale” se aplică și erorilor vechi
    }
    case 'eroareRezolvata': {
      const ids = (Array.isArray(cerere.ids) ? cerere.ids : [cerere.id]).map(x => String(x || '').replace(/[^a-z0-9]/g, '').slice(0, 20)).filter(Boolean).slice(0, 100);
      for (const id of ids) await _fbPut(env, `erori/${id}`, null).catch(() => {});
      return { status: 200, corp: { ok: true } };
    }
    // ── [1.6] Mesaje de la colegi („Scrie-i adminului”) ──
    case 'mesajeAdminLista': {
      const d = await getJSON(urlBroadcast(env, 'mesajeAdmin.json')).catch(() => null) || {};
      const lista = Object.entries(d).map(([id, x]) => Object.assign({ id }, x)).sort((a, b) => b.la - a.la);
      await Promise.all(lista.filter(x => x.ast && x.d).map(async x => { x.fir = await _astcFir(env, nrCurat(x.nr), x.d).catch(() => []); }));   // [16.56]
      return { status: 200, corp: { ok: true, lista } };
    }
    // ── [2.0] Rezolvarea dintr-o apăsare a unei cereri „număr ocupat” / „blocat” ──
    case 'cerereRezolva': {
      const id = String(cerere.id || '').replace(/[^a-z0-9]/g, '').slice(0, 20);
      const m = id ? await getJSON(urlBroadcast(env, `mesajeAdmin/${id}.json`)).catch(() => null) : null;
      if (!m || !m.cerere) return { status: 404, corp: { ok: false, eroare: 'Cererea nu mai există.' } };
      const nr = nrCurat(m.nr), dev = String(m.dev || ''), acum = Date.now();
      if (cerere.fa === 'muta' || cerere.fa === 'adauga') {
        let _pr; try { _pr = await getJSON(urlBroadcast(env, `proprietar/${nr}.json`)); } catch (e) { return { status: 503, corp: { ok: false, eroare: 'Nu am putut citi telefonele numărului. Încearcă din nou.' } }; }
        const { locuri, disp } = _normalizeaza(_pr);
        if (cerere.fa === 'muta') { const sc = {}; for (const k of Object.keys(disp)) if (k !== dev) sc[k] = acum; await _marcajeScrie(env, `scosi/${nr}`, sc); }   // [15.04]
        await _fbPut(env, `scosi/${nr}/${dev}`, null).catch(() => {});
        const dNou = { la: acum, ultima: acum, ...(m.plat ? { plat: _txt(m.plat, 20) } : {}), ...(m.ampT ? { amp: _txt(m.ampT, 40) } : {}), ...(typeof m.instT === 'boolean' ? { inst: m.instT } : {}) };   // [16.22]
        const nou = cerere.fa === 'muta'
          ? { locuri: 1, disp: { [dev]: dNou } }
          : { locuri: Math.min(5, Math.max(locuri, Object.keys(disp).length + 1)), disp: Object.assign({}, disp, { [dev]: dNou }) };
        await _fbPut(env, `proprietar/${nr}`, nou);
        await _istTelNoteaza(env, nr, { fa: cerere.fa, plat: _txt(m.plat, 20), cine: adm2 ? String(adm2.nr) : 'admin' });   // [15.11]
      } else if (cerere.fa === 'deblocheaza') {
        await _fbPut(env, `blocati/${nr}`, null);
        try { const bt = await _dispBlocat(env, dev); if (bt && bt.nr) await _fbPut(env, `blocati/${nrCurat(bt.nr)}`, null); } catch (e) {}   // [2.9]
      } else return { status: 400, corp: { ok: false, eroare: 'Acțiune necunoscută' } };
      await _fbPut(env, `mesajeAdmin/${id}`, null).catch(() => {});
      return { status: 200, corp: { ok: true, nr } };
    }
    // ── [15.04] Numere „în așteptare” (nu sunt pe foaie / alt schimb) ──
    case 'asteptareLista': {
      const d = await getJSON(urlBroadcast(env, `${AST}.json`)).catch(() => undefined);
      if (d === undefined) return { status: 503, corp: { ok: false, eroare: 'Nu am putut citi lista.' } };
      const lista = [], luna = acumRo().data.slice(0, 7);
      // [15.09] ca la verificarea numărului: întâi luna asta, apoi luna trecută și cea viitoare
      // (autobaza lui poate să nu fi urcat încă foaia lunii noi)
      const luniCaut = [luna, ..._luniVerif().filter(l => l !== luna)];
      for (const [nr, dv] of Object.entries(d || {})) for (const [dev, a] of Object.entries(dv || {})) {
        if (!a || a.respins) continue;
        lista.push({ nr, dev: dev.slice(0, 64), la: a.la || 0, vazut: a.vazut || 0, motiv: a.motiv || '', dep: a.dep || '', baza: a.baza || '', sch: a.sch || 0, plat: a.plat || '', inst: !!a.inst, v: a.v || '', schFoaie: a.schFoaie || '' });
      }
      lista.sort((x, y) => y.la - x.la);
      // pe ce alt depou e numărul (luna asta), pentru primele 15
      await Promise.all(lista.slice(0, 15).map(async x => {
        x.peFoi = [];
        for (const l of luniCaut) {
          const g = await Promise.all(DEPOURI.map(dp => getJSON(urlBroadcast(env, `repartizare/${dp}/${l}/lunara/${x.nr}.json`)).then(v => v ? dp : null).catch(() => null)));
          x.peFoi = g.filter(Boolean);
          if (x.peFoi.length) { if (l !== luna) x.peFoiLuna = l; break; }
        }
        const pr = await getJSON(urlBroadcast(env, `proprietar/${x.nr}.json`)).catch(() => null);
        x.tinut = Object.keys(_normalizeaza(pr).disp).length;
        if (_normalizeaza(pr).disp[x.dev]) { x.ramas = 1; await _fbPut(env, `${AST}/${x.nr}/${x.dev}`, null).catch(() => {}); }   // [15.24] deja înregistrat: nu mai așteaptă
      }));
      const _l = lista.filter(x => !x.ramas);   // [15.24]
      return { status: 200, corp: { ok: true, lista: _l.slice(0, 60), total: _l.length } };
    }
    case 'asteptareRezolva': {
      const nr = nrCurat(cerere.nr), dev = String(cerere.dev || '').replace(/[^a-zA-Z0-9-]/g, '').slice(0, 64);
      const a = nr && dev ? await getJSON(urlBroadcast(env, `${AST}/${nr}/${dev}.json`)).catch(() => null) : null;
      if (!a) return { status: 404, corp: { ok: false, eroare: 'Nu mai e în așteptare.' } };
      const acum = Date.now();
      if (cerere.fa === 'aproba' || cerere.fa === 'muta') {
        // [15.08] „Mută-l la …”: aprobat + telefonul trece singur pe depoul / autobaza de pe foaie
        let mDep = '', mBaza = '';
        if (cerere.fa === 'muta') {
          mDep = String(cerere.dep || '').toLowerCase();
          mBaza = BAZA_RE.test(String(cerere.baza || '')) ? String(cerere.baza) : '';
          if (!DEPOURI.includes(mDep)) return { status: 400, corp: { ok: false, eroare: 'Depou necunoscut.' } };
        }
        let _pr; try { _pr = await getJSON(urlBroadcast(env, `proprietar/${nr}.json`)); } catch (e) { return { status: 503, corp: { ok: false, eroare: 'Nu am putut citi telefoanele numărului. Încearcă din nou.' } }; }
        const { locuri, disp } = _normalizeaza(_pr);
        if (mDep) await _fbPut(env, `mutaDep/${nr}/${dev}`, { dep: mDep, ...(mBaza ? { baza: mBaza } : {}), la: acum });
        disp[dev] = { la: acum, ultima: acum, ...(a.plat ? { plat: a.plat } : {}), inst: !!a.inst };
        await _fbPut(env, `proprietar/${nr}`, { locuri: Math.min(5, Math.max(locuri, Object.keys(disp).length)), disp });
        await _fbPut(env, `${NRA}/${nr}`, { la: acum, de: adm2 ? String(adm2.nr) : 'admin' });
        await _fbPut(env, `${AST}/${nr}/${dev}`, null);
        await _astcMuta(env, nr, dev).catch(() => {});   // [16.56] discuția trece în conversația numărului
      } else if (cerere.fa === 'respinge') {
        await _fbPut(env, `${AST}/${nr}/${dev}/respins`, acum);
        await _fbPut(env, `${ASTC}/${nr}/${dev}`, null).catch(() => {});   // [16.56] nu e el: discuția nu ajunge la proprietar
      } else return { status: 400, corp: { ok: false, eroare: 'Acțiune necunoscută' } };
      return { status: 200, corp: { ok: true, nr } };
    }
    // [16.45] ⛔ telefoanele respinse pe un număr (în fișă) și „↺ Anulează respingerea”
    case 'respinseLista': {
      const nr = nrCurat(cerere.nr); if (!nr) return { status: 400, corp: { ok: false, eroare: 'Lipsește numărul.' } };
      const toate = await getJSON(urlBroadcast(env, `${AST}/${nr}.json`)).catch(() => null) || {};
      const lista = [];
      for (const [dev, x] of Object.entries(toate).slice(0, 20)) {
        if (!x || !x.respins) continue;
        const bl = await _dispBlocat(env, dev).catch(() => null);
        lista.push({ dev, la: Number(x.respins) || Number(x.la) || 0, plat: String(x.plat || ''), motiv: String(x.motiv || ''), nrBlocat: String(x.nrBlocat || ''), blocat: !!bl });
      }
      return { status: 200, corp: { ok: true, nr, lista: lista.sort((a, b) => b.la - a.la) } };
    }
    // [16.46] toate telefoanele respinse, pe toate numerele (Colegi → Unelte)
    case 'respinseToate': {
      const toate = await getJSON(urlBroadcast(env, `${AST}.json`)).catch(() => null) || {};
      const lista = [];
      for (const [nr, devs] of Object.entries(toate)) {
        if (!devs || typeof devs !== 'object') continue;
        for (const [dev, x] of Object.entries(devs)) if (x && x.respins) lista.push({ nr, dev, la: Number(x.respins) || Number(x.la) || 0, plat: String(x.plat || ''), motiv: String(x.motiv || ''), nrBlocat: String(x.nrBlocat || '') });
      }
      lista.sort((a, b) => b.la - a.la);
      const L = lista.slice(0, 150);
      await Promise.all(L.map(async x => { x.blocat = !!(await _dispBlocat(env, x.dev).catch(() => null)); }));
      return { status: 200, corp: { ok: true, lista: L, total: lista.length } };
    }
    case 'respingereAnuleaza': {
      const nr = nrCurat(cerere.nr), dev = String(cerere.dev || '').replace(/[^a-zA-Z0-9-]/g, '').slice(0, 64);
      const a = nr && dev ? await getJSON(urlBroadcast(env, `${AST}/${nr}/${dev}.json`)).catch(() => null) : null;
      if (!a || !a.respins) return { status: 404, corp: { ok: false, eroare: 'Telefonul nu mai e respins pe numărul ăsta.' } };
      // telefonul nu intră pe număr: doar poate încerca din nou (legitimația sau aprobarea adminului)
      await _fbPut(env, `${AST}/${nr}/${dev}`, null);
      await _istTelNoteaza(env, nr, { fa: 'respinsAnulat', plat: String(a.plat || '').slice(0, 20), cine: String(cerere.de || (adm2 ? adm2.nr : 'admin')).slice(0, 40) });
      return { status: 200, corp: { ok: true, nr } };
    }
    // ── [15.07] cine schimbă numere ──
    case 'alerteNrLista': {
      const lista = await alerteNrLista(env);
      if (!lista) return { status: 503, corp: { ok: false, eroare: 'Nu am putut citi avertismentele.' } };
      return { status: 200, corp: { ok: true, lista, seamana: lista.seamana || [] } };   // [16.57]
    }
    case 'mutaColeg': {   // [15.15] adminul mută un coleg (deja aprobat) pe depoul / autobaza de pe foaie
      const nr = nrCurat(cerere.nr), dep = String(cerere.dep || '').toLowerCase();
      const baza = BAZA_RE.test(String(cerere.baza || '')) ? String(cerere.baza) : '';
      if (!nr || !DEPOURI.includes(dep)) return { status: 400, corp: { ok: false, eroare: 'Număr sau depou greșit.' } };
      const id = Date.now().toString(36) + Math.random().toString(36).slice(2, 6);
      await _fbPut(env, `mutaNr/${nr}`, { dep, ...(baza ? { baza } : {}), la: Date.now(), id, de: adm2 ? String(adm2.nr) : 'admin' });
      return { status: 200, corp: { ok: true, nr, id } };
    }
    case 'istUita': {   // [15.22] „a fost o greșeală”: telefonul a încercat din greșeală numărul altcuiva
      const a = nrCurat(cerere.a), b = nrCurat(cerere.b);
      if (!a || !b || a === b) return { status: 400, corp: { ok: false, eroare: 'Lipsesc numerele.' } };
      const [ia, ib] = await Promise.all([getJSON(urlBroadcast(env, `istNr/${a}.json`)).catch(() => null), getJSON(urlBroadcast(env, `istNr/${b}.json`)).catch(() => null)]);
      const comune = Object.keys(ia || {}).filter(k => (ib || {})[k] && /^[a-zA-Z0-9_-]{4,40}$/.test(k));
      const sterse = [];
      for (const k of comune) {
        const cale = k[0] === 'd' ? `istDev/${k.slice(1)}` : `istAmp/${k}`;
        const g = await getJSON(urlBroadcast(env, cale + '.json')).catch(() => null) || {};
        // pe telefonul ăsta se uită numărul doar încercat (nu cel pe care a intrat)
        const ga = g[a] || {}, gb = g[b] || {};
        let uit = ga.s === 'intrat' && gb.s !== 'intrat' ? b : gb.s === 'intrat' && ga.s !== 'intrat' ? a : (Number(ga.p) || 0) > (Number(gb.p) || 0) ? a : b;
        await _fbPut(env, `${cale}/${uit}`, null).catch(() => {});
        await _fbPut(env, `istNr/${uit}/${k}`, null).catch(() => {});
        if (k[0] === 'd') {
          await _fbPut(env, `alerteNr/${k}/numere/${uit}`, null).catch(() => {});
          const al = await getJSON(urlBroadcast(env, `alerteNr/${k}.json`)).catch(() => null);
          if (al && Object.keys(al.numere || {}).length < 2 && !al.blocat) await _fbPut(env, `alerteNr/${k}`, null).catch(() => {});
        }
        sterse.push(uit);
      }
      return { status: 200, corp: { ok: true, sterse: [...new Set(sterse)] } };
    }
    case 'istTel': {   // [15.11]
      const nr = nrCurat(cerere.nr); if (!nr) return { status: 400, corp: { ok: false, eroare: 'Lipsește numărul.' } };
      return { status: 200, corp: { ok: true, nr, lista: await istTelLista(env, nr) } };
    }
    case 'nrLegate': {
      const nr = nrCurat(cerere.nr); if (!nr) return { status: 400, corp: { ok: false, eroare: 'Lipsește numărul.' } };
      return { status: 200, corp: { ok: true, nr, legate: await nrLegate(env, nr) } };
    }
    case 'alerteNrRezolva': {
      const id = String(cerere.id || '').replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 40);
      const a = id ? await getJSON(urlBroadcast(env, `alerteNr/${id}.json`)).catch(() => null) : null;
      if (!a) return { status: 404, corp: { ok: false, eroare: 'Avertismentul nu mai există.' } };
      const numere = Object.keys(a.numere || {}), acum = Date.now();
      if (cerere.fa === 'ok') {                     // „E în regulă”: nu mai apare decât la un număr nou
        await _fbPut(env, `alerteNr/${id}/okNumere`, [...new Set([...(a.okNumere || []), ...numere])]);
        if (a.blocat) await _fbPut(env, `alerteNr/${id}/blocat/ok`, acum);
      } else if (cerere.fa === 'altcineva' && a.blocat) {   // telefonul nu e al celui blocat: aprobăm numărul încercat
        const n = nrCurat(a.blocat.incearca), dev = String(a.blocat.dev || '');
        await _fbPut(env, `alerteNr/${id}/okBlocat`, [...new Set([...(a.okBlocat || []), n])]);
        await _fbPut(env, `alerteNr/${id}/blocat/ok`, acum);
        if (n && dev) {
          const { locuri, disp } = _normalizeaza(await getJSON(urlBroadcast(env, `proprietar/${n}.json`)).catch(() => null));
          if (!Object.keys(disp).length || Object.keys(disp).length < locuri || disp[dev]) {
            disp[dev] = disp[dev] || { la: acum, ultima: acum };
            await _fbPut(env, `proprietar/${n}`, { locuri: Math.max(locuri, Object.keys(disp).length), disp });
            await _fbPut(env, `${AST}/${n}/${dev}`, null).catch(() => {});
          }
        }
      } else if (cerere.fa === 'respinge' && a.blocat) {   // e tot el: numărul încercat se respinge pe telefonul ăsta
        const n = nrCurat(a.blocat.incearca), dev = String(a.blocat.dev || '');
        if (n && dev) await _fbPut(env, `${AST}/${n}/${dev}/respins`, acum).catch(() => {});
        if (dev) {
          // [15.31] numărul nu e blocat definitiv (era blocat doar telefonul): și telefonul ăsta se blochează singur
          const bN = await getJSON(urlBroadcast(env, `blocati/${nrCurat(a.blocat.nr)}.json`)).catch(() => null);
          if (bN && bN.fel === 'definitiv') await _fbPut(env, `blocatiDisp/${await _dispAmprenta(dev)}`, { nr: nrCurat(a.blocat.nr), la: acum }).catch(() => {});
          else await _telBlocheaza(env, await _dispAmprenta(dev), { numere: [n], nr: nrCurat(a.blocat.nr) || n, plat: a.plat || '', hA: a.hA || '', de: adm2 ? String(adm2.nr) : 'admin',
            motiv: 'Pe telefonul ăsta s-au folosit mai multe numere de serviciu. Scrie-i adminului dacă e o greșeală.' }).catch(() => {});
        }
        await _fbPut(env, `alerteNr/${id}/blocat/ok`, acum);
      } else return { status: 400, corp: { ok: false, eroare: 'Acțiune necunoscută' } };
      return { status: 200, corp: { ok: true } };
    }
    // [15.30] „📵 Blochează telefonul”: doar telefonul din avertisment, numerele rămân libere
    case 'blocheazaTelefon': {
      const id = String(cerere.id || '').replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 40);
      if (!/^d[a-zA-Z0-9_-]{4,40}$/.test(id)) return { status: 400, corp: { ok: false, eroare: 'Lipsește telefonul.' } };
      const a = await getJSON(urlBroadcast(env, `alerteNr/${id}.json`)).catch(() => null) || {};
      const numere = (Array.isArray(cerere.numere) ? cerere.numere : Object.keys(a.numere || {})).map(nrCurat).filter(Boolean).slice(0, 10);
      const acum = Date.now();
      await _telBlocheaza(env, id.slice(1), { numere, nr: numere[numere.length - 1] || '', motiv: cerere.motiv, plat: a.plat || '', de: adm2 ? String(adm2.nr) : 'admin', hA: a.hA || '' });   // [15.31]
      if (numere.length) await _fbPut(env, `alerteNr/${id}/okNumere`, [...new Set([...(a.okNumere || []), ...numere])]).catch(() => {});
      if (a.blocat) await _fbPut(env, `alerteNr/${id}/blocat/ok`, acum).catch(() => {});
      return { status: 200, corp: { ok: true, numere } };
    }
    case 'telefoaneBlocate': {   // [15.30] lista telefoanelor blocate singure
      const d = await getJSON(urlBroadcast(env, 'blocatiDisp.json')).catch(() => null) || {};
      const lista = Object.entries(d).filter(([, v]) => v && v.tel)
        .map(([h, v]) => ({ h, nr: String(v.nr || ''), numere: Array.isArray(v.numere) ? v.numere : [], la: Number(v.la) || 0, motiv: v.motiv || '', plat: v.plat || '', de: v.de || '', auto: !!v.auto, vazut: Number(v.vazut) || 0 }))
        .sort((x, y) => y.la - x.la);
      // [15.35] detalii pe fiecare număr: numele din agendă, depoul, câte telefoane are acum
      if (cerere.detalii) {
        const ia = cale => getJSON(urlBroadcast(env, cale)).catch(() => null);
        for (const t of lista.slice(0, 30)) {
          t.det = [];
          for (const n of [...new Set((t.numere.length ? t.numere : [t.nr]).map(nrCurat).filter(Boolean))].slice(0, 6)) {
            const [ag, st, pr, bl] = await Promise.all([ia(`agenda/${n}.json`), ia(`stats/${n}.json`), ia(`proprietar/${n}.json`), ia(`blocati/${n}.json`)]);
            const { disp } = _normalizeaza(pr);
            t.det.push({ nr: n, nume: (ag && ag.nume) || '', dep: (st && st.depot) || '', ultima: (st && st.ultimaVizita) || '', telefoane: Object.keys(disp || {}).length, blocat: !!bl });
          }
        }
      }
      return { status: 200, corp: { ok: true, lista } };
    }
    case 'telefonBlocatVazut': {   // [15.35] „✓ Rămâne blocat”: cardul de la Rezolvă dispare, telefonul rămâne blocat
      const h = String(cerere.h || '').replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 64);
      const v = h ? await getJSON(urlBroadcast(env, `blocatiDisp/${h}.json`)).catch(() => null) : null;
      if (!v || !v.tel) return { status: 404, corp: { ok: false, eroare: 'Telefonul nu mai e blocat.' } };
      await _fbPut(env, `blocatiDisp/${h}/vazut`, Date.now());
      return { status: 200, corp: { ok: true } };
    }
    case 'deblocheazaTelefon': {   // [15.30]
      const h = String(cerere.h || '').replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 64);
      if (!h) return { status: 400, corp: { ok: false, eroare: 'Lipsește telefonul.' } };
      const v = await _telDeblocheaza(env, h);   // [15.31] și numerele, și amprenta
      if (!v) return { status: 404, corp: { ok: false, eroare: 'Telefonul nu mai e blocat.' } };
      return { status: 200, corp: { ok: true, nr: String(v.nr || '') } };
    }
    case 'blocheazaGrup': {   // „Blochează-le pe toate”
      const numere = (Array.isArray(cerere.numere) ? cerere.numere : []).map(nrCurat).filter(Boolean).slice(0, 10);
      if (!numere.length) return { status: 400, corp: { ok: false, eroare: 'Niciun număr.' } };
      const motiv = String(cerere.motiv || '').trim().slice(0, 200), acum = Date.now(), de = String(cerere.de || 'admin').slice(0, 60);
      let n = 0;
      for (const nr of numere) {
        const b = await getJSON(urlBroadcast(env, `blocati/${nr}.json`)).catch(() => null);
        if (!b || b.fel !== 'definitiv') { await _fbPut(env, `blocati/${nr}`, { motiv: motiv || (b && b.motiv) || '', fel: 'definitiv', la: acum, de }); n++; }
        await _blocDispNumar(env, nr).catch(() => 0);
      }
      const id = String(cerere.id || '').replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 40);
      if (id && /^d/.test(id)) {   // și telefonul din avertisment, chiar dacă nu mai e înregistrat pe vreun număr
        await _fbPut(env, `blocatiDisp/${id.slice(1)}`, { nr: numere[0], la: acum }).catch(() => {});
        await _fbPut(env, `alerteNr/${id}/okNumere`, numere).catch(() => {});
        const a = await getJSON(urlBroadcast(env, `alerteNr/${id}/blocat.json`)).catch(() => null);
        if (a) await _fbPut(env, `alerteNr/${id}/blocat/ok`, acum).catch(() => {});
      }
      return { status: 200, corp: { ok: true, blocate: n, numere } };
    }
    case 'statsToate': {   // [15.05] panoul nu mai citește /stats direct
      const d = await getJSON(urlBroadcast(env, 'stats.json')).catch(() => undefined);
      if (d === undefined) return { status: 503, corp: { ok: false, eroare: 'Nu am putut citi statisticile.' } };
      return { status: 200, corp: { ok: true, stats: d || {} } };
    }
    case 'securitate': return { status: 200, corp: Object.assign({ ok: true }, await verificaSecuritate(env)) };
    // „✓ E corect”: numărul e bun chiar dacă nu apare pe foaie (angajat nou, caz știut)
    case 'nrCorect': {
      const nr = nrCurat(cerere.nr); if (!nr) return { status: 400, corp: { ok: false, eroare: 'Lipsește numărul.' } };
      await _fbPut(env, `${NRA}/${nr}`, cerere.fa === false ? null : { la: Date.now(), de: adm2 ? String(adm2.nr) : 'admin' });
      return { status: 200, corp: { ok: true, nr } };
    }
    case 'nrAprobate': {
      const d = await getJSON(urlBroadcast(env, `${NRA}.json`)).catch(() => null);
      return { status: 200, corp: { ok: true, numere: Object.keys(d || {}) } };
    }
    // [16.56] răspunsul adminului către telefonul „în așteptare” (ajunge doar la telefonul acela)
    case 'astRaspunde': {
      const id = String(cerere.id || '').replace(/[^a-z0-9]/g, '').slice(0, 20), text = _convText(cerere.text);
      if (!id || text.length < 1) return { status: 400, corp: { ok: false, eroare: 'Scrie răspunsul.' } };
      const x = await getJSON(urlBroadcast(env, `mesajeAdmin/${id}.json`)).catch(() => null);
      if (!x || !x.ast) return { status: 404, corp: { ok: false, eroare: 'Mesajul nu mai e aici.' } };
      const nr = nrCurat(x.nr), dev = String(x.d || '');
      if (!nr || !dev) return { status: 400, corp: { ok: false, eroare: 'Mesajul e trimis de o versiune mai veche a aplicației: nu știu pe ce telefon să-i răspund. Aprobă-l și scrie-i la Mesaje, sau respinge-l.' } };
      if (await _dispInregistrat(env, nr, dev)) {   // între timp a fost aprobat: merge direct în conversație
        await _astcMuta(env, nr, dev).catch(() => {});
        await _convAdauga(env, nr, 'a', text);
        await _fbPut(env, `${CONV}/${nr}/cititA`, Date.now()).catch(() => {});
        await _pushLa(env, nr, '✉️ Mesaj de la admin', text.slice(0, 140), 'conv', './?deschide=conv').catch(() => 0);
        return { status: 200, corp: { ok: true, aprobat: true } };
      }
      if (!(await getJSON(urlBroadcast(env, `${AST}/${nr}/${dev}.json`)).catch(() => null))) return { status: 404, corp: { ok: false, eroare: 'Telefonul nu mai e în așteptare pe ' + nr + '.' } };
      await _astcAdauga(env, nr, dev, 'a', text);
      await _fbPut(env, `mesajeAdmin/${id}/raspunsLa`, Date.now()).catch(() => {});
      return { status: 200, corp: { ok: true, fir: await _astcFir(env, nr, dev) } };
    }
    case 'mesajAdminCitit': {
      const id = String(cerere.id || '').replace(/[^a-z0-9]/g, '').slice(0, 20);
      if (id) {
        const x = await getJSON(urlBroadcast(env, `mesajeAdmin/${id}.json`)).catch(() => null);
        if (x) await _convDinMesajAdmin(env, id, x).catch(() => {});   // [15.33] rămâne în conversație
        await _fbPut(env, `mesajeAdmin/${id}`, null).catch(() => {});
        // [16.35] și în conversație e citit (altfel rămânea „răspuns nou” pentru același mesaj)
        const nr = x && !x.cerere && !x.ast ? nrCurat(x.nr) : '';
        if (nr) { const cA = Number(await getJSON(urlBroadcast(env, `${CONV}/${nr}/cititA.json`)).catch(() => 0)) || 0;
          if ((Number(x.la) || 0) > cA) await _fbPut(env, `${CONV}/${nr}/cititA`, Number(x.la)).catch(() => {}); }
      }
      return { status: 200, corp: { ok: true } };
    }
    // ── [3.8] Conversații private cu un coleg ──
    case 'convLista': {
      await _convRecupereazaCitite(env).catch(() => {});   // [15.33]
      await _convRecupereazaAst(env).catch(() => {});   // [16.56]
      let d; try { d = await getJSON(urlBroadcast(env, `${CONV}.json`)); } catch (e) { return { status: 503, corp: { ok: false, eroare: 'Nu am putut citi conversațiile.' } }; }
      const prag = Date.now() - CONV_ZILE * 864e5, lista = [];
      for (const [nr, c] of Object.entries(d || {})) {
        if (!c || Number(c.ultim || 0) < prag) { await _convStergeTot(env, nr); continue; }
        const m = _convMesaje(c); if (!m.length) continue;
        const ult = m[m.length - 1];
        lista.push({ nr, ultim: Number(c.ultim) || ult.la, n: m.length, ultimText: (String(ult.t || '') || (ult.f ? '📎 ' + ult.f.nume : '')).slice(0, 140), ultimDe: ult.de,
          nou: Number(c.nouA || 0) > Number(c.cititA || 0), cititC: Number(c.cititC) || 0 });
      }
      lista.sort((a, b) => b.ultim - a.ultim);
      return { status: 200, corp: { ok: true, lista } };
    }
    case 'convCiteste': {
      const nr = nrCurat(cerere.nr); if (!nr) return { status: 400, corp: { ok: false, eroare: 'Lipsește numărul.' } };
      await _convAduMesajeAdmin(env, nr).catch(() => {});
      let cv; try { cv = await _convIa(env, nr); } catch (e) { return { status: 503, corp: { ok: false, eroare: 'Nu am putut citi conversația.' } }; }
      await _fbPut(env, `${CONV}/${nr}/cititA`, Date.now()).catch(() => {});
      const [pu, st] = await Promise.all([getJSON(urlBroadcast(env, `push/${nr}.json`)).catch(() => null), getJSON(urlBroadcast(env, `stats/${nr}.json`)).catch(() => null)]);
      const notificari = pu ? (Object.keys(pu.subs || {}).length || (pu.sub ? 1 : 0)) : 0;
      return { status: 200, corp: { ok: true, nr, mesaje: _convMesaje(cv).map(x => ({ de: x.de, t: x.t, la: x.la, ...(x.f ? { f: x.f } : {}) })), cititC: Number(cv && cv.cititC) || 0, inchisC: Number(cv && cv.inchisC) || 0,
        notificari, dep: (st && (st.depot || st.dep)) || '', v: (st && (st.v || st.versiune)) || '' } };
    }
    case 'convStare': {   // [4.0] verificarea deasă din conversația deschisă: doar „a apărut ceva?”
      const nr = nrCurat(cerere.nr); if (!nr) return { status: 400, corp: { ok: false, eroare: 'Lipsește numărul.' } };
      let cv; try { cv = await _convIa(env, nr); } catch (e) { return { status: 503, corp: { ok: false, eroare: 'Nu am putut citi conversația.' } }; }
      const m = _convMesaje(cv), ult = m.length ? m[m.length - 1] : null;
      return { status: 200, corp: { ok: true, n: m.length, ultim: ult ? ult.la : 0, ultimDe: ult ? ult.de : '', ultimText: ult ? (String(ult.t || '') || (ult.f ? '📎 ' + ult.f.nume : '')).slice(0, 120) : '',
        cititC: Number(cv && cv.cititC) || 0, nouA: Number(cv && cv.nouA) || 0, cititA: Number(cv && cv.cititA) || 0 } };
    }
    case 'convScrie': {
      const nr = nrCurat(cerere.nr), text = _convText(cerere.text);
      const fv = cerere.fisier ? _convFisierValid(cerere.fisier) : null;   // [7.0]
      if (fv && fv.eroare) return { status: 400, corp: { ok: false, eroare: fv.eroare } };
      if (!nr || (!text && !fv)) return { status: 400, corp: { ok: false, eroare: 'Scrie numărul și mesajul.' } };
      await _convAduMesajeAdmin(env, nr).catch(() => {});
      const fis = fv ? await _convPuneFisier(env, nr, fv) : null;
      const m = await _convAdauga(env, nr, 'a', text, fis);
      await _fbPut(env, `${CONV}/${nr}/cititA`, Date.now()).catch(() => {});
      await _convInchideMesajeAdmin(env, nr).catch(() => {});   // [16.35] i-a răspuns: mesajul lui nu mai e „de rezolvat”
      const telefoane = await _pushLa(env, nr, '✉️ Mesaj de la admin', (text || ('📎 ' + fis.nume)).slice(0, 140), 'conv', './?deschide=conv');   // [4.5]
      return { status: 200, corp: { ok: true, la: m.la, telefoane } };
    }
    case 'convFisier': {   // [7.0]
      const nr = nrCurat(cerere.nr), id = String(cerere.id || '').replace(/[^a-z0-9]/gi, '').slice(0, 30);
      const f = nr && id ? await getJSON(urlBroadcast(env, `${CONVF}/${nr}/${id}.json`)).catch(() => null) : null;
      if (!f || !f.d) return { status: 404, corp: { ok: false, eroare: 'Fișierul nu mai există.' } };
      return { status: 200, corp: { ok: true, tip: f.tip, nume: f.nume, d: f.d } };
    }
    case 'convSterge': {   // [7.0] conversația și fișierele ei, la amândoi
      const nr = nrCurat(cerere.nr); if (!nr) return { status: 400, corp: { ok: false, eroare: 'Lipsește numărul.' } };
      await _convStergeTot(env, nr);
      // mesajele lui din „Scrie-i adminului” nu se mai aduc înapoi în fir
      const d = await getJSON(urlBroadcast(env, 'mesajeAdmin.json')).catch(() => null) || {};
      for (const [id, x] of Object.entries(d)) if (x && !x.cerere && nrCurat(x.nr) === nr) await _fbPut(env, `mesajeAdmin/${id}`, null).catch(() => {});
      return { status: 200, corp: { ok: true } };
    }
    case 'convRezolvat': {
      const nr = nrCurat(cerere.nr); if (nr) await _fbPut(env, `${CONV}/${nr}/cititA`, Date.now()).catch(() => {});
      if (nr) await _convInchideMesajeAdmin(env, nr).catch(() => {});   // [16.35]
      return { status: 200, corp: { ok: true } };
    }
    case 'repartitorCodNou': {
      const id = String(cerere.id || '').replace(/[^0-9a-f]/g, '').slice(0, 16);
      if (!id) return { status: 400, corp: { ok: false, eroare: 'Lipsește id-ul' } };
      let v = null;
      try { v = await getJSON(urlBroadcast(env, `repartitori/${id}.json`)); } catch (e) {}
      if (!v || !v.hash) return { status: 404, corp: { ok: false, eroare: 'Nu mai există' } };
      const b = crypto.getRandomValues(new Uint8Array(8));
      const cod = [...b].map(x => REP_ALFABET[x % REP_ALFABET.length]).join('');
      const idNou = await idRep(cod);
      const nou = Object.assign({}, v, { hash: await hashJeton('rep:' + cod), ultima: 0, codNou: Date.now(),
        vechi: (Array.isArray(v.vechi) ? v.vechi : []).concat(id).slice(-10) });
      const r = await fetch(urlBroadcast(env, `repartitori/${idNou}.json`), { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(nou) });
      if (!r.ok) { const d = await r.text().catch(() => ''); return { status: 502, corp: { ok: false, eroare: `Firebase ${r.status} ${d.slice(0, 120)}` } }; }
      await fetch(urlBroadcast(env, `repartitori/${id}.json`), { method: 'DELETE' });
      return { status: 200, corp: { ok: true, id: idNou, cod: cod.slice(0, 4) + '-' + cod.slice(4), nr: nou.nr || '', drepturi: _drepturi(nou.drepturi) } };
    }
    case 'repartitorDrepturi': {
      const id = String(cerere.id || '').replace(/[^0-9a-f]/g, '').slice(0, 16);
      if (!id) return { status: 400, corp: { ok: false, eroare: 'Lipsește id-ul' } };
      const dr = { rep: !!(cerere.drepturi && cerere.drepturi.rep), ind: !!(cerere.drepturi && cerere.drepturi.ind) };
      if (!dr.rep && !dr.ind) return { status: 400, corp: { ok: false, eroare: 'Măcar un drept.' } };
      // [14.6] după „Cod nou” id-ul se schimbă; cu lista veche pe ecran se scria într-un rând care nu mai există
      { let h = null; try { h = await getJSON(urlBroadcast(env, `repartitori/${id}/hash.json`)); } catch (e) {}
        if (!h) return { status: 404, corp: { ok: false, eroare: 'Nu mai există. Apasă „Arată lista” din nou.' } }; }
      await fetch(urlBroadcast(env, `repartitori/${id}/drepturi.json`), { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(dr) });
      if (Array.isArray(cerere.autobaze)) {
        await fetch(urlBroadcast(env, `repartitori/${id}/autobaze.json`), { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(_autobaze(cerere.autobaze)) });
      }
      return { status: 200, corp: { ok: true, id, drepturi: dr } };
    }
    case 'repartitori': {
      const r = await fetch(urlBroadcast(env, 'repartitori.json'), { headers: { 'Cache-Control': 'no-cache' } });
      const d = r.ok ? (await r.json().catch(() => null)) : null;
      const lista = Object.entries(d || {}).map(([id, v]) => ({ id, nr: (v && v.nr) || '', nume: (v && v.nume) || '',
        depouri: (v && v.depouri) || [], creat: (v && v.creat) || 0, ultima: (v && v.ultima) || 0, drepturi: _drepturi(v && v.drepturi),
        autobaze: _autobaze(v && v.autobaze) }))
        .sort((a, b2) => String(a.nr).localeCompare(String(b2.nr)));
      return { status: 200, corp: { ok: true, lista } };
    }
    case 'repartitorSterge': {
      const id = String(cerere.id || '').replace(/[^0-9a-f]/g, '').slice(0, 16);
      if (!id) return { status: 400, corp: { ok: false, eroare: 'Lipsește id-ul' } };
      const r = await fetch(urlBroadcast(env, `repartitori/${id}.json`), { method: 'DELETE' });
      if (!r.ok) { const d = await r.text().catch(() => ''); return { status: 502, corp: { ok: false, eroare: `Firebase ${r.status} ${d.slice(0, 120)}` } }; }
      return { status: 200, corp: { ok: true, id } };
    }

    // Anunțul se scrie AICI, nu din telefon. Aplicația trimite doar textul;
    // singura cale către notificările colegilor trece prin parola de admin.
    case 'anunt': {
      const titlu = String(cerere.titlu || '').trim().slice(0, 120);
      const text  = String(cerere.text  || '').trim().slice(0, 500);
      if (!titlu && !text) {
        return { status: 400, corp: { ok: false, eroare: 'Anunț gol' } };
      }

      const r = await fetch(urlBroadcast(env, 'broadcast.json'), {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          titlu, text, t: Date.now(),
          de: String(cerere.de || 'admin').slice(0, 60)
        })
      });
      if (!r.ok) {
        const detaliu = await r.text().catch(() => '');
        return { status: 502, corp: { ok: false, eroare: `Firebase ${r.status} ${detaliu.slice(0, 120)}` } };
      }

      // Trimitem imediat, ca omul să nu aștepte următorul cron de 5 minute.
      let trimise = null, telefoane = null, expirate = null, faraTelefon = null;
      try {
        const raport = await ruleaza(env);
        const m = raport.match(/Anunțuri:\s*(\d+) trimise · (\d+) telefoane · (\d+) expirate · (\d+) fără abonament/);
        if (m) {
          trimise = Number(m[1]); telefoane = Number(m[2]);
          expirate = Number(m[3]); faraTelefon = Number(m[4]);
        } else {
          const m2 = raport.match(/Anunțuri:\s*(\d+)/);
          if (m2) trimise = Number(m2[1]);
        }
      } catch (e) { /* tot pleacă la rularea automată */ }

      return { status: 200, corp: { ok: true, trimise, telefoane, expirate, faraTelefon } };
    }

    // ── Anunțul care apare pe ecran în aplicație ──
    // Până acum se scria direct din browser în Firestore, unde regulile lăsau
    // pe oricine să scrie: un străin putea trimite o fereastră pe ecranul
    // tuturor colegilor. Acum trece pe aici, cu parola, și se scrie într-un nod
    // pe care aplicațiile doar îl citesc.
    case 'anuntEcran': {
      const titlu = String(cerere.titlu || '').trim().slice(0, 120);
      const text  = String(cerere.text  || '').trim().slice(0, 800);
      if (!titlu && !text) return { status: 400, corp: { ok: false, eroare: 'Anunț gol' } };

      const tinte = Array.isArray(cerere.target) && cerere.target.length
        ? cerere.target.filter(t => t === 'all' || DEPOURI.includes(String(t))).slice(0, 12)
        : ['all'];

      const ore = Number(cerere.expireHours) || 0;
      const doc = {
        titlu, text,
        target: tinte.length ? tinte : ['all'],
        tip: ['info', 'update', 'atentie', 'urgent'].includes(cerere.tip) ? cerere.tip : 'info',
        creat: Date.now(),
        de: String(cerere.de || 'admin').slice(0, 60)
      };
      if (ore > 0) doc.expira = Date.now() + ore * 3600 * 1000;

      const r = await fetch(urlBroadcast(env, 'anunturi.json'), {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(doc)
      });
      if (!r.ok) {
        const d = await r.text().catch(() => '');
        return { status: 502, corp: { ok: false, eroare: `Firebase ${r.status} ${d.slice(0, 120)}` } };
      }
      const creat = await r.json().catch(() => ({}));
      return { status: 200, corp: { ok: true, id: creat.name || null } };
    }

    case 'felicitarePune': case 'felicitariLista': case 'felicitareSterge': case 'felicitareCauta': return await _felAdmin(env, cerere);   // [23.1]

    case 'anuntEcranSterge': {
      const id = String(cerere.id || '').replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 40);
      if (!id) return { status: 400, corp: { ok: false, eroare: 'Lipsește id-ul' } };
      const r = await fetch(urlBroadcast(env, `anunturi/${id}.json`), { method: 'DELETE' });
      if (!r.ok) return { status: 502, corp: { ok: false, eroare: 'Nu am putut șterge' } };
      return { status: 200, corp: { ok: true, id } };
    }

    // ── Blocarea unui coleg, după numărul de serviciu ──
    case 'blocheaza': {
      const nr = nrCurat(cerere.nr);
      if (!nr) return { status: 400, corp: { ok: false, eroare: 'Număr de serviciu lipsă' } };

      const inreg = {
        motiv: String(cerere.motiv || '').trim().slice(0, 200),
        fel:   cerere.fel === 'definitiv' ? 'definitiv' : 'numar',   // [2.1] număr greșit / blocare definitivă
        la:    Date.now(),
        de:    String(cerere.de || 'admin').slice(0, 60)
      };
      const r = await fetch(urlBroadcast(env, `blocati/${nr}.json`), {
        method: 'PUT', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(inreg)
      });
      if (!r.ok) {
        const d = await r.text().catch(() => '');
        return { status: 502, corp: { ok: false, eroare: `Firebase ${r.status} ${d.slice(0, 120)}` } };
      }
      let telefoane = 0;
      if (inreg.fel === 'definitiv') telefoane = await _blocDispNumar(env, nr).catch(() => 0);   // [2.9]
      return { status: 200, corp: { ok: true, nr, inreg, telefoane } };
    }

    // [2.1] Schimbă felul blocării fără să-l deblochezi.
    case 'blocareFel': {
      const nr = nrCurat(cerere.nr);
      if (!nr) return { status: 400, corp: { ok: false, eroare: 'Număr de serviciu lipsă' } };
      const b = await getJSON(urlBroadcast(env, `blocati/${nr}.json`)).catch(() => null);
      if (!b) return { status: 404, corp: { ok: false, eroare: 'Nu mai e blocat.' } };
      const fel = cerere.fel === 'definitiv' ? 'definitiv' : 'numar';
      await _fbPut(env, `blocati/${nr}/fel`, fel);
      if (fel === 'definitiv') await _fbPut(env, `blocati/${nr}/cerere`, null).catch(() => {});
      const telefoane = fel === 'definitiv' ? await _blocDispNumar(env, nr).catch(() => 0) : 0;   // [2.9]
      return { status: 200, corp: { ok: true, nr, fel, telefoane } };
    }

    // [v11.19] Programele tuturor, pe scurt, pentru comparația cu repartizarea.
    // Doar zilele scrise de om (fără cele puse automat din foaie — alea ar
    // semăna mereu cu rândul numărului lui, chiar dacă numărul e al altcuiva).
    case 'programeLuni': {
      const luni = (Array.isArray(cerere.luni) ? cerere.luni : []).map(x => String(x)).filter(x => /^\d{4}-\d{2}$/.test(x)).slice(0, 4);
      const prefixe = luni.map(l => { const [a, m] = l.split('-').map(Number); return a + '-' + m + '-'; });
      let backup = null, push = null;
      try { backup = await getJSON(urlBroadcast(env, 'backup.json')); } catch (e) {}
      try { push = await getJSON(urlBroadcast(env, 'push.json')); } catch (e) {}
      const tok = v => {
        if (!v || typeof v !== 'object' || v._auto) return null;
        const s = (v.s === 1 || v.s === 2) ? '@' + v.s : '';
        switch (v.t) {
          case 'liber': return 'L';
          case 'co': return 'CO';
          case 'cm': return 'CM';
          case 'rezerva': return 'R';
          case 'vma': return 'VMA';
          case 'zl': case 'we':
            if (v.r) return String(v.r).toUpperCase() + s;
            if (v._manual && v._manual.tur && v._manual.linie) return (v._manual.tur + '/' + v._manual.linie).toUpperCase() + s;
        }
        return null;
      };
      const programe = {};
      for (const [nr, b] of Object.entries(backup || {})) {
        const d = (b && b.data) || {};
        const out = {};
        for (const dep of DEPOURI) {
          const k = 'p2026_' + dep;
          if (!d[k]) continue;
          let o; try { o = typeof d[k] === 'string' ? JSON.parse(d[k]) : d[k]; } catch (e) { continue; }
          if (!o || typeof o !== 'object') continue;
          const z = {};
          for (const [zi, v] of Object.entries(o)) {
            if (!prefixe.some(p => zi.startsWith(p))) continue;
            const t = tok(v); if (t) z[zi] = t;
          }
          if (Object.keys(z).length) out[dep] = z;
        }
        if (Object.keys(out).length) programe[nr] = { depot: d.p2026_depot || null, z: out };
      }
      const propuneri = {};
      for (const [nr, u] of Object.entries(push || {})) if (u && u.propunere) propuneri[nr] = u.propunere;
      return { status: 200, corp: { ok: true, programe, propuneri } };
    }

    // [v11.19] Adminul îi propune omului numărul pe care pare să-l aibă de fapt.
    // Stă în /push/<nr>/propunere (nod pe care aplicația îl citește oricum);
    // omul confirmă din aplicație cu un apăsat. `nou: null` retrage propunerea.
    case 'propuneNumar': {
      const nr = nrCurat(cerere.nr), nou = nrCurat(cerere.nou);
      if (!nr) return { status: 400, corp: { ok: false, eroare: 'Număr de serviciu lipsă' } };
      if (!nou) {
        await fetch(urlBroadcast(env, `push/${nr}/propunere.json`), { method: 'DELETE' });
        return { status: 200, corp: { ok: true, nr } };
      }
      if (nou === nr) return { status: 400, corp: { ok: false, eroare: 'E același număr' } };
      const prop = { nou, la: Date.now(), de: String(cerere.de || 'admin').slice(0, 60), scor: String(cerere.scor || '').slice(0, 60) };
      const r = await fetch(urlBroadcast(env, `push/${nr}/propunere.json`), {
        method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(prop)
      });
      if (!r.ok) return { status: 502, corp: { ok: false, eroare: 'Firebase ' + r.status } };
      await _fbPut(env, `${NRA}/${nou}`, { la: Date.now(), de: 'propus' }).catch(() => {});   // [15.04] numărul propus de admin nu mai trece prin „în așteptare”
      let trimise = 0;
      try {
        if (env.VAPID_PUBLIC && env.VAPID_PRIVATE) {
          const u = await getJSON(urlBroadcast(env, `push/${nr}.json`));
          const vapid = { subject: 'mailto:programstb@example.com', publicKey: env.VAPID_PUBLIC, privateKey: env.VAPID_PRIVATE };
          const payload = JSON.stringify({ title: '🔎 Verifică numărul de serviciu',
            body: `Numărul tău de serviciu pare să fie ${nou}, nu ${nr}. Deschide aplicația ca să-l corectezi.`, tag: 'propunere-nr', url: './' });
          if (u) trimise = (await trimiteToate(env, nr, u, payload, { TTL: 86400 * 3, urgency: 'normal' }, vapid)).trimise || 0;
        }
      } catch (e) {}
      return { status: 200, corp: { ok: true, nr, prop, trimise } };
    }

    // [v11.18] Pe ce numere primește adminul notificările de admin
    case 'adminNotif': {
      const nr = nrCurat(cerere.nr);
      if (nr && cerere.pornit !== undefined) {
        await fetch(urlBroadcast(env, `config/adminNotif/${nr}.json`), {
          method: cerere.pornit ? 'PUT' : 'DELETE', headers: { 'Content-Type': 'application/json' },
          body: cerere.pornit ? 'true' : undefined
        });
      }
      let lista = null;
      try { lista = await getJSON(urlBroadcast(env, 'config/adminNotif.json')); } catch (e) {}
      const numere = Object.keys(lista || {}).filter(k => lista[k]);
      const cuTel = {};
      for (const n of numere) {
        try { cuTel[n] = abonamentele(await getJSON(urlBroadcast(env, `push/${n}.json`))).length; } catch (e) { cuTel[n] = 0; }
      }
      return { status: 200, corp: { ok: true, numere, telefoane: cuTel } };
    }
    case 'adminNotifProba': {
      const n = await _anuntaAdminii(env, '🔔 Probă', 'Așa arată notificările de admin. Le primești când cineva cere aprobare.', 'admin-proba');
      return { status: 200, corp: { ok: true, trimise: n } };
    }

    // [v11.17] Cererea celui blocat de a trece pe alt număr
    case 'aprobaNumar': {
      const nr = nrCurat(cerere.nr);
      if (!nr) return { status: 400, corp: { ok: false, eroare: 'Număr de serviciu lipsă' } };
      let b = null;
      try { b = await getJSON(urlBroadcast(env, `blocati/${nr}.json`)); } catch (e) {}
      if (!b || !b.cerere || !b.cerere.nr) return { status: 400, corp: { ok: false, eroare: 'Nu are nicio cerere.' } };
      const nou = nrCurat(b.cerere.nr), dev = String(b.cerere.dev || '');
      // Îi facem loc pe numărul nou chiar acum, ca telefonul să nu dea de „număr deja folosit".
      let prop = null;
      try { prop = await getJSON(urlBroadcast(env, `proprietar/${nou}.json`)); } catch (e) { return { status: 503, corp: { ok: false, eroare: 'Nu am putut citi telefonele numărului. Încearcă din nou.' } }; }
      const { locuri, disp } = _normalizeaza(prop);
      if (!disp[dev]) {
        if (Object.keys(disp).length >= locuri && Object.keys(disp).length > 0) {
          return { status: 409, corp: { ok: false, eroare: `${nou} e deja pe alt telefon. Eliberează-l întâi din fișa lui ${nou}.` } };
        }
        disp[dev] = { la: Date.now(), ultima: Date.now() };
        await fetch(urlBroadcast(env, `proprietar/${nou}.json`), {
          method: 'PUT', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ locuri: Math.max(locuri, Object.keys(disp).length), disp })
        });
      }
      const aprobat = { nr: nou, dev, la: Date.now(), de: String(cerere.de || 'admin').slice(0, 60) };
      const r = await fetch(urlBroadcast(env, `blocati/${nr}.json`), {
        method: 'PATCH', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ aprobat, cerere: null })
      });
      if (!r.ok) return { status: 502, corp: { ok: false, eroare: 'Firebase ' + r.status } };
      return { status: 200, corp: { ok: true, nr, nou } };
    }
    case 'respingeNumar': {
      const nr = nrCurat(cerere.nr);
      if (!nr) return { status: 400, corp: { ok: false, eroare: 'Număr de serviciu lipsă' } };
      await fetch(urlBroadcast(env, `blocati/${nr}/cerere.json`), { method: 'DELETE' });
      return { status: 200, corp: { ok: true, nr } };
    }

    case 'deblocheaza': {
      const nr = nrCurat(cerere.nr);
      if (!nr) return { status: 400, corp: { ok: false, eroare: 'Număr de serviciu lipsă' } };
      const r = await fetch(urlBroadcast(env, `blocati/${nr}.json`), { method: 'DELETE' });
      if (!r.ok) {
        const d = await r.text().catch(() => '');
        return { status: 502, corp: { ok: false, eroare: `Firebase ${r.status} ${d.slice(0, 120)}` } };
      }
      return { status: 200, corp: { ok: true, nr } };
    }

    // ── Repartizarea lunii, urcată de admin ──
    // Foaia de la depou, transformată în JSON. O încarcă doar adminul; toți
    // ceilalți doar o citesc, ca să-și vadă programul fără să-l bată de mână.
    // Calea are depoul în ea: /repartizare/<depou>/<an-lună>. Altfel foaia de
    // la autobuze ar suprascrie-o pe cea de la Dudești — o singură lună, un
    // singur fișier pentru toată rețeaua.
    case 'repartizare': {
      const luna = String(cerere.luna || '').match(/^\d{4}-\d{2}$/) ? cerere.luna : null;
      if (!luna) return { status: 400, corp: { ok: false, eroare: 'Luna trebuie scrisă ca 2026-08' } };

      const depou = String(cerere.depou || '').trim().toLowerCase();
      if (!DEPOURI.includes(depou)) {
        return { status: 400, corp: { ok: false, eroare: `Depou necunoscut: "${depou}". Scrie-l în fișier, la cheia "depou" (${DEPOURI.join(', ')}).` } };
      }

      const obj = (x) => (x && typeof x === 'object' && !Array.isArray(x)) ? x : {};
      // [7.4] rândurile goale (null) ar șterge oameni urcați de altcineva: un responsabil nu poate face asta
      const faraNul = (x) => cerere._dinRep ? Object.fromEntries(Object.entries(x).filter(([, v]) => v !== null && v !== undefined)) : x;
      const lunara  = faraNul(obj(cerere.lunara));
      const zilnica = obj(cerere.zilnica);
      const schimb  = faraNul(obj(cerere.schimb));
      const ore     = obj(cerere.ore);
      if (JSON.stringify(cerere).length > 3000000) return { status: 413, corp: { ok: false, eroare: 'Foaia e prea mare.' } };   // [7.4]

      const baza = `repartizare/${depou}/${luna}`;

      // [14.11] ce era pe foaie înainte, ca să știm pentru cine s-a schimbat ceva (vezi _daFoaie)
      let _daVechiLun = null; const _daVechiZl = {};
      const _daAzi = acumRo().data;
      const _daZile = Object.keys(zilnica).map(zi => { const mz = /^(\d{4})-(\d{1,2})-(\d{1,2})$/.exec(zi); return mz ? `${mz[1]}-${mz[2].padStart(2, '0')}-${mz[3].padStart(2, '0')}` : ''; }).filter(k => k && k.startsWith(luna + '-') && k >= _daAzi).sort().slice(0, 4);
      if (luna >= _daAzi.slice(0, 7) && cerere.faraAnunt !== true && (Object.keys(lunara).length || _daZile.length)) {
        try {
          _daVechiLun = (await getJSON(urlBroadcast(env, `${baza}/lunara.json`))) || {};
          for (const k of _daZile) _daVechiZl[k] = (await getJSON(urlBroadcast(env, `${baza}/zilnica/${k}.json`)).catch(() => null)) || {};
        } catch (e) { _daVechiLun = null; }
      }

      // [21.3] FOAIA PE JUMĂTATE DE LUNĂ (Alexandria, ianuarie 2027: doar zilele 1–15). Rândul omului se scrie întreg, deci foaia 16–31,
      // urcată separat, i-ar fi golit zilele 1–15. Zilele fără niciun cod pe toată foaia nu sunt ale ei: rămân cum erau urcate.
      const _nzL = new Date(Date.UTC(+luna.slice(0, 4), +luna.slice(5, 7), 0)).getUTCDate(), _peFoaie = new Set();
      const _celula = (L, z) => (L && typeof L === 'object' && L[z - 1]) || '';   // ziua 1 e la 0, și când Firebase dă rândul ca obiect
      for (const L of Object.values(lunara)) for (let z = 1; z <= _nzL; z++) if (String(_celula(L, z)).trim()) _peFoaie.add(z);
      const _partiala = cerere.inlocuieste !== true && _peFoaie.size > 0 && _peFoaie.size < _nzL;
      if (_partiala) {
        let vechi = _daVechiLun;
        if (!vechi) { try { vechi = (await getJSON(urlBroadcast(env, `${baza}/lunara.json`))) || {}; } catch (e) { return { status: 502, corp: { ok: false, eroare: 'Nu am putut citi zilele deja urcate pe luna asta, deci nu am schimbat nimic. Mai încearcă o dată.' } }; } }
        for (const nr of Object.keys(lunara)) {
          if (!lunara[nr] || !vechi[nr]) continue;
          lunara[nr] = Array.from({ length: 31 }, (_, i) => _celula(_peFoaie.has(i + 1) ? lunara[nr] : vechi[nr], i + 1));
        }
      }

      // Sub cupola „Autobuze" intră toate autobazele, iar foile nu vin de la
      // toate deodată — una e gata azi, alta peste trei zile. De aceea urcarea
      // ADAUGĂ peste ce există deja pentru luna aia: numerele de serviciu sunt
      // unice, deci foile nu se calcă. Cine e deja acolo rămâne.
      // Cu `inlocuieste: true` se șterge întâi tot, pentru cazul în care o foaie
      // a fost urcată greșit și trebuie refăcută luna de la zero.
      // [2.7] „Șterge întâi tot” cu o foaie goală ar fi golit luna pentru toți.
      if (cerere.inlocuieste === true && !Object.keys(lunara).length) {
        return { status: 400, corp: { ok: false, eroare: 'Foaia nu are niciun coleg — nu șterg luna.' } };
      }
      if (cerere.inlocuieste === true) {
        const rDel = await fetch(urlBroadcast(env, `${baza}.json`), { method: 'DELETE' });
        if (!rDel.ok) {
          const d = await rDel.text().catch(() => '');
          return { status: 502, corp: { ok: false, eroare: `Firebase ${rDel.status} ${d.slice(0, 120)}` } };
        }
      }

      // PATCH pe fiecare subnod: Firebase îmbină cheile noi cu cele existente.
      const scrie = async (cale, date, metoda) => {
        const r = await fetch(urlBroadcast(env, `${cale}.json`), {
          method: metoda, headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(date)
        });
        if (!r.ok) {
          const d = await r.text().catch(() => '');
          throw new Error(`Firebase ${r.status} ${d.slice(0, 120)}`);
        }
      };

      const zl = {};
      try {
        if (Object.keys(lunara).length)  await scrie(`${baza}/lunara`,  lunara,  'PATCH');
        // [3.0] autobazele de pe foaie (le recunoaște aplicația după ture): data urcării pe fiecare
        if (depou === 'autobuze' && cerere.baze && typeof cerere.baze === 'object') {
          const bz = {};
          for (const [k, n] of Object.entries(cerere.baze)) if (BAZA_RE.test(k) && Number(n) > 0) bz[k] = { urcat: Date.now(), n: Math.min(5000, Number(n) || 0), de: String(cerere._urcatDe || 'admin').slice(0, 40) };
          if (Object.keys(bz).length) await scrie(`${baza}/baze`, bz, 'PATCH');
        }
        if (Object.keys(schimb).length)  await scrie(`${baza}/schimb`,  schimb,  'PATCH');
        if (Object.keys(ore).length)     await scrie(`${baza}/ore`,     ore,     'PATCH');
        // Zilnica e pe zile, iar o zi urcată din nou trebuie să o înlocuiască
        // pe cea veche, nu să se amestece cu ea: PATCH pe fiecare zi în parte.
        // [7.4] Toate zilele într-o singură cerere (înainte una pe zi: peste ~40 se atingea limita de
        // cereri și foaia rămânea pe jumătate). Fiecare zi o ÎNLOCUIEȘTE pe cea veche (nu se amestecă),
        // iar cheile sunt aduse la forma pe care o caută aplicația: luna-ZZ, doar din luna foii.
        for (const zi of Object.keys(zilnica)) {
          const mz = /^(\d{4})-(\d{1,2})-(\d{1,2})$/.exec(zi); if (!mz) continue;   // [2.7] doar date
          const k = `${mz[1]}-${mz[2].padStart(2, '0')}-${mz[3].padStart(2, '0')}`;
          if (!k.startsWith(luna + '-') || Number(mz[3]) < 1 || Number(mz[3]) > 31) continue;
          zl[k] = obj(zilnica[zi]);
        }
        // [14.8] La „Autobuze” (și „Troleibuze”) toate autobazele stau în același nod. Înainte, zilele din zilnică
        // se ÎNLOCUIAU cu totul: foaia de la Vatra Luminoasă ștergea zilele cu două ture puse de foaia de la
        // Bujoreni (și invers), iar o repartizare zilnică a unei autobaze le-ar fi șters pe ale tuturor celorlalte
        // din ziua aceea. Acum se îmbină PE OM: fiecare foaie își scrie oamenii ei; cei de pe foaia lunară care
        // nu mai au nimic în zilnică într-o zi sunt scoși din ziua aceea (ca la o foaie corectată).
        if (depou === 'autobuze' || depou === 'troleibuze') {
          const cheieBuna = k => /^[A-Za-z0-9_-]{1,40}$/.test(k);
          const pe = {};
          let existente = {};
          if (Object.keys(lunara).length && cerere.inlocuieste !== true) {
            try { existente = (await getJSON(_urlShallow(env, `${baza}/zilnica.json`))) || {}; } catch (e) { existente = {}; }
          }
          for (const k of new Set([...Object.keys(zl), ...Object.keys(existente)])) {
            if (!/^\d{4}-\d{2}-\d{2}$/.test(k)) continue;
            const nou = zl[k] || {};
            for (const [nr, v] of Object.entries(nou)) if (cheieBuna(nr) && v !== undefined) pe[`${k}/${nr}`] = v;
            if (existente[k] && !(_partiala && !_peFoaie.has(Number(k.slice(8))))) for (const nr of Object.keys(lunara)) if (cheieBuna(nr) && !(nr in nou)) pe[`${k}/${nr}`] = null;
          }
          if (Object.keys(pe).length) await scrie(`${baza}/zilnica`, pe, 'PATCH');
        } else if (Object.keys(zl).length) await scrie(`${baza}/zilnica`, zl, 'PATCH');
        // [7.4] „urcat” se scrie ULTIMUL: telefoanele care verifică între timp nu iau o foaie pe jumătate
        await scrie(baza, { luna, depou, urcat: Date.now(), urcatDe: cerere._urcatDe || 'admin' }, 'PATCH');
      } catch (e) {
        return { status: 502, corp: { ok: false, eroare: String(e.message || e) } };
      }

      // [14.11] cei cu notificări, cărora li s-a schimbat ceva de azi încolo: cronul îi anunță dacă nu deschid aplicația
      let anuntati = 0;
      if (_daVechiLun) { try { anuntati = await _daFoaie(env, depou, luna, lunara, _daVechiLun, Object.fromEntries(_daZile.map(k => [k, zl[k] || {}])), _daVechiZl); } catch (e) {} }

      // Câți sunt în total după îmbinare — ca să vezi dacă s-au adunat foile
      let total = Object.keys(lunara).length;
      try {
        const rc = await fetch(_urlShallow(env, `${baza}/lunara.json`));
        if (rc.ok) {
          const d = await rc.json();
          if (d && typeof d === 'object') total = Object.keys(d).length;
        }
      } catch (e) {}

      return {
        status: 200,
        corp: {
          ok: true, luna, depou,
          oameni: Object.keys(lunara).length,
          total,
          zile: Object.keys(zl).length,
          schimbatLa: anuntati,
          inlocuit: cerere.inlocuieste === true
        }
      };
    }

    // ── Ștergerea unei repartizări urcate greșit ──
    case 'stergeRepartizare': {
      const luna = String(cerere.luna || '').match(/^\d{4}-\d{2}$/) ? cerere.luna : null;
      const depou = String(cerere.depou || '').trim().toLowerCase();
      if (!luna || !DEPOURI.includes(depou)) {
        return { status: 400, corp: { ok: false, eroare: 'Trebuie luna (2026-08) și depoul.' } };
      }
      const r = await fetch(urlBroadcast(env, `repartizare/${depou}/${luna}.json`), { method: 'DELETE' });
      if (!r.ok) {
        const d = await r.text().catch(() => '');
        return { status: 502, corp: { ok: false, eroare: `Firebase ${r.status} ${d.slice(0, 120)}` } };
      }
      return { status: 200, corp: { ok: true, luna, depou } };
    }

    // ── Cine n-a mai deschis aplicația ─────────────────────────
    // Pentru curățenie. Nu șterge nimic: doar strânge la un loc ce se știe
    // despre fiecare număr, ca să vezi pe cine are rost să scoți din bază.
    // Sursa pentru „ultima vizită" e stats/<nr>.ultimaVizita, scrisă o dată pe
    // zi de aplicație; cine n-a mai deschis-o de la v1.8 încoace n-are nimic
    // acolo și apare cu „necunoscut".
    case 'utilizatori': {
      let stats = null, push = null, backup = null, chei = null;
      try { stats = await getJSON(urlBroadcast(env, 'stats.json')); } catch (e) {}
      try { push  = await getJSON(urlBroadcast(env, 'push.json'));  } catch (e) {}
      // Fiecare salvare în cloud își notează momentul (`ts`). E singurul semn
      // de activitate pe care îl au și cei care n-au deschis niciodată o
      // versiune cu statistici. Citim tot nodul o dată, la cerere.
      try { backup = await getJSON(urlBroadcast(env, 'backup.json')); } catch (e) {}
      if (!backup) {
        try {
          const u = urlBroadcast(env, 'backup.json');
          chei = await getJSON(u + (u.includes('?') ? '&' : '?') + 'shallow=true');
        } catch (e) {}
      }

      const blocatiU = await citesteBlocati(env);
      const azi = Date.now();
      const aziRo = _ziRoIso(azi);
      const numere = new Set([
        ...Object.keys(stats  || {}),
        ...Object.keys(push   || {}),
        ...Object.keys(backup || chei || {})
      ]);

      const lista = [];
      for (const nr of numere) {
        const s = (stats  && stats[nr])  || null;
        const p = (push   && push[nr])   || null;
        const b = (backup && backup[nr]) || null;

        // Cea mai recentă urmă: vizita însemnată de aplicație sau salvarea în cloud
        let ultim = null;
        if (s && s.ultimaVizita) {
          const t = Date.parse(s.ultimaVizita + 'T12:00:00Z');
          if (!isNaN(t)) ultim = t;
        }
        const tsB = b ? (Number(b.ts) || Date.parse(b.updated || '') || null) : null;
        if (tsB && (!ultim || tsB > ultim)) ultim = tsB;
        // [14.6] „Acum câte zile” se socotește pe ZILE DE CALENDAR din România. Înainte se scădeau
        // ore din amiaza zilei (UTC): până la ora 14, cine intrase azi apărea „acum -1 zile”, iar
        // cine intrase ieri apărea „azi”.
        let ziUlt = (s && /^\d{4}-\d{2}-\d{2}$/.test(String(s.ultimaVizita || ''))) ? String(s.ultimaVizita) : null;
        const ziB = tsB ? _ziRoIso(tsB) : null;
        if (ziB && (!ziUlt || ziB > ziUlt)) ziUlt = ziB;

        lista.push({
          nr,
          zile: ziUlt ? Math.max(0, Math.round((Date.parse(aziRo + 'T00:00:00Z') - Date.parse(ziUlt + 'T00:00:00Z')) / 86400000)) : null,
          ultima: ziUlt,
          sursa: (s && s.ultimaVizita) ? (tsB && tsB > Date.parse(s.ultimaVizita + 'T12:00:00Z') ? 'salvare' : 'vizită') : (tsB ? 'salvare' : null),
          depot:     (s && s.depot)     || (b && Array.isArray(b.depots) && b.depots[0]) || null,
          platforma: (s && s.platforma) || null,
          instalat:  s ? s.instalat === true : null,
          versiune:  (s && s.versiune)  || null,
          baza:      (s && typeof s.baza === 'string' && s.baza) || null,   // [14.1] autobaza (la autobuze / troleibuze)
          sch:       (s && (Number(s.sch) === 1 || Number(s.sch) === 2)) ? Number(s.sch) : null,   // [15.04] schimbul ales în aplicație
          telefoane: p ? abonamentele(p).length : 0,
          areBackup: !!(b || (chei && chei[nr])),
          blocat: !!blocatiU[nr]
        });
      }
      lista.sort((a, b2) => (b2.zile === null ? 1e9 : b2.zile) - (a.zile === null ? 1e9 : a.zile));
      return { status: 200, corp: { ok: true, total: lista.length, lista } };
    }

    // ── [W-rezumat] Rezumatul bazei pentru statisticile din panou ──
    // De când regula Firebase pentru `backup` e închisă, panoul nu mai poate
    // citi direct lista programelor. Worker-ul citește cu FB_SECRET și trimite
    // doar rezumatul: câte zile are fiecare, ultima zi, depoul, când a salvat —
    // nu programele întregi.
    case 'rezumatBaza': {
      let backup = null, push = null;
      try { backup = await getJSON(urlBroadcast(env, 'backup.json')); } catch (e) {}
      try { push = await getJSON(urlBroadcast(env, 'push.json')); } catch (e) {}
      const chei = DEPOURI.map(d => 'p2026_' + d);
      const rezumat = {};
      for (const [nr, b] of Object.entries(backup || {})) {
        let zile = 0, ultima = null;
        const d = (b && b.data) || {};
        for (const k of chei) {
          if (!d[k]) continue;
          let o;
          try { o = typeof d[k] === 'string' ? JSON.parse(d[k]) : d[k]; } catch (e) { continue; }
          if (!o || typeof o !== 'object') continue;
          for (const zi of Object.keys(o)) {
            const v = o[zi];
            if (!v || typeof v !== 'object' || !v.t || v.t === 'gol') continue;
            zile++;
            if (/^\d{4}-\d{1,2}-\d{1,2}$/.test(zi) && (!ultima || zi > ultima)) ultima = zi;
          }
        }
        rezumat[nr] = {
          zile, ultima,
          depot: d.p2026_depot || (Array.isArray(b && b.depots) ? b.depots[0] : null) || null,
          updat: (b && (b.updated || b.updat)) || null,
          ts: (b && Number(b.ts)) || null
        };
      }
      const telefoane = {};
      for (const [nr, u] of Object.entries(push || {})) telefoane[nr] = abonamentele(u).length;
      return { status: 200, corp: { ok: true, backup: rezumat, push: telefoane } };
    }

    // ── Ștergerea completă a unui utilizator din bază ──
    // Curățenie: conturi de test, numere greșite (cineva a introdus numărul de
    // telefon în loc de cel de serviciu), colegi care n-au mai deschis aplicația.
    case 'stergeUtilizator': {
      const nr = nrSauCheie(cerere.nr);   // [14.1]
      if (!nr) return { status: 400, corp: { ok: false, eroare: 'Număr de serviciu lipsă' } };

      // [15.10] „Șterge complet” șterge și urmele: numele din chat, istoricul telefoanelor care au
      // încercat numărul („Telefoanele lui au mai folosit”), așteptarea, aprobarea, avertismentele
      const istChei = await getJSON(urlBroadcast(env, `istNr/${nr}.json`)).catch(() => null) || {};
      // ca la „Șterge-mi datele” din aplicație: conversația cu adminul, accesele, numele din chat, agenda, foile trimise
      try { await _stergeNr(env, nr, true); } catch (e) {}
      const cai = ['push', 'backup', 'backupIstoric', 'stats', 'proprietar', 'blocati',
        'istNr', 'istTel', 'mutaNr', AST, NRA, 'scosi', 'mutaDep', CHATN, 'agenda', OBS, VERIF, LEGIT_AST, LEGIT_REF, STERSE, 'telBlocNr', `limite/autoadd`];   // [15.25] și observațiile · [15.26] și urma ștergerii
      const sterse = [];
      const esuate = [];
      await Promise.all(cai.map(async (cale) => {
        try {
          const r = await fetch(urlBroadcast(env, `${cale}/${nr}.json`), { method: 'DELETE' });
          if (r.ok) sterse.push(cale.replace('adminJetoane/_chatNume', 'numele din chat')); else esuate.push(`${cale}:${r.status}`);
        } catch (e) { esuate.push(`${cale}:${e.message}`); }
      }));
      // numărul scos din istoricul fiecărui telefon care l-a încercat și din avertismentele lor
      await Promise.all(Object.keys(istChei).slice(0, 20).map(async k => {
        if (!/^[a-zA-Z0-9_-]{4,40}$/.test(k)) return;
        if (k[0] === 'd') {
          const h = k.slice(1);
          await _fbPut(env, `istDev/${h}/${nr}`, null).catch(() => {});
          await _fbPut(env, `alerteNr/d${h}/numere/${nr}`, null).catch(() => {});
          // avertismentul rămas cu un singur număr nu mai are rost
          const a = await getJSON(urlBroadcast(env, `alerteNr/d${h}.json`)).catch(() => null);
          if (a && Object.keys(a.numere || {}).length < 2 && !a.blocat) await _fbPut(env, `alerteNr/d${h}`, null).catch(() => {});
        } else await _fbPut(env, `istAmp/${k}/${nr}`, null).catch(() => {});
      }));
      if (Object.keys(istChei).length) sterse.push('istoricul telefoanelor');
      return { status: 200, corp: { ok: true, nr, sterse, esuate } };
    }

    // ── [W-copii] Copiile de siguranță ale unui număr ──
    case 'copiiBackup': {
      const nr = nrCurat(cerere.nr);
      if (!nr) return { status: 400, corp: { ok: false, eroare: 'Număr de serviciu lipsă' } };
      let toate = null;
      try { toate = await getJSON(urlBroadcast(env, `backupIstoric/${nr}.json`)); } catch (e) {}
      const copii = Object.keys(toate || {}).sort().reverse().map(zi => ({
        zi, zile: (toate[zi] && toate[zi].zile) || 0,
        salvatLa: (toate[zi] && toate[zi].ts) || null
      }));
      let curent = null;
      try { curent = await getJSON(urlBroadcast(env, `backup/${nr}/zile.json`)); } catch (e) {}
      return { status: 200, corp: { ok: true, nr, copii, zileAcum: curent } };
    }

    // ── [W-copii] Readucerea programului la o copie ──
    // Înainte de readucere, starea de acum se păstrează ca „<zi>-inainte",
    // ca readucerea să poată fi și ea anulată.
    case 'readuBackup': {
      const nr = nrCurat(cerere.nr);
      // [2.7] și copiile „…-inainte” (făcute înaintea unei readuceri) se pot readuce
      const zi = String(cerere.zi || '').trim();
      if (!nr || !/^\d{4}-\d{2}-\d{2}(-inainte(-\d+)?)?$/.test(zi)) return { status: 400, corp: { ok: false, eroare: 'Lipsește numărul sau ziua' } };
      let copie = null;
      try { copie = await getJSON(urlBroadcast(env, `backupIstoric/${nr}/${zi}.json`)); } catch (e) {}
      if (!copie || !copie.data) return { status: 404, corp: { ok: false, eroare: 'Nu există copia din ' + zi } };
      try {
        const acum = await getJSON(urlBroadcast(env, `backup/${nr}.json`));
        if (acum && acum.data) {
          await fetch(urlBroadcast(env, `backupIstoric/${nr}/${acumRo().data}-inainte-${Date.now() % 100000}.json`), {
            method: 'PUT', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(Object.assign({}, acum, { copiatLa: Date.now() }))
          });
        }
      } catch (e) { return { status: 503, corp: { ok: false, eroare: 'Nu am putut face copia de siguranță înainte. Încearcă din nou.' } }; }
      const nou = Object.assign({}, copie, { ts: Date.now(), dev: 'admin-readucere', updated: new Date().toISOString() });
      delete nou.copiatLa;
      // [v4.7] Zilele readuse primesc ora de acum: la îmbinarea cu un telefon
      // care încă are versiunea stricată, ele trebuie să câștige.
      const acumR = Date.now();
      for (const [k, v] of Object.entries(nou.data || {})) {
        if (!k.startsWith('p2026_') || typeof v !== 'string' || !v.startsWith('{')) continue;
        try {
          const o = JSON.parse(v);
          for (const z of Object.values(o)) if (z && typeof z === 'object') z._m = acumR;
          nou.data[k] = JSON.stringify(o);
        } catch (e) {}
      }
      const r = await fetch(urlBroadcast(env, `backup/${nr}.json`), {
        method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(nou)
      });
      if (!r.ok) {
        const d = await r.text().catch(() => '');
        return { status: 502, corp: { ok: false, eroare: `Firebase ${r.status} ${d.slice(0, 120)}` } };
      }
      return { status: 200, corp: { ok: true, nr, zi, zile: nou.zile || 0 } };
    }

    // ── Eliberarea unui număr, când colegul își schimbă telefonul ──
    case 'reseteazaDispozitiv': {
      const nr = nrCurat(cerere.nr);
      if (!nr) return { status: 400, corp: { ok: false, eroare: 'Număr de serviciu lipsă' } };
      const r = await fetch(urlBroadcast(env, `proprietar/${nr}.json`), { method: 'DELETE' });
      if (!r.ok) {
        const d = await r.text().catch(() => '');
        return { status: 502, corp: { ok: false, eroare: `Firebase ${r.status} ${d.slice(0, 120)}` } };
      }
      return { status: 200, corp: { ok: true, nr } };
    }

    // ── Încă un loc pe același număr (telefon + tabletă) ──
    case 'adaugaLoc': {
      const nr = nrCurat(cerere.nr);
      if (!nr) return { status: 400, corp: { ok: false, eroare: 'Număr de serviciu lipsă' } };

      let brut = null;
      try { brut = await getJSON(urlBroadcast(env, `proprietar/${nr}.json`)); } catch (e) { return { status: 503, corp: { ok: false, eroare: 'Nu am putut citi telefonele numărului. Încearcă din nou.' } }; }
      const { locuri, disp } = _normalizeaza(brut);
      const noiLocuri = Math.min(5, locuri + 1);

      const r = await fetch(urlBroadcast(env, `proprietar/${nr}.json`), {
        method: 'PUT', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ locuri: noiLocuri, disp })
      });
      if (!r.ok) return { status: 502, corp: { ok: false, eroare: 'Firebase ' + r.status } };
      return { status: 200, corp: { ok: true, nr, locuri: noiLocuri, ocupate: Object.keys(disp).length } };
    }

    // ── [v16.7] Scoaterea unui loc ──
    // Locurile se puteau doar adăuga. După ce eliberai un număr rămâneau
    // locurile libere de dinainte — iar un loc liber înseamnă că oricine poate
    // revendica numărul ăla. Acum se poate strânge la loc, dar nu sub câte
    // telefoane sunt deja înregistrate, ca să nu rămână cineva pe dinafară.
    case 'scoateLoc': {
      const nr = nrCurat(cerere.nr);
      if (!nr) return { status: 400, corp: { ok: false, eroare: 'Număr de serviciu lipsă' } };

      let brut = null;
      try { brut = await getJSON(urlBroadcast(env, `proprietar/${nr}.json`)); } catch (e) { return { status: 503, corp: { ok: false, eroare: 'Nu am putut citi telefonele numărului. Încearcă din nou.' } }; }
      const { locuri, disp } = _normalizeaza(brut);
      const ocupate = Object.keys(disp).length;
      const noiLocuri = Math.max(1, ocupate, locuri - 1);
      if (noiLocuri === locuri) {
        return { status: 200, corp: { ok: true, nr, locuri, ocupate,
          nota: ocupate >= locuri ? 'Toate locurile sunt ocupate.' : 'E deja un singur loc.' } };
      }

      const r = await fetch(urlBroadcast(env, `proprietar/${nr}.json`), {
        method: 'PUT', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ locuri: noiLocuri, disp })
      });
      if (!r.ok) return { status: 502, corp: { ok: false, eroare: 'Firebase ' + r.status } };
      return { status: 200, corp: { ok: true, nr, locuri: noiLocuri, ocupate } };
    }

    // ── Ce dispozitive are un număr ──
    case 'dispozitive': {
      const nr = nrCurat(cerere.nr);
      if (!nr) return { status: 400, corp: { ok: false, eroare: 'Număr de serviciu lipsă' } };
      let brut = null;
      try { brut = await getJSON(urlBroadcast(env, `proprietar/${nr}.json`)); } catch (e) { return { status: 503, corp: { ok: false, eroare: 'Nu am putut citi telefonele numărului. Încearcă din nou.' } }; }
      const { locuri, disp } = _normalizeaza(brut);
      return { status: 200, corp: { ok: true, nr, locuri, disp } };
    }

    // ── [v17.9] Copiile zilnice: ce avem și de când ──
    case 'arhive': {
      let index = null;
      try { index = await getJSON(_urlShallow(env, 'arhiva.json')); } catch (e) {}
      const date = Object.keys(index || {}).filter(d => /^\d{4}-\d{2}-\d{2}$/.test(d)).sort().reverse();
      // Pentru un număr anume spunem și câte zile are în fiecare copie —
      // așa se vede dintr-o privire de unde merită recuperat.
      const nr = nrCurat(cerere.nr);
      const lista = [];
      for (const d of date.slice(0, 20)) {
        const el = { data: d };
        if (nr) {
          try {
            const z = await getJSON(urlBroadcast(env, `arhiva/${d}/backup/${nr}/zile.json`));
            el.zile = (z === null || z === undefined) ? null : Number(z);
          } catch (e) { el.zile = null; }
        }
        lista.push(el);
      }
      return { status: 200, corp: { ok: true, lista } };
    }

    // Aduce înapoi programul unui coleg dintr-o copie. Backupul de acum se
    // pune deoparte întâi, ca recuperarea să nu strice și mai tare.
    case 'recupereaza': {
      const nr = nrCurat(cerere.nr);
      const data = String(cerere.data || '').slice(0, 10);
      if (!nr || !/^\d{4}-\d{2}-\d{2}$/.test(data)) {
        return { status: 400, corp: { ok: false, eroare: 'Lipsește numărul sau data' } };
      }
      let vechi = null;
      try { vechi = await getJSON(urlBroadcast(env, `arhiva/${data}/backup/${nr}.json`)); } catch (e) {}
      if (!vechi) return { status: 404, corp: { ok: false, eroare: `În copia din ${data} nu există nimic pentru ${nr}` } };

      try {
        const acum = await getJSON(urlBroadcast(env, `backup/${nr}.json`));
        if (acum) {
          await fetch(urlBroadcast(env, `arhiva/_inainteDeRecuperare/${nr}.json`), {
            method: 'PUT', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ ts: Date.now(), backup: acum })
          }).catch(() => {});
        }
      } catch (e) {}

      vechi.ts = Date.now();
      vechi.recuperatDin = data;
      // [2.7] Ca la „readuBackup”: zilele readuse primesc ora de acum, altfel
      // telefonul cu versiunea stricată le-ar pune la loc peste ele la prima salvare.
      const acumR = Date.now();
      for (const [k, v] of Object.entries(vechi.data || {})) {
        if (!k.startsWith('p2026_') || typeof v !== 'string' || !v.startsWith('{')) continue;
        try { const o = JSON.parse(v); for (const z of Object.values(o)) if (z && typeof z === 'object') z._m = acumR; vechi.data[k] = JSON.stringify(o); } catch (e) {}
      }
      const w = await fetch(urlBroadcast(env, `backup/${nr}.json`), {
        method: 'PUT', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(vechi)
      });
      if (!w.ok) return { status: 502, corp: { ok: false, eroare: 'Firebase ' + w.status } };
      return { status: 200, corp: { ok: true, nr, data, zile: Number(vechi.zile) || null } };
    }

    // ── [v16.8] Abonamentele la notificări ──
    // Fiecare adresă de site înseamnă alt abonament, iar reinstalările lasă
    // în urmă abonamente vechi care încă funcționează. Rezultatul: aceeași
    // notificare de două-trei ori. De aici le vezi și le cureți.
    case 'pushToate': {
      let tot = null;
      try { tot = await getJSON(urlBroadcast(env, 'push.json')); } catch (e) {}
      const lista = [];
      let abonamente = 0;
      for (const [nr, u] of Object.entries(tot || {})) {
        const subs = (u && u.subs && typeof u.subs === 'object') ? u.subs : {};
        const cate = Object.keys(subs).length + ((u && u.sub) ? 1 : 0);
        if (!cate) continue;
        let ultima = 0;
        for (const v of Object.values(subs)) {
          const t = Number(v && v.updat) || 0;
          if (t > ultima) ultima = t;
        }
        abonamente += cate;
        lista.push({ nr, cate, vechi: !!(u && u.sub), ultima });
      }
      lista.sort((a, b) => b.cate - a.cate || String(a.nr).localeCompare(String(b.nr)));
      return { status: 200, corp: { ok: true, numere: lista.length, abonamente, lista } };
    }

    // Curăță dublurile: pe fiecare număr rămâne doar cel mai nou abonament.
    // `nr` gol înseamnă „pe toate numerele".
    case 'pushCurata': {
      const doarNr = nrCurat(cerere.nr);
      let tot = null;
      try { tot = await getJSON(urlBroadcast(env, 'push.json')); } catch (e) {}
      let sterse = 0, atinse = 0;
      for (const [nr, u] of Object.entries(tot || {})) {
        if (doarNr && String(nr) !== String(doarNr)) continue;
        const subs = (u && u.subs && typeof u.subs === 'object') ? u.subs : {};
        const id = Object.keys(subs).filter(k => subs[k]);
        const inainte = sterse;
        // forma veche, fără id: [2.7] se șterge doar dacă omul are și abonamente noi
        if (u && u.sub && id.length) {
          await fetch(urlBroadcast(env, `push/${nr}/sub.json`), { method: 'DELETE' }).catch(() => {});
          sterse++;
        }
        if (id.length > 1) {
          id.sort((a, b) => (Number(subs[b] && subs[b].updat) || 0) - (Number(subs[a] && subs[a].updat) || 0));
          for (const vechi of id.slice(1)) {
            await fetch(urlBroadcast(env, `push/${nr}/subs/${vechi}.json`), { method: 'DELETE' }).catch(() => {});
            sterse++;
          }
        }
        if (sterse > inainte) atinse++;
      }
      return { status: 200, corp: { ok: true, sterse, numere: atinse } };
    }

    // Șterge tot abonamentul unui număr — omul nu mai primește notificări
    // până nu le repornește singur din aplicație.
    case 'pushStergeNr': {
      const nr = nrCurat(cerere.nr);
      if (!nr) return { status: 400, corp: { ok: false, eroare: 'Număr de serviciu lipsă' } };
      const r = await fetch(urlBroadcast(env, `push/${nr}.json`), { method: 'DELETE' });
      if (!r.ok) return { status: 502, corp: { ok: false, eroare: 'Firebase ' + r.status } };
      return { status: 200, corp: { ok: true, nr } };
    }

    // ── [v16.3] Agenda cu telefoanele colegilor ──
    // Stă aici, nu în aplicație. Până acum era scrisă în index.html, iar fișierul
    // e public: parola de la panou nu ajuta cu nimic, fiindcă ea decide ce se
    // afișează, nu ce se descarcă. Cazul ăsta e mai simplu decât restul — agenda
    // nu e a colegilor, e a lui: nimeni altcineva n-o primește, niciodată.
    case 'agenda': {
      let brut = null;
      try { brut = await getJSON(urlBroadcast(env, 'agenda.json')); } catch (e) {}
      const contacte = Object.entries(brut || {})
        .map(([nr, v]) => ({ nr, tel: (v && v.tel) || '', nume: (v && v.nume) || '' }))
        .sort((a, b) => String(a.nume).localeCompare(String(b.nume), 'ro'));
      return { status: 200, corp: { ok: true, contacte } };
    }

    // Scrierea agendei: se trimite lista întreagă și înlocuiește ce era.
    case 'agendaScrie': {
      const contacte = Array.isArray(cerere.contacte) ? cerere.contacte : null;
      if (!contacte) return { status: 400, corp: { ok: false, eroare: 'Lipsește lista' } };
      const obiect = {};
      for (const c of contacte.slice(0, 2000)) {
        const nr = nrCurat(c && c.nr);
        if (!nr) continue;
        obiect[nr] = {
          tel:  String((c && c.tel)  || '').replace(/[^0-9+ ]/g, '').slice(0, 20),
          nume: String((c && c.nume) || '').trim().slice(0, 80)
        };
      }
      const r = await fetch(urlBroadcast(env, 'agenda.json'), {
        method: 'PUT', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(obiect)
      });
      if (!r.ok) return { status: 502, corp: { ok: false, eroare: 'Firebase ' + r.status } };
      return { status: 200, corp: { ok: true, cate: Object.keys(obiect).length } };
    }

    // [15.25] Numele unui singur coleg, scris din fișa lui. Nu atinge telefonul
    // din agendă și nici ceilalți colegi (agendaScrie înlocuiește tot).
    case 'agendaNume': {
      const nr = nrCurat(cerere.nr);
      if (!nr) return { status: 400, corp: { ok: false, eroare: 'Lipsește numărul' } };
      const nume = String(cerere.nume || '').replace(/\s+/g, ' ').trim().slice(0, 80);
      await _fbPatch(env, `agenda/${nr}`, { nume });
      return { status: 200, corp: { ok: true, nr, nume } };
    }

    // [16.10] ✅ Verificat cu legitimația: data, cine a verificat, o notă. „da: false” scoate verificarea.
    case 'verifScrie': {
      const nr = nrCurat(cerere.nr);
      if (!nr) return { status: 400, corp: { ok: false, eroare: 'Lipsește numărul' } };
      const v = cerere.da === false ? null : { la: Date.now(), de: String(cerere.de || 'admin').replace(/[\u0000-\u001f]/g, ' ').trim().slice(0, 40),
        nota: String(cerere.nota || '').replace(/[\u0000-\u001f]/g, ' ').trim().slice(0, 200) };
      await _fbPut(env, `${VERIF}/${nr}`, v);
      if (v) await _scosReadu(env, nr).catch(() => 0);   // [21.6]
      return { status: 200, corp: { ok: true, nr, verif: v } };
    }
    // [16.12] 🪪 legitimații: setări, lista celor trimise la admin, poza, decizia
    case 'legitSetari': {
      const cfg = await _legitCfg(env);
      if (cerere.stare !== undefined) {
        if (!['oprit', 'test', 'toti'].includes(cerere.stare)) return { status: 400, corp: { ok: false, eroare: 'Stare necunoscută' } };   // [16.29] + pentru toți
        cfg.stare = cerere.stare;
      }
      if (cerere.termen !== undefined) {   // [16.30] 'AAAA-LL-ZZ' sau null (fără termen)
        if (cerere.termen === null || cerere.termen === '') delete cfg.termen;
        else if (/^\d{4}-\d{2}-\d{2}$/.test(String(cerere.termen))) cfg.termen = String(cerere.termen);
        else return { status: 400, corp: { ok: false, eroare: 'Data trebuie să fie AAAA-LL-ZZ' } };
      }
      if (cerere.zileNoi !== undefined) {   // [16.38] zilele de grație pentru cei noi: 0–14
        const z = Number(cerere.zileNoi); if (!Number.isInteger(z) || z < 0 || z > 14) return { status: 400, corp: { ok: false, eroare: 'Zilele trebuie să fie între 0 și 14' } };
        cfg.zileNoi = z;
      }
      if (cerere.scoateDupa !== undefined) {   // [21.6] după câte zile de la blocare pot fi scoși cei neverificați
        if (![5, 10, 15].includes(Number(cerere.scoateDupa))) return { status: 400, corp: { ok: false, eroare: 'Alege 5, 10 sau 15 zile' } };
        cfg.scoateDupa = Number(cerere.scoateDupa);
      }
      if (Array.isArray(cerere.testeri)) { cfg.testeri = {}; cerere.testeri.map(nrCurat).filter(Boolean).slice(0, 300).forEach(n => cfg.testeri[n] = 1); }
      if (cerere.stare !== undefined || Array.isArray(cerere.testeri) || cerere.termen !== undefined || cerere.zileNoi !== undefined || cerere.scoateDupa !== undefined) { await _fbPut(env, LEGIT_CFG, cfg); _legitCfgMem = cfg; _legitCfgLa = Date.now(); }   // [16.29]
      return { status: 200, corp: { ok: true, cfg } };
    }
    // [21.6] ❗ cei neverificați: lista (doar citire) și scoaterea lor, câte 10 pe cerere
    case 'legitNever': {
      let N, st, cv, sc;
      try { [N, st, cv, sc] = await Promise.all([_legitNever(env, cerere.eu), getJSON(urlBroadcast(env, 'stats.json')), getJSON(urlBroadcast(env, `${CONV}.json`)).catch(() => null), getJSON(urlBroadcast(env, `${SCOSI}.json`))]); }
      catch (e) { return { status: 503, corp: { ok: false, eroare: 'Nu am putut citi lista. Încearcă din nou.' } }; }
      const lista = Object.entries(N.nev).map(([nr, x]) => {
        const s = (st || {})[nr] || {}, c = (cv || {})[nr], zS = /^\d{4}-\d{2}-\d{2}$/.test(String(s.ultimaVizita || '')) ? s.ultimaVizita : '', zT = x.ult ? _ziRoIso(x.ult) : '', u = zS > zT ? zS : zT;
        return { nr, zile: u ? Math.max(0, Math.round((Date.parse(N.azi) - Date.parse(u)) / 864e5)) : null, dep: String(s.depot || ''), baza: typeof s.baza === 'string' ? s.baza : '', tel: x.tel,
          ...(x.nou ? { nou: 1 } : {}), ...(x.elig ? { elig: 1 } : {}), ...(x.blocat ? { blocat: 1 } : {}), ...(c && Number(c.nouA || 0) > Number(c.cititA || 0) ? { scris: 1 } : {}) };
      });
      lista.sort((a, b) => (b.zile === null ? 1e9 : b.zile) - (a.zile === null ? 1e9 : a.zile));
      const S = Object.values(sc || {}).map(x => Number(x && x.la) || 0).filter(Boolean);
      return { status: 200, corp: { ok: true, pornit: N.pornit, dupa: N.dupa, deLa: N.deLa, deschis: N.pornit && N.azi >= N.deLa, toti: N.toti, lista,
        scosi: S.length, scosiPana: S.length ? _dataRoDin(Math.max(...S) + SCOSI_ZILE * 864e5) : null } };
    }
    case 'legitScoate': {
      const cer = [...new Set((Array.isArray(cerere.numere) ? cerere.numere : []).map(nrSauCheie).filter(Boolean))].slice(0, 10);
      if (!cer.length) return { status: 400, corp: { ok: false, eroare: 'Lipsesc numerele' } };
      let N, sc; const col = {};
      try {
        [N, sc] = await Promise.all([_legitNever(env, cerere.eu), getJSON(urlBroadcast(env, `${SCOSI}.json`))]);
        await Promise.all(['trimiteri', 'raportOre', 'mesajeAdmin'].map(async c => { col[c] = await getJSON(urlBroadcast(env, c + '.json')); }));
      } catch (e) { return { status: 503, corp: { ok: false, eroare: 'Nu am putut verifica lista. Nu s-a scos nimeni acum.' } }; }
      if (!N.pornit) return { status: 400, corp: { ok: false, eroare: 'Verificarea nu e obligatorie pentru toți.' } };
      if (N.azi < N.deLa) return { status: 400, corp: { ok: false, eroare: `Se poate abia din ${N.deLa.split('-').reverse().join('.')}.` } };
      const bune = cer.filter(n => N.nev[n] && N.nev[n].elig), scosi = [], esuate = [];
      for (let i = 0; i < bune.length; i += 5) await Promise.all(bune.slice(i, i + 5).map(async n => {
        try { await _scoateNeverificat(env, n, N.nev[n], !!(sc && sc[n]), col); scosi.push(n); } catch (e) { esuate.push(n); }
      }));
      return { status: 200, corp: { ok: true, scosi, esuate, sariti: cer.filter(n => !bune.includes(n)) } };
    }
    case 'legitLista': {
      const u = urlBroadcast(env, `${LEGIT_AST}.json`);
      const ch = await getJSON(u + (u.includes('?') ? '&' : '?') + 'shallow=true').catch(() => null) || {};
      const lista = await Promise.all(Object.keys(ch).slice(0, 100).map(async nr => {
        const [la, citit] = await Promise.all([getJSON(urlBroadcast(env, `${LEGIT_AST}/${nr}/la.json`)).catch(() => 0), getJSON(urlBroadcast(env, `${LEGIT_AST}/${nr}/citit.json`)).catch(() => null)]);
        return { nr, la: Number(la) || 0, citit: citit || {} };
      }));
      const v = await getJSON(urlBroadcast(env, `${VERIF}.json`)).catch(() => null) || {};
      const vs = Object.values(v).filter(x => x && x.la);
      // [16.17] și cine sunt: numărul, când, de cine (automat / numele adminului)
      const cine = Object.entries(v).filter(([, x]) => x && x.la).map(([nr, x]) => ({ nr, la: Number(x.la) || 0, de: String(x.de || ''),
        numeCard: String(x.numeCard || ''), numeCitit: String(x.numeCitit || ''), numeDe: String(x.numeDe || '') })).sort((a, b) => b.la - a.la);   // [16.18] + numele de pe legitimație
      const pr = await getJSON(_urlShallow(env, 'proprietar.json')).catch(() => null) || {};   // [16.30] câte numere sunt în aplicație
      return { status: 200, corp: { ok: true, lista: lista.sort((a, b) => a.la - b.la), cfg: await _legitCfg(env), cuNumar: Object.keys(pr).length,
        verificati: { total: vs.length, automat: vs.filter(x => x.de === 'automat').length, cine } } };
    }
    case 'legitPoza': {
      const nr = nrCurat(cerere.nr); if (!nr) return { status: 400, corp: { ok: false, eroare: 'Lipsește numărul' } };
      const p = await getJSON(urlBroadcast(env, `${LEGIT_AST}/${nr}/poza.json`)).catch(() => null);
      return { status: 200, corp: { ok: true, nr, poza: p || null } };
    }
    case 'legitDecide': {
      const nr = nrCurat(cerere.nr); if (!nr) return { status: 400, corp: { ok: false, eroare: 'Lipsește numărul' } };
      const d = String(cerere.decizie || '');
      if (!['ok', 'alta', 'nu'].includes(d)) return { status: 400, corp: { ok: false, eroare: 'Decizie necunoscută' } };
      const mesaj = d === 'ok' ? '' : _convText(cerere.mesaj).slice(0, 600);   // [16.60] mesajul adminului, îl vede colegul pe ecran
      // [16.31] telefonul care a trimis poza
      const [xa, pr] = await Promise.all([getJSON(urlBroadcast(env, `${LEGIT_AST}/${nr}.json`)).catch(() => null), getJSON(urlBroadcast(env, `proprietar/${nr}.json`)).catch(() => null)]);
      const { disp: Dp } = _normalizeaza(pr), devP = _legitDevDin(Dp, xa);
      let scoase = 0, scos = false;
      if (d === 'ok') {
        const v0 = await getJSON(urlBroadcast(env, `${VERIF}/${nr}/la.json`)).catch(() => null);
        await _fbPut(env, `${VERIF}/${nr}`, { la: Date.now(), de: String(cerere.de || 'admin').slice(0, 40), nota: 'legitimație verificată din poză' });
        await _scosReadu(env, nr).catch(() => 0);   // [21.6]
        if (cerere.nume) await _legitPuneNume(env, nr, cerere.nume, cerere.numeCitit, String(cerere.de || 'admin'));   // [16.18] numele scris de admin
        if (!v0 && devP) scoase = await _legitCurataNr(env, nr, devP, String(cerere.de || 'admin')).catch(() => 0);   // [16.31] ceilalți, neverificați, ies
      }
      else await _fbPut(env, `${LEGIT_REF}/${nr}`, { la: Date.now(), motiv: d, ...(mesaj ? { mesaj } : {}) });
      // [16.31] „🔒 Nu e el”: telefonul care a trimis poza iese de pe număr și nu mai poate intra singur pe el
      if (d === 'nu' && devP) {
        delete Dp[devP];
        const r = await fetch(urlBroadcast(env, `proprietar/${nr}.json`), { method: Object.keys(Dp).length ? 'PUT' : 'DELETE', headers: { 'Content-Type': 'application/json' },
          ...(Object.keys(Dp).length ? { body: JSON.stringify({ locuri: Math.max(1, Object.keys(Dp).length), disp: Dp }) } : {}) }).catch(() => null);
        scos = !!(r && r.ok);
        if (scos) {
          const acum = Date.now();
          await Promise.all([_fbPut(env, `scosi/${nr}/${devP}`, acum), _fbPut(env, `push/${nr}/subs/${devP}`, null),
            _fbPut(env, `${AST}/${nr}/${devP}`, { la: acum, respins: acum, motiv: 'legitimatie', ...(mesaj ? { mesaj } : {}) })].map(p => p.catch(() => {})));
          await _istTelNoteaza(env, nr, { fa: 'legitNu', plat: String((xa && xa.plat) || '').slice(0, 20), cine: String(cerere.de || 'admin').slice(0, 40) });
        }
      }
      await _fbPut(env, `${LEGIT_AST}/${nr}`, null);   // poza se șterge la orice decizie
      return { status: 200, corp: { ok: true, nr, decizie: d, scoase, scos } };
    }
    // [16.20] 📱 dispozitive noi intrate / cerute cu legitimația
    case 'dispLegitLista': {
      const ch = await getJSON(_urlShallow(env, `${DISP_LEG}.json`)).catch(() => null) || {};
      const lista = [], acum = Date.now();
      for (const nr of Object.keys(ch).slice(0, 60)) {
        const devs = await getJSON(_urlShallow(env, `${DISP_LEG}/${nr}.json`)).catch(() => null) || {};
        for (const dev of Object.keys(devs).slice(0, 6)) {
          const g = k => getJSON(urlBroadcast(env, `${DISP_LEG}/${nr}/${dev}/${k}.json`)).catch(() => null);
          const [la, citit, auto, numeVerif, numeOk, plat, refuz, reintrat] = await Promise.all(['la', 'citit', 'auto', 'numeVerif', 'numeOk', 'plat', 'refuz', 'reintrat'].map(g));
          if (refuz) continue;
          if (auto && acum - (Number(la) || 0) > 30 * 864e5) { await _fbPut(env, `${DISP_LEG}/${nr}/${dev}`, null).catch(() => {}); continue; }
          lista.push({ nr, dev, la: Number(la) || 0, citit: citit || {}, auto: !!auto, numeVerif: String(numeVerif || ''), numeOk: numeOk === null ? null : !!numeOk, plat: String(plat || ''), reintrat: Number(reintrat) || 0 });
        }
      }
      return { status: 200, corp: { ok: true, lista: lista.sort((a, b) => a.la - b.la) } };
    }
    case 'dispLegitPoza': {
      const nr = nrCurat(cerere.nr), dev = String(cerere.dev || '').replace(/[^a-zA-Z0-9-]/g, '').slice(0, 64);
      if (!nr || !dev) return { status: 400, corp: { ok: false, eroare: 'Lipsește numărul sau dispozitivul' } };
      return { status: 200, corp: { ok: true, poza: await getJSON(urlBroadcast(env, `${DISP_LEG}/${nr}/${dev}/poza.json`)).catch(() => null) } };
    }
    case 'dispLegitDecide': {
      const nr = nrCurat(cerere.nr), dev = String(cerere.dev || '').replace(/[^a-zA-Z0-9-]/g, '').slice(0, 64), d = String(cerere.decizie || '');
      if (!nr || !dev || !['da', 'nu', 'vazut', 'scoate'].includes(d)) return { status: 400, corp: { ok: false, eroare: 'Cerere greșită' } };
      const x = await getJSON(urlBroadcast(env, `${DISP_LEG}/${nr}/${dev}.json`)).catch(() => null);
      if (!x) return { status: 404, corp: { ok: false, eroare: 'Nu mai e în listă' } };
      const _pune = () => cerere.nume ? _legitPuneNume(env, nr, cerere.nume, (x.citit && x.citit.nume) || '', String(cerere.de || 'admin')).catch(() => null) : null;   // [16.36] numele scris de admin · [16.62] și la „Văzut, e bine”
      if (d === 'vazut') await _pune();
      if (d === 'da') {
        const a = await _dispAdauga(env, nr, dev, { plat: x.plat || '', inst: !!x.inst, amp: x.amp || '', ip: x.ip || '' }, x.adresa || '', 'legitAdmin', true);
        if (!a.ok) return { status: 502, corp: { ok: false, eroare: a.eroare || 'Nu s-a putut salva' } };
        await _fbPut(env, `${DISP_LEG}/${nr}/${dev}`, null);
        // [16.31] adminul a văzut legitimația lui pe dispozitivul nou: dacă numărul nu era verificat, acum e, iar cei de dinainte ies
        if (!(await getJSON(urlBroadcast(env, `${VERIF}/${nr}/la.json`)).catch(() => null))) {
          await _fbPut(env, `${VERIF}/${nr}`, { la: Date.now(), de: String(cerere.de || 'admin').slice(0, 40), nota: 'legitimație verificată din poză (dispozitiv nou)' }).catch(() => {});
          await _scosReadu(env, nr).catch(() => 0);   // [21.6]
          await _legitCurataNr(env, nr, dev, String(cerere.de || 'admin')).catch(() => 0);
        }
        await _pune();
      } else if (d === 'nu') await _fbPut(env, `${DISP_LEG}/${nr}/${dev}`, { refuz: Date.now() });   // dispozitivul vede „refuzat”
      else {
        if (d === 'scoate') {
          await fetch(urlBroadcast(env, `proprietar/${nr}/disp/${dev}.json`), { method: 'DELETE' }).catch(() => {});
          await _fbPut(env, `scosi/${nr}/${dev}`, Date.now()).catch(() => {});
        }
        await _fbPut(env, `${DISP_LEG}/${nr}/${dev}`, null);
      }
      return { status: 200, corp: { ok: true, nr, decizie: d } };
    }
    // [16.62] ✏️ adminul corectează numele de pe legitimație (citit greșit de aplicație)
    case 'legitNume': {
      const nr = nrCurat(cerere.nr); if (!nr) return { status: 400, corp: { ok: false, eroare: 'Lipsește numărul' } };
      const v = await getJSON(urlBroadcast(env, `${VERIF}/${nr}.json`)).catch(() => null);
      if (!(v && v.la)) return { status: 400, corp: { ok: false, eroare: 'Legitimația lui nu e verificată.' } };
      const n = await _legitPuneNume(env, nr, cerere.nume, v.numeCitit || v.numeCard || '', String(cerere.de || 'admin'));
      return n ? { status: 200, corp: { ok: true, nr, numeCard: n } } : { status: 400, corp: { ok: false, eroare: 'Scrie numele și prenumele.' } };
    }
    case 'verifLista': {
      const v = await getJSON(urlBroadcast(env, `${VERIF}.json`)).catch(() => null) || {};
      const lista = {}; for (const [nr, x] of Object.entries(v)) if (x && x.la) lista[nr] = { la: Number(x.la) || 0, de: x.de || '' };
      return { status: 200, corp: { ok: true, lista } };
    }

    // [15.25] Observațiile adminului despre un coleg: text liber, le vede doar el.
    case 'obsScrie': {
      const nr = nrCurat(cerere.nr);
      if (!nr) return { status: 400, corp: { ok: false, eroare: 'Lipsește numărul' } };
      const t = String(cerere.text || '').replace(/\r/g, '').trim().slice(0, 2000);
      await _fbPut(env, `${OBS}/${nr}`, t ? { t, la: Date.now() } : null);
      return { status: 200, corp: { ok: true, nr, gol: !t } };
    }

    // ── [v16.0] Privire de ansamblu: câte telefoane ține fiecare număr ──
    // Până acum te puteai uita doar număr cu număr, ceea ce nu ajută când vrei
    // să vezi starea întregului depou — de exemplu după mutarea pe alt domeniu,
    // când toate telefoanele capătă identitate nouă și numerele par ocupate.
    case 'toateDispozitivele': {
      let tot = null;
      try { tot = await getJSON(urlBroadcast(env, 'proprietar.json')); } catch (e) {}
      const lista = [];
      let telefoane = 0;
      for (const [nr, brut] of Object.entries(tot || {})) {
        const { locuri, disp } = _normalizeaza(brut);
        const cate = disp ? Object.keys(disp).length : 0;
        telefoane += cate;
        lista.push({ nr, cate, locuri });
      }
      lista.sort((a, b) => b.cate - a.cate || String(a.nr).localeCompare(String(b.nr)));
      return { status: 200, corp: { ok: true, numere: lista.length, telefoane, lista } };
    }

    // ── [v16.0] Golirea întregii evidențe de telefoane ──
    // Se șterge DOAR cine-ține-ce-număr. Programele, backupurile și
    // permisiunile stau în alte noduri și rămân neatinse. După asta, primul
    // telefon care scrie un număr îl revendică din nou, ca la început.
    case 'stergeToateDispozitivele': {
      const r = await fetch(urlBroadcast(env, 'proprietar.json'), { method: 'DELETE' });
      if (!r.ok) return { status: 502, corp: { ok: false, eroare: 'Firebase ' + r.status } };
      return { status: 200, corp: { ok: true } };
    }

    // ── Scoaterea unui singur dispozitiv ──
    case 'stergeDispozitiv': {
      const nr  = nrCurat(cerere.nr);
      const dev = String(cerere.dev || '').replace(/[^a-zA-Z0-9-]/g, '').slice(0, 64);
      if (!nr || !dev) return { status: 400, corp: { ok: false, eroare: 'Lipsește numărul sau dispozitivul' } };
      const r = await fetch(urlBroadcast(env, `proprietar/${nr}/disp/${dev}.json`), { method: 'DELETE' });
      if (!r.ok) return { status: 502, corp: { ok: false, eroare: 'Firebase ' + r.status } };
      await _fbPut(env, `scosi/${nr}/${dev}`, Date.now()).catch(() => {});   // [15.04] nu se readaugă singur
      return { status: 200, corp: { ok: true, nr, dev } };
    }

    // ── Telefonul de contact arătat pe ecranele de blocare/ocupat ──
    case 'contact': {
      const tel = String(cerere.tel || '').trim().slice(0, 30);
      const r = await fetch(urlBroadcast(env, 'config/contact.json'), {
        method: 'PUT', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(tel)
      });
      if (!r.ok) return { status: 502, corp: { ok: false, eroare: 'Firebase ' + r.status } };
      return { status: 200, corp: { ok: true, tel } };
    }

    // ── [v4.7] CĂUTARE: după număr de serviciu (bucăți din el) sau după nume ──
    // Numele vin din agendă; numerele din toate locurile în care apare cineva
    // (program salvat, statistică, notificări, telefoane înregistrate).
    case 'cauta': {
      const q = String(cerere.q || '').trim().slice(0, 40);
      if (!q) return { status: 400, corp: { ok: false, eroare: 'Scrie un număr sau un nume' } };
      const sh = async (cale) => {
        try { const u = urlBroadcast(env, cale + '.json'); return await getJSON(u + (u.includes('?') ? '&' : '?') + 'shallow=true') || {}; }
        catch (e) { return {}; }
      };
      const [b, st, pu, pr] = await Promise.all([sh('backup'), sh('stats'), sh('push'), sh('proprietar')]);
      let agenda = {}, stats = {};
      try { agenda = await getJSON(urlBroadcast(env, 'agenda.json')) || {}; } catch (e) {}
      try { stats = await getJSON(urlBroadcast(env, 'stats.json')) || {}; } catch (e) {}
      const blocatiC = await citesteBlocati(env);
      let chatN = {}; try { chatN = await getJSON(urlBroadcast(env, `${CHATN}.json`)) || {}; } catch (e) {}   // [4.2]
      let verifC = {}; try { verifC = await getJSON(urlBroadcast(env, `${VERIF}.json`)) || {}; } catch (e) {}   // [16.10]
      const toate = new Set([...Object.keys(b), ...Object.keys(st), ...Object.keys(pu), ...Object.keys(pr), ...Object.keys(agenda), ...Object.keys(chatN)]);
      const fara = x => String(x || '').toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '');
      const cifre = q.replace(/[^0-9]/g, '');
      const cuvinte = fara(q).split(/\s+/).filter(Boolean);
      const gasite = [];
      for (const nr of toate) {
        const nume = (agenda[nr] && agenda[nr].nume) || '';
        const dupaNr = cifre && cifre.length === q.replace(/\s/g, '').length && nr.includes(cifre);
        const dupaNume = !cifre && nume && cuvinte.every(c => fara(nume).includes(c));
        const cn = chatN[nr] || null, numeChat = cn ? [cn.nume, ...Object.values(cn.vechi || {})].filter(Boolean) : [];
        const dupaChat = !cifre && numeChat.some(x => cuvinte.every(c => fara(x).includes(c)));
        if (!dupaNr && !dupaNume && !dupaChat) continue;
        gasite.push({ nr, nume, chatNume: cn ? cn.nume || '' : '', depot: (stats[nr] && stats[nr].depot) || (cn && cn.dep) || null,
          areProgram: !!b[nr], areNotificari: !!pu[nr], blocat: !!blocatiC[nr], verificat: !!(verifC[nr] && verifC[nr].la), exact: nr === cifre });
      }
      gasite.sort((x, y) => (y.exact - x.exact) || x.nr.localeCompare(y.nr));
      return { status: 200, corp: { ok: true, total: gasite.length, lista: gasite.slice(0, 30) } };
    }

    // ── [v4.7] FIȘA COMPLETĂ a unui număr: tot ce se știe despre el ──
    case 'fisa': {
      const nr = nrSauCheie(cerere.nr);   // [14.1]
      if (!nr) return { status: 400, corp: { ok: false, eroare: 'Număr de serviciu lipsă' } };
      const ia = async (cale) => { try { return await getJSON(urlBroadcast(env, cale + '.json')); } catch (e) { return null; } };
      const [b, st, pu, prBrut, bl, ag, acc, obs, sters, verif] = await Promise.all([
        ia(`backup/${nr}`), ia(`stats/${nr}`), ia(`push/${nr}`), ia(`proprietar/${nr}`),
        ia(`blocati/${nr}`), ia(`agenda/${nr}`), ia(`acces/${nr}`), ia(`${OBS}/${nr}`), ia(`${STERSE}/${nr}`), ia(`${VERIF}/${nr}`)   // [15.25] observațiile adminului · [15.26] ștergerea singur · [16.10] verificat
      ]);
      let copii = {};
      try { const u = urlBroadcast(env, `backupIstoric/${nr}.json`); copii = await getJSON(u + (u.includes('?') ? '&' : '?') + 'shallow=true') || {}; } catch (e) {}

      // Programul, PE DEPOURI. [v4.8] Telefonul ține programul fiecărui depou pe
      // care s-a completat ceva — teste, programe văzute de la colegi cu versiuni
      // vechi — și toate ajung în backup. Adunate la un loc, dădeau cifre fără
      // sens (585 de zile, câte 3 intrări pe zi). Acum fiecare depou separat, iar
      // fișa îl pune în față pe cel în care lucrează omul.
      const iso = k => { const p = k.split('-').map(Number); return p.length === 3 ? `${p[0]}-${String(p[1]).padStart(2, '0')}-${String(p[2]).padStart(2, '0')}` : ''; };
      const acum = acumRo().data;                         // AAAA-LL-ZZ, ora României
      const program = { depouri: {}, depotLucru: null };
      const d = (b && b.data) || {};
      for (const dep of DEPOURI) {
        const k = 'p2026_' + dep;
        if (!d[k]) continue;
        let o; try { o = typeof d[k] === 'string' ? JSON.parse(d[k]) : d[k]; } catch (e) { continue; }
        if (!o || typeof o !== 'object') continue;
        const x = { zile: 0, prima: null, ultima: null, luni: {}, ultimaModificare: null };
        for (const [zi, v] of Object.entries(o)) {
          if (!v || typeof v !== 'object' || !v.t || v.t === 'gol') continue;
          const z = iso(zi); if (!z) continue;
          x.zile++;
          const luna = z.slice(0, 7); x.luni[luna] = (x.luni[luna] || 0) + 1;
          if (!x.prima || z < x.prima) x.prima = z;
          if (!x.ultima || z > x.ultima) x.ultima = z;
          const m = Number(v._m) || 0; if (m && (!x.ultimaModificare || m > x.ultimaModificare)) x.ultimaModificare = m;
        }
        if (x.zile) program.depouri[dep] = x;
      }
      // [2.5.1] Depoul în care lucrează: repartizarea pe care apare, apoi cele
      // mai multe zile din ultimele 60, apoi marcajul telefonului (vezi _bkLucru).
      if (b) {
        try {
          const A = await _bkAnaliza(env, nr, b);
          program.depotLucru = A.lucru; program.motivLucru = A.motiv; program.peFoaie = A.peFoaie; program.copii = A.copii;
        } catch (e) {
          const L = _bkLucru(program.depouri, b.depotLucru || b.depotPropriu, []);
          program.depotLucru = L.lucru; program.motivLucru = L.motiv;
        }
      }

      // Notificări: pe câte telefoane, prin ce serviciu, ce setări
      let notificari = null;
      if (pu) {
        const serv = ep => { try { const h = new URL(ep).host; return /apple/.test(h) ? 'iPhone (Apple)' : /google|fcm/.test(h) ? 'Android (Google)' : /mozilla/.test(h) ? 'Firefox' : /windows|notify/.test(h) ? 'Windows' : h; } catch (e) { return '?'; } };
        const tel = abonamentele(pu).map(x => ({ id: x.id, serviciu: serv(x.sub && x.sub.endpoint) }));
        const ture = Array.isArray(pu.ture) ? pu.ture : [];
        notificari = {
          telefoane: tel, pushDin: pu.pushDin || null, updat: pu.updat || null, depot: pu.depot || null,
          notifSeara: !!pu.notifSeara, oraSeara: Number.isFinite(Number(pu.oraSeara)) ? Number(pu.oraSeara) : null,
          chatMute: pu.chatMute === true, chatSeen: pu.chatSeen || null,
          ture: ture.length, urmatoareaTura: ture.filter(t => t && t.data >= acum).sort((a, b2) => (a.data + a.start).localeCompare(b2.data + b2.start))[0] || null,
          ultimaAlerta: Array.isArray(pu.trimise) ? pu.trimise[pu.trimise.length - 1] : (pu.trimis || null),
          searaTrimis: pu.searaTrimis || null, broadcastNotificat: pu.broadcastNotificat || null
        };
      }
      const { locuri, disp } = _normalizeaza(prBrut);
      const permise = Object.entries(acc || {}).filter(([, v]) => v && v.stare === 'da').map(([cheie, v]) => ({ cheie, cine: v.cine || '', tip: v.tip || '', nume: v.nume || '', raspuns: v.raspuns || v.creat || null }));
      const asteapta = Object.values(acc || {}).filter(v => v && v.stare === 'asteapta').length;
      // [16.1] telefoanele blocate (fără număr) care au folosit numărul ăsta
      const telBlocate = [];
      try {
        const tb = await getJSON(urlBroadcast(env, `telBlocNr/${nr}.json`)).catch(() => null) || {};
        for (const h of Object.keys(tb).slice(0, 6)) {
          const v = await getJSON(urlBroadcast(env, `blocatiDisp/${h}.json`)).catch(() => null);
          if (v && v.tel) telBlocate.push({ h, numere: Array.isArray(v.numere) ? v.numere : [], la: Number(v.la) || 0, auto: !!v.auto, de: v.de || '', motiv: v.motiv || '', plat: v.plat || '' });
        }
      } catch (e) {}
      const setari = {};
      for (const k of ['p2026_depot', 'p2026_sch', 'p2026_chatname', 'p2026_push_on', 'p2026_notif_maine', 'p2026_reminder_active']) if (d[k] !== undefined) setari[k.replace('p2026_', '')] = d[k];

      return { status: 200, corp: { ok: true, nr,
        nume: (ag && ag.nume) || '', tel: (ag && ag.tel) || '',
        obs: (obs && obs.t) ? { t: String(obs.t), la: Number(obs.la) || 0 } : null,   // [15.25]
        verif: (verif && verif.la) ? { la: Number(verif.la) || 0, de: String(verif.de || ''), nota: String(verif.nota || ''), numeCard: String(verif.numeCard || ''), numeDe: String(verif.numeDe || '') } : null,   // [16.62] + numele de pe legitimație   // [16.10]
        sters: (sters && sters.la) ? { la: Number(sters.la), dep: sters.dep || '', tel: sters.tel || '', nume: sters.nume || '', telefoane: Object.keys(sters.h || {}).length } : null,   // [15.26]
        chat: await getJSON(urlBroadcast(env, `${CHATN}/${nr}.json`)).catch(() => null),   // [4.2] numele din chat
        exista: !!(b || st || pu || prBrut || ag),
        backup: b ? { ts: Number(b.ts) || null, updated: b.updated || null, dev: b.dev || null, depotPropriu: b.depotPropriu || null,
          depotLucru: b.depotLucru || null, depots: b.depots || [], zile: b.zile || 0, setari } : null,
        program, statistica: st || null, notificari,
        dispozitive: { locuri, lista: Object.entries(disp).map(([id, v]) => ({ id, la: (v && v.la) || null, ultima: (v && v.ultima) || null, adresa: (v && v.adresa) || null })) },
        blocat: bl || null, telBlocate, acces: { permise, asteapta },
        copii: Object.keys(copii).sort().reverse()
      } };
    }

    // [v11.9] Programul unui om, zi cu zi, ca să-l vezi din panoul de admin.
    // Doar cheile de program (p2026_<depou>) din backup — nimic altceva.
    case 'programBrut': {
      const nr = nrCurat(cerere.nr);
      if (!nr) return { status: 400, corp: { ok: false, eroare: 'Număr de serviciu lipsă' } };
      let b = null;
      try { b = await getJSON(urlBroadcast(env, `backup/${nr}.json`)); } catch (e) {}
      if (!b) return { status: 200, corp: { ok: true, nr, exista: false, depouri: {} } };
      const d = b.data || {};
      const depouri = {};
      for (const dep of DEPOURI) {
        const k = 'p2026_' + dep;
        if (!d[k]) continue;
        let o; try { o = typeof d[k] === 'string' ? JSON.parse(d[k]) : d[k]; } catch (e) { continue; }
        if (!o || typeof o !== 'object') continue;
        const zile = {};
        for (const [zi, v] of Object.entries(o)) if (v && typeof v === 'object' && v.t && v.t !== 'gol') zile[zi] = v;
        if (Object.keys(zile).length) depouri[dep] = zile;
      }
      // [2.5.1] aceeași regulă ca în fișă, ca să se deschidă depoul unde lucrează de fapt
      let lucru = null;
      try { lucru = (await _bkAnaliza(env, nr, b)).lucru; } catch (e) {}
      return { status: 200, corp: { ok: true, nr, exista: true, ts: Number(b.ts) || null,
        depotLucru: lucru || b.depotLucru || b.depotPropriu || d.p2026_depot || null, sch: d.p2026_sch || null, depouri } };
    }

    case 'blocati': {
      const lista = await citesteBlocati(env);
      return { status: 200, corp: { ok: true, blocati: lista } };
    }

    default:
      return { status: 400, corp: { ok: false, eroare: 'Acțiune necunoscută: ' + cerere.actiune } };
  } })();

  // [4.1] Rezolvate recent
  if (_rezCtx && rez && rez.status === 200) await _rezScrie(env, _rezCtx, adm2);
  // [2.3] Ce a făcut adminul 2 rămâne scris (doar ce a reușit și a schimbat ceva).
  if (adm2 && rez && rez.status === 200 && !ADM2_CITIRE.has(cerere.actiune)) {
    await _adm2Scrie(env, adm2.nr, cerere);
  }
  return rez;
}
