// ══════════════════════════════════════════════════════
// SERVICE WORKER — Program STB 2026+
// Funcții: Cache offline, Notificări tură, Widget zilnic
// ══════════════════════════════════════════════════════

const CACHE_NAME = 'stb-2026-v442';   // [23.9] „Tramvaiul tău” · [23.8] turul rămâne al vagonului · [23.7] linia 32 apare doar la Alexandria · [23.6] copiază / lipește ture · [23.5] indicatori din poză · [23.4] descărcarea mai multor fișiere · [23.3] radio redesenat · [23.2] iPhone: butoanele rapoartelor sub ceas · [23.1] felicitări din panou · [23.0] felicitarea de Anul Nou · [22.9] număr greșit: programul altuia nu mai rămâne · [22.8] foaia cu două rânduri: tura de sus · [22.7] notificări: pașii când telefonul nu întreabă · [22.6] verificarea notificărilor · [22.5] pornirea notificărilor · [22.4] PDF-urile cu textul dublu · [22.3] „Vezi ›” duce la foaia trimisă · [22.2] ecranul de blocare: conversația și fluturașul · [22.1] „Zile la rând” nu mai rămâne gol · [22.0] turele vagoanelor din GPS · [21.9] numele de pe legitimație · [21.8] echipajul în zilele de parc · [21.7] ecranul de blocare cu data · [21.6] scoaterea celor neverificați · [21.5] legitimația: fără alarmă falsă de la data pozei · [21.4] fără autobuze de Ilfov pe tramvaie · [21.3] repartizarea pe jumătate de lună · [21.2] raportul arată și Giurgiu – Faur · [21.1] linia 41: acces la Ghencea dimineața; traseele inexistente scoase din raport · [21.0] înapoi din detaliul unui capăt · [20.9] pagina Acasă pe tabletă · [20.8] tableta și km la „Depou ↔ capăt” · [20.7] notificările se pot opri și rămân oprite · [20.6] două vagoane ieșite deodată nu-și mai schimbă turele; vagonul ajuns pe linie nu mai apare că vine din depou · [20.5] vagonul care intră în depou și iese iar pe aceeași linie își păstrează tura · [20.4] Mers live arată și tramvaiele care vin din depou: tura, vagonul, unde și când intră pe linie, dacă intră înaintea ta · [20.3] Foi de parcurs: lista restrânsă pe depouri, căutarea tramvaiului sus și mai mare · [20.2] raportul din depou la capăt, aranjat pe depouri; Dudești fără liniile 11 și 23 și fără acces la C.F.R. Progresul · [20.1] raportul din depou la capăt: același drum pe două linii apare o singură dată, ieșirile prinse târziu nu mai intră (Victoria → Banu Manta) · [20.0] sosirea la capăt se notează și când STB dă vagonul pe altă linie (121, accesul la Banu Manta) · [19.9] vagonul intrat în depou nu mai apare pe linie în Mers live · [19.8] vagonul ieșit după-amiaza în locul altuia primește tura lui (327 pe 6/1) · [19.7] tramvaiele nu mai sar de pe un sens pe altul în Mers live (sensul se ia din mers); R apare mai repede, iar vagonul care se retrage nu mai dispare · [19.6] parc de sărbătoare: ziua copiată și alerta din telefon · [19.5] parc de sărbătoare: fără orele de la alt depou · [19.4] parc de sărbătoare: ore de weekend în zilele puse de admin · [19.3] minutele din depou la capăt: Victoria · [19.2] minutele din depou la capăt, fără capetele de la poartă · [19.1] Mers live: vagoanele la locul lor pe stații · [19.0] vagoanele prinse târziu de GPS își iau tura mai bine · [18.9] minutele din depou la capăt, vecinii inversați · [18.8] ture strict la rând între vagoanele sigure · [18.7] capătul de aseară nu mai intră în foaia de azi · [18.6] turele la rând și pe depouri · [18.5] tura după rândul de pe linie · [18.4] turele inversate, după ordinea pe linie · [18.3] tura la vagoanele cu ieșirea notată greșit · [18.2] fără troleibuze în turele tramvaielor · [18.1] devierile în Foi de parcurs · [18.0] un vagon, o singură linie în Mers live · [17.9] tura de dimineață, fără potriviri slabe · [17.8] tura la vagoanele ieșite târziu · [17.7] tura de dimineață, orice ordine la ieșire · [17.6] tura de dimineață reluată după-amiaza · [17.5] Mers live fără vehicule străine · [17.4] R / T mai sigure · [17.3] R = se retrage · [17.2] tura vagonului în Mers live · [17.1] legitimația pe prima pagină · [17.0] 417 = B15466 · [16.99] vagoanele după GPS · [16.98] Titan: 4, 7, 27 din ambele depouri · [16.97] Titan pe linii · [16.96] programul din aplicație în foile de parcurs · [16.95] ieșirea tramvaielor văzute abia pe linie · [16.94] calendarul zilelor în foile de parcurs · [16.93] retragerea de la capăt în depou · [16.92] capătul de la poarta depoului în raportul de acces · [16.91] schimbul omului și linia sosirilor în foile de parcurs · [16.90] linia 1 / 10 corectă în foile de parcurs · [16.89] turele după ordinea ieșirilor · [16.88] tura depoului propriu întâi · [16.87] turele Titan / București Noi în foile de parcurs · [16.86] foaia de parcurs după nr. de serviciu · [16.85] GPS la 30 s · [16.84] din depou la capăt pe ore · [16.83] foi de parcurs pe mai multe zile, nr. serviciu, din depou la capăt · [16.82] swipe pe Foi de parcurs · [16.81] foi de parcurs: plecarea sub sosire, schimburile despărțite · [16.80] foi de parcurs: capetele de la poarta depoului · [16.79] foi de parcurs: km corecți, o oprire la capăt · [16.78] foi de parcurs: fără manevrele din depou · [16.77] foi de parcurs: capetele de linie sigure · [16.76] foi de parcurs: linia și numărul corecte · [16.75] foi de parcurs: filtre, bife, PDF pe schimb · [16.74] fila „Foi de parcurs” în admin · [16.73] foaia de parcurs GPS · [16.72] live: numărul din TPBI · [16.71] live: fără numere dublate · [16.70] Repartiz. pe depouri și autobaze · [16.69] indicatori mai simpli · [16.68] pornire mai rapidă, cod curățat · [16.67] mai multe blocări · [16.66] schimbul ales de om · [16.65] fără știri pe Acasă · [16.64] radio · [16.63] ore pe linii · [16.62] corectarea numelui de pe legitimație · [16.61] numele din chat ținut minte · [16.60] mesajul adminului la „Nu e el” / „Altă poză” · [16.59] fundalul cu desene din chat · [16.58] pozele de sezon (iarnă) · [16.57] „telefon identic” al altui om nu mai e alertă · [16.56] răspunsul adminului către colegii în așteptare · [16.55] verificarea numerelor ține cont de legitimație   [16.54] 👥 pe același rând cu depoul și Admin   [16.53] depoul din antet ca buton, schimbarea și din meniu   [16.52] butonul „Mută-le la …” pentru turele de la altă autobază   // [16.51] cererea veche la admin se uită după 7 zile   // [16.50] detașarea se poate modifica   // [16.49] ecranul „Telefonul nu mai e recunoscut”   // [16.48] Colentina linia 5: acces la Aeroport Băneasa   // [16.47] ‹ › în fereastra zilei   // [16.46] lista telefoanelor respinse   // [16.45] anulează respingerea   // [16.44] numărul verde de pe legitimație   // [16.43] cardul tocit recunoscut   // [16.42] legitimația pozată de aproape   // [16.41] numărul albastru de pe cardul RATB   // [16.40] număr deja folosit: legitimația întâi   // (notele mai vechi: în istoria din GitHub)
// [v15.8] Caile erau scrise fix, cu /ProgramSTB/. Pe programstb.com aplicatia
// sta in radacina, deci nu exista acolo nimic: cache-ul ramanea gol, iar
// manifestul si service worker-ul nu se incarcau. Relativ merge pe ambele
// adrese — se socoteste fata de locul in care sta sw.js.
const CACHE_FILES = [
  './',
  './index.html',
  './manifest.json',
  './db.json',
  './Icons/icon-v2-192.png',   // [7.5] pictograma nouă
  './Icons/badge-v2-96.png',
  './Icons/fundal-alege-complet.jpg',  // [v18.6] fundalul cu butoanele Tramvai / Autobuz
  './Icons/banner-sus.jpg'             // [v19.12] poza din antet
];

// ── INSTALL: cache fișiere esențiale ──
self.addEventListener('install', e => {
  e.waitUntil(
    caches.open(CACHE_NAME).then(cache => {
      // [1.6] pagina de confidențialitate separat: dacă lipsește de pe site, nu strică restul
      cache.add('./confidentialitate.html').catch(() => {});
      // [2.7] Dacă pică un singur fișier, addAll nu păstrează nimic. Atunci le
      // luăm pe rând, ca măcar pagina să fie în copie.
      return cache.addAll(CACHE_FILES).catch(() => Promise.all(CACHE_FILES.map(u => cache.add(u).catch(() => {}))));
    })
  );
  self.skipWaiting();
});

// ── ACTIVATE: șterge cache vechi ──
self.addEventListener('activate', e => {
  e.waitUntil(
    // [2.7] Copiile vechi se șterg doar dacă cea nouă chiar are pagina aplicației.
    // Altfel, după o actualizare prinsă pe semnal slab, fără net rămânea ecran alb.
    caches.open(CACHE_NAME).then(c => c.match('./')).then(arePagina => arePagina ? caches.keys().then(keys =>
      Promise.all(keys.filter(k => k !== CACHE_NAME && k !== 'stb-push-meta').map(k => caches.delete(k)))   // [4.5] datele pentru reabonare rămân
    ) : null)
  );
  self.clients.claim();

  // Programează notificarea zilnică la activare
  scheduleDailyCheck();
});

// ── FETCH: network-first pentru HTML/JS, cache-first pentru rest ──
// ══════════════════════════════════════════════════════════════
// [v8.8] REȚEAUA NU MAI POATE ȚINE APLICAȚIA ÎNCHISĂ
//
// Până acum, pentru fișierele aplicației se cerea ÎNTÂI rețeaua, iar copia
// din telefon era folosită doar dacă cererea eșua. Problema: pe semnal prost
// cererea nu eșuează, ci atârnă — uneori un minut. În tot timpul ăla omul se
// uita la ecran alb, deși aplicația întreagă era deja în telefon.
//
// Acum punem rețeaua la întrecere cu un ceas. Dacă rețeaua nu răspunde în
// câteva secunde, pornim din copia locală și gata. Cererea de rețea NU e
// anulată: merge mai departe în fundal și, dacă ajunge, împrospătează copia
// pentru data viitoare. Deci: pornire instant acum, versiune nouă la
// următoarea deschidere.
// ══════════════════════════════════════════════════════════════
const RABDARE_RETEA = 3500;   // cât așteptăm rețeaua pentru fișierele aplicației
const RABDARE_DB    = 3000;   // pentru db.json (indicatoarele)

// [2.7] Copiile se țin sub adresa fără „?…”: înainte fiecare db.json?v=<timp>
// rămânea separat, iar fără net se lua mereu cel mai vechi.
function _cheie(req){ return req.url.split('#')[0].split('?')[0]; }
function _dinCache(req, cuPaginaPrincipala){
  return caches.match(_cheie(req)).then(c => c || caches.match(req, { ignoreSearch: true })).then(c => {
    if(c) return c;
    return cuPaginaPrincipala ? caches.match('./', { ignoreSearch: true }) : null;
  });
}

function reteaSauCopie(req, ms, cuPaginaPrincipala){
  return new Promise(resolve => {
    let raspuns = false;
    const dau = r => { if(!raspuns && r){ raspuns = true; resolve(r); } };

    const ceas = setTimeout(() => {
      if(raspuns) return;
      _dinCache(req, cuPaginaPrincipala).then(dau);
    }, ms);

    fetch(req).then(resp => {
      // Copia se împrospătează chiar dacă între timp am pornit din cache.
      // [2.7] Se păstrează doar răspunsurile bune (nu pagina de logare a unui
      // Wi-Fi, nu o eroare de server). La eroare dăm copia, dacă avem.
      const bun = resp && resp.ok && !resp.redirected && resp.type !== 'opaque';
      if(bun){
        const clona = resp.clone();
        caches.open(CACHE_NAME).then(c => c.put(_cheie(req), clona)).catch(()=>{});
      }
      clearTimeout(ceas);
      if((resp && resp.ok) || raspuns) return dau(resp);
      _dinCache(req, cuPaginaPrincipala).then(c => dau(c || resp));
    }).catch(() => {
      clearTimeout(ceas);
      if(raspuns) return;
      _dinCache(req, cuPaginaPrincipala).then(c => {
        if(c) dau(c);
        else if(!raspuns){ raspuns = true; resolve(Response.error()); }
      });
    });
  });
}

self.addEventListener('fetch', e => {
  if (e.request.method !== 'GET') return;
  // [12.5] Radioul (și orice alt sunet/video) merge direct la post: un flux fără sfârșit
  // trecut prin cache se bloca, iar cererile cu „Range” nu se pot servi din copie.
  if (e.request.destination === 'audio' || e.request.destination === 'video' || e.request.headers.has('range')) return;

  const url = e.request.url;
  // [v6.4] `start_url` are acum marcajul `?pwa=1` (ca telefonul să știe că
  // aplicația a pornit de pe ecran, nu din browser). Fără curățarea de mai jos,
  // adresa cu semnul de întrebare nu mai era „pagina principală": cădea pe
  // ramura cache-first, unde potrivirea se face exact, nu găsea nimic și
  // aplicația nu se mai deschidea fără internet.
  const urlCurat = url.split('?')[0].split('#')[0];
  // [v7.1] `manifest.json` trecea pe ramura cache-first, deci telefonul putea
  // citi luni la rând vechea variantă din memorie — iar manifestul e cel care
  // spune cum pornește aplicația (acum `standalone`). Îl luăm de pe net întâi,
  // cu copia locală drept plasă de siguranță.
  const isCore = urlCurat === self.registration.scope || urlCurat.includes('index.html')
              || urlCurat.includes('sw.js') || urlCurat.includes('manifest.json')
              || urlCurat.includes('confidentialitate.html');   // [1.6] textul paginii se poate schimba oricând

  // [FIX] db.json — rețea întâi, dar păstrăm ultima copie bună pentru offline
  if (url.includes('db.json') || url.includes('live.json')) {   // [5.4] și live.json: traseele/stațiile corectate ajung fără schimbarea cache-ului
    e.respondWith(reteaSauCopie(e.request, RABDARE_DB, false));
    return;
  }

  if (isCore) {
    // Network-first: încearcă rețeaua, fallback la cache dacă offline
    e.respondWith(reteaSauCopie(e.request, RABDARE_RETEA, true));
  } else {
    // Cache-first pentru resurse statice (fonturi, icoane etc.)
    e.respondWith(
      caches.match(e.request).then(cached => {
        return cached || fetch(e.request).then(resp => {
          if (resp && resp.status === 200 && url.startsWith(self.registration.scope)) {
            const clone = resp.clone();
            caches.open(CACHE_NAME).then(c => c.put(e.request, clone));
          }
          return resp;
        }).catch(() => cached);
      })
    );
  }
});

// ══════════════════════════════════════════════════════
// REMINDER TURĂ — primit de la aplicație
// ══════════════════════════════════════════════════════
let scheduledReminders = [];

self.addEventListener('message', e => {
  if (!e.data) return;

  if (e.data.type === 'SHOW_DAILY_NOTIF') {
    self.registration.showNotification(e.data.title || '📅 Program STB', {
      body: e.data.body || '',
      icon: './Icons/icon-v2-192.png',
      badge: './Icons/badge-v2-96.png',
      tag: 'daily-tura',
      renotify: true,
      vibrate: [100, 50, 100],
      data: { url: self.registration.scope }
    });
  }

  if (e.data.type === 'NOTIF_MAINE_ON') {
    self._notifMaine = true;
  }
  if (e.data.type === 'NOTIF_MAINE_OFF') {
    self._notifMaine = false;
  }
  if (e.data.type === 'TURA_MAINE_DATA') {
    self._turamaine = e.data.msg;
  }
  if (e.data.type === 'CANCEL_REMINDERS') {
    if (self._reminderTimers) {
      self._reminderTimers.forEach(t => clearTimeout(t));
      self._reminderTimers = [];
    }
    scheduledReminders = [];
  }

  if (e.data.type === 'SCHEDULE_REMINDERS') {
    const { ture, minBefore } = e.data;
    scheduledReminders = ture || [];

    // Anulează alarme vechi
    if (self._reminderTimers) {
      self._reminderTimers.forEach(t => clearTimeout(t));
    }
    self._reminderTimers = [];

    const now = Date.now();

    ture.forEach(tura => {
      const [h, m] = tura.start.split(':').map(Number);
      const [y, mo, d] = tura.date.split('-').map(Number);
      const turaDt = new Date(y, mo - 1, d, h, m, 0).getTime();
      // [FIX] înainte se folosea un singur minBefore global pentru toate turele,
      // deci setarea separată dimineață/seară era ignorată
      const mb = (typeof tura.minBefore === 'number' && tura.minBefore > 0) ? tura.minBefore : minBefore;
      const alertDt = turaDt - mb * 60000;
      const delay = alertDt - now;

      if (delay > 0 && delay < 48 * 3600 * 1000) {
        const t = setTimeout(() => {
          showTuraNotification(tura, mb);
        }, delay);
        self._reminderTimers.push(t);
      }
    });

    // Confirmă
    e.source && e.source.postMessage({ type: 'REMINDERS_SCHEDULED', count: ture.length });
  }
});

// ── Afișează notificare tură ──
async function showTuraNotification(tura, minBefore) {
  // Dacă aplicația e deschisă, trimite alert in-app
  const clients = await self.clients.matchAll({ type: 'window' });
  if (clients.length > 0) {
    clients.forEach(c => c.postMessage({
      type: 'SHOW_ALERT',
      turaStart: tura.start,
      minBefore: minBefore
    }));
    return; // Nu mai afișăm notificare browser dacă app e deschisă
  }

  const opts = {
    body: `Ora de plecare: ${tura.start}${tura.end ? ' → ' + tura.end : ''}\nPregătește-te!`,
    icon: './Icons/icon-v2-192.png',
    badge: './Icons/badge-v2-96.png',
    tag: 'tura-reminder-' + tura.date,
    renotify: true,
    requireInteraction: true,
    vibrate: [200, 100, 200, 100, 400],
    actions: [
      { action: 'open', title: '📅 Deschide program' },
      { action: 'dismiss', title: 'OK' }
    ],
    data: { url: self.registration.scope }
  };

  // Peste o oră, „1h 30m" se citește mai ușor decât „90 minute".
  const cat = minBefore >= 60
    ? `${Math.floor(minBefore / 60)}h${minBefore % 60 ? ' ' + (minBefore % 60) + 'm' : ''}`
    : `${minBefore} min`;

  self.registration.showNotification(
    `🚃 Tură în ${cat}`,
    opts
  );
}

// ══════════════════════════════════════════════════════
// NOTIFICARE ZILNICĂ — "tura de azi și mâine"
// Se trimite în fiecare dimineață la 07:00
// ══════════════════════════════════════════════════════
function scheduleDailyCheck() {
  const now = new Date();
  const next7am = new Date(now.getFullYear(), now.getMonth(), now.getDate(), 7, 0, 0);
  if (next7am <= now) next7am.setDate(next7am.getDate() + 1);
  const delay = next7am - now;

  setTimeout(() => {
    sendDailyUpdate();
    // Reprogramează pentru a doua zi
    setInterval(sendDailyUpdate, 24 * 3600 * 1000);
  }, delay);
}

async function sendDailyUpdate() {
  // Citește date din IndexedDB sau trimite mesaj la client
  const clients = await self.clients.matchAll({ type: 'window' });
  if (clients.length > 0) {
    // Aplicația e deschisă — trimite mesaj
    clients.forEach(c => c.postMessage({ type: 'DAILY_UPDATE_REQUEST' }));
  } else {
    // Aplicația e închisă — afișează notificare generică
    self.registration.showNotification('📅 Program STB 2026+', {
      body: 'Deschide aplicația să vezi tura de azi și mâine.',
      icon: './Icons/icon-v2-192.png',
      badge: './Icons/badge-v2-96.png',
      tag: 'daily-update',
      actions: [{ action: 'open', title: '📅 Deschide' }],
      data: { url: self.registration.scope }
    });
  }
}

// [FIX v4.5] Workerul trimitea în notificări adresa „/ProgramSTB/", rămasă de pe
// github.io. Pe programstb.com aplicația stă în rădăcină, deci atingerea unei
// notificări cu aplicația închisă deschidea o pagină inexistentă (404).
// Orice adresă din afara aplicației devine adresa aplicației.
function _adresaSigura(u){
  try{
    const sc = new URL(self.registration.scope);
    const x  = new URL(u || './', sc);
    // Doar pagina aplicației (cu eventuale ?parametri), nimic altceva.
    const ok = x.origin === sc.origin && (x.pathname === sc.pathname || x.pathname === sc.pathname + 'index.html');
    return ok ? x.href : sc.href;
  }catch(e){ return self.registration.scope; }
}

// ── Click pe notificare ──
self.addEventListener('notificationclick', e => {
  e.notification.close();

  if (e.action === 'dismiss') return;

  const url = _adresaSigura(e.notification.data && e.notification.data.url);

  e.waitUntil(
    self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then(clients => {
      // Dacă aplicația e deja deschisă, o focusează
      for (const client of clients) {
        if (client.url.startsWith(self.registration.scope) && 'focus' in client) {
          // [4.5] îi spunem și ce să deschidă (conversația cu adminul, chatul)
          try { if (url.indexOf('deschide=') > -1) client.postMessage({ type: 'DESCHIDE', url }); } catch (err) {}
          try { if (url.indexOf('disp=1') > -1) client.postMessage({ type: 'DISP' }); } catch (err) {}   // [16.26] aplicația deschisă arată codul / cererea
          return client.focus();
        }
      }
      // Altfel deschide o fereastră nouă
      if (self.clients.openWindow) {
        return self.clients.openWindow(url);
      }
    })
  );
});

// ── Push notifications (pentru viitor) ──
// ══════════════════════════════════════════════════════
// PUSH — notificări reale, care ajung și cu aplicația închisă.
// Sunt trimise de un job programat (GitHub Actions), nu de telefon,
// deci nu depind de faptul că aplicația e deschisă sau nu.
// ══════════════════════════════════════════════════════
self.addEventListener('push', e => {
  let data = {};
  try { data = e.data ? e.data.json() : {}; }
  catch(err) { data = { title: 'Program STB', body: e.data ? e.data.text() : '' }; }
  if (!data || typeof data !== 'object') data = { body: String(data == null ? '' : data) };   // [7.4] „null” sau un număr nu mai strică afișarea

  let title = data.title || '🚃 Program STB';
  const tag0 = data.tag || 'push-tura';
  // [11.8] Alerta de tură poate ajunge târziu (iPhone fără semnal, telefon închis):
  // „Tură în 2h” se recalculează acum, la afișare, din ora turei.
  if (/^tura-/.test(tag0) && Number(data.start) > 0) {
    const ramase = Math.round((Number(data.start) - Date.now()) / 60000);
    if (ramase > 0) title = '🚃 Tură în ' + (ramase >= 60 ? Math.floor(ramase / 60) + 'h' + (ramase % 60 ? ' ' + (ramase % 60) + 'm' : '') : ramase + ' min');
    else title = '🚃 Tura a început' + (data.ora ? ' la ' + data.ora : '') + ' (notificare întârziată)';
  }
  // [6.4] Chatul și alertele STB sună o singură dată până le deschizi (nu la
  // fiecare mesaj). Înainte fiecare mesaj din chat suna și vibra lung; când
  // chatul e aglomerat, Android scade singur volumul notificărilor aplicației
  // („cooldown”), și atunci și tura venea fără sunet.
  const discret = !!data.discret || tag0 === 'chat' || /^alerta-/.test(tag0);
  // [6.4] Tura: notificare NOUĂ de fiecare dată (nu actualizarea celei vechi),
  // ca telefonul s-o arate sus pe ecran, cu sunet. Pe cea veche a zilei o închidem.
  const tura = /^tura-/.test(tag0);
  const opts = {
    body: data.body || '',
    icon: './Icons/icon-v2-192.png',
    badge: './Icons/badge-v2-96.png',
    tag: tura ? tag0 + '-' + Date.now() : tag0,
    renotify: !discret,
    silent: false,
    requireInteraction: tura ? true : data.urgent !== false,
    vibrate: discret ? [120] : [300, 120, 300, 120, 600],
    actions: [
      { action: 'open', title: '📅 Deschide' },
      { action: 'dismiss', title: 'OK' }
    ],
    data: { url: _adresaSigura(data.url) }
  };

  e.waitUntil((async () => {
    // [16.26] cod / cerere pentru dispozitiv nou: dacă aplicația e deschisă, o arată pe loc (fără să apeși notificarea)
    if (/^dispc/.test(tag0)) {
      try { (await self.clients.matchAll({ type: 'window', includeUncontrolled: true })).forEach(c => c.postMessage({ type: 'DISP' })); } catch (err) {}
    }
    if (tura) {
      try {
        const vechi = await self.registration.getNotifications();
        vechi.forEach(n => { if (n.tag && n.tag.indexOf(tag0) === 0) n.close(); });
      } catch (err) {}
    }
    await self.registration.showNotification(title, opts);
  })());
});

// Dacă browserul reînnoiește abonamentul, îl re-salvăm în cloud.
// [4.5] Înainte se făcea doar dacă aplicația era deschisă în acel moment; cu
// aplicația închisă, notificările se opreau până la următoarea deschidere.
// Acum service worker-ul se reabonează singur și scrie abonamentul nou în cloud.
function _b64u8(b) {
  const p = '='.repeat((4 - b.length % 4) % 4), s = atob((b + p).replace(/-/g, '+').replace(/_/g, '/'));
  return Uint8Array.from([...s].map(c => c.charCodeAt(0)));
}
self.addEventListener('pushsubscriptionchange', e => {
  e.waitUntil((async () => {
    try {
      const clients = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
      clients.forEach(c => c.postMessage({ type: 'PUSH_RESUBSCRIBE' }));
      if (clients.length) return;   // aplicația deschisă se ocupă singură
    } catch(err) {}
    try {
      const r = await (await caches.open('stb-push-meta')).match('/push-meta');
      if (!r) return;
      const m = await r.json();
      if (!m || !m.nr || !m.fb) return;
      let sub = e.newSubscription || null;
      if (!sub) {
        const cheie = (e.oldSubscription && e.oldSubscription.options && e.oldSubscription.options.applicationServerKey) || _b64u8(m.vapid);
        sub = await self.registration.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: cheie });
      }
      // [15.05] prin worker (Firebase se închide pentru scrierile directe); aplicațiile vechi n-au `w` în meta
      if (m.w) await fetch(`${m.w}/push-telefon`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ op: 'sub', nr: m.nr, dev: m.dev || 'implicit', sub: JSON.parse(JSON.stringify(sub)) })
      });
      else await fetch(`${m.fb}/push/${m.nr}/subs/${m.dev || 'implicit'}.json`, {
        method: 'PUT', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ sub: JSON.parse(JSON.stringify(sub)), nume: 'telefon', updat: Date.now() })
      });
    } catch(err) {}
  })());
});
