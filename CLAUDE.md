# Program STB — reguli de lucru

Aplicație web (PWA) pentru vatmani și șoferi STB: programul de lucru, orele, repartizarea, notificări.
Site: programstb.com (GitHub Pages, ramura `main`). Totul se scrie în română, pe înțeles.

## Fișiere
- `index.html` — toată aplicația (HTML + JS într-un singur fișier).
- `sw.js` — service worker (cache offline, notificări).
- `cloudflare-worker/src/index.js` — serverul (Cloudflare Worker). Se publică singur din GitHub la fiecare Merge pe `main`.
- `db.json`, `live.json` — date (indicatori, trasee). `manifest.json`, `Icons/` — PWA.
- `prezentare.html` — prezentarea pentru colegi (fără numele autorului). `director.html` — prezentarea pentru conducerea STB.

## Cum lucrăm
1. Modificările se fac pe ramura de lucru a sesiunii, niciodată direct pe `main`.
2. Se deschide un pull request spre `main`, cu descriere în română. Autorul apasă singur „Merge”.
3. După Merge, site-ul și worker-ul se actualizează singure.
4. La fiecare schimbare în aplicație:
   - crește `APP_VERSION` în `index.html` (ex. 16.0 → 16.1), cu o notă scurtă `[16.1] …` la începutul comentariului de pe aceeași linie;
   - crește `CACHE_NAME` în `sw.js` (ex. `stb-2026-v228` → `v229`), ca telefoanele să ia versiunea nouă;
   - comentariile din cod noi se marchează cu `// [16.1]`.
5. Verificare înainte de commit: `node --check cloudflare-worker/src/index.js` și verificarea sintaxei scripturilor din `index.html`; pornirea paginii în Chromium (Playwright) fără erori.
6. **Fără „lookbehind” în expresiile regulate** (`(?<=…)`, `(?<!…)`) în `index.html`: iPhone-urile cu iOS sub 16.4 nu-l cunosc și aplicația nu mai pornește deloc. Se verifică cu `grep -n "(?<[=!]" index.html` (trebuie să nu găsească nimic în cod).
7. Calculul turelor din GPS (`_gpsAlocZi`, `_gpsTram`, `_gpsTureZi`…) se scrie doar în `index.html`; serverul are o copie a lui, pentru Mers live. După orice schimbare acolo: `python3 cloudflare-worker/genereaza-ture.py` (cu `--verifica` spune doar dacă e la zi).

## Indicatorii de ore (din poze sau PDF)
Regulile date de autor — se aplică peste tot (tramvai și autobuz, zi de lucru și weekend):
1. **Indicatorii noi sunt definitivi**: valabili de la data de pe foaie până la următorii indicatori. Nu revin singuri la data „până la” scrisă pe foaie. Sunt **temporari doar când autorul spune explicit** că sunt temporari.
2. **Ce e pe foaie trebuie să fie și în aplicație.** Pentru fiecare linie de pe foaie, turele care lipsesc de pe foaie au fost scoase și se **șterg** (la autobuze `"scoate": true` în fișier; la tramvai `"liniiComplete": true`).
3. **Garaj / depou**: se compară ora de retragere a schimbului 1 cu ora de ieșire a schimbului 2.
   - aceeași oră → schimbul se face **la capăt de linie**;
   - oră diferită → schimbul 2 **iese din garaj / depou** (autobuz: `"g2": 1` pe tur; tramvai: `"d": true` la `s2`).
4. Se verifică fiecare tur: duratele calculate din ore trebuie să dea exact coloanele „sch 1” / „sch 2” de pe foaie. Dacă nu se potrivesc, s-a citit greșit o cifră.
5. „sâmbătă + duminică” scris pe foaie = aceleași ore la sâmbătă și duminică.
6. Foaie doar cu duminică / sărbătoare (fără sâmbătă): liniile care aveau sâmbăta aceleași ore ca duminica se schimbă în amândouă zilele; cele care diferă rămân cum erau. Aplicația face asta singură (din 23.6) și arată un buton „Nu, lasă sâmbăta cum era”.

### Citirea din poză (în aplicație, din 23.5)
Adminul poate încărca direct poza foii (Indicatori noi, editorul autobazei sau „📷 Citește poza” la fișierele primite). Codul: `PozInd` (găsește tabelele și citește căsuțele) și funcțiile `poza…` din `index.html`. Poza rămâne în telefon.
- Regula de bază: **nicio oră greșită fără întrebare**. Ce nu e confirmat (de sch 1 / sch 2, de mai multe citiri la fel sau de ora din aplicație) se întreabă; tururile care lipsesc de pe foaie se scot doar după ce confirmă omul.
- Iese același fișier ca mai jos, care trece prin „Revizuiește” și „Publică”. Nu se publică niciodată singur.

### Fișierul pentru autobuze (se încarcă din panou: ⏱ Indicatori → 📥 Indicatori noi)
```json
{ "tip": "ore-autobaza", "baza": "giurgiului", "de": "2026-11-21", "scoate": true,
  "sursa": "ce foaie e",
  "l": { "1/243": { "1": ["04:17", "12:57"], "2": ["12:57", "20:25"] } },
  "s": { }, "d": { } }
```
`l` = zi de lucru, `s` = sâmbătă, `d` = duminică. Cheia turului: `tur/linie`. Orele `HH:MM` (după miezul nopții: `00:13`).
Autobaza (`baza`) se află după turele existente în `db.json` → `autobuze._ore._baza`.

### Fișierul pentru tramvai
```json
{ "dep": "dudesti", "de": "2026-11-21", "liniiComplete": true,
  "zl": { "1/10": { "linie": "10", "s1": { "i": "05:00", "r": "13:00", "c": "capătul" }, "s2": { "i": "13:00", "r": "21:00", "c": "capătul" } } },
  "we": { } }
```
Pentru indicatori temporari (doar la cererea autorului) se adaugă `"pana": "AAAA-LL-ZZ"`.

## Pozele de sezon (antetul + ecranul „Alege tipul vehiculului”)
- Se schimbă singure după lună: `SEZOANE` la începutul `index.html` (iarnă = decembrie–februarie). Anotimpul fără poze proprii folosește pozele de bază `Icons/banner-sus.jpg` și `Icons/fundal-alege-complet.jpg`.
- Poze noi pentru un anotimp: `Icons/banner-sus-<sezon>.jpg` (~1200×404) și `Icons/fundal-alege-complet-<sezon>.jpg` (900×1350, raport 2:3).
- La poza mare se măsoară ramele Tramvai / Autobuz (procente din înălțime și lățime) și se trec în `rame`, ca butoanele invizibile să cadă peste ele; benzile Susține / Radio / FB se pun sub rama Autobuz.
- Proba: adresa cu `?sezon=vara` (sau `iarna`, `primavara`, `toamna`, `baza`).
