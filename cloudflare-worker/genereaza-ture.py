#!/usr/bin/env python3
# [17.2] Calculul turelor din GPS (ce vagon face ce tură) stă în index.html, la „Foi de parcurs”.
# Serverul are nevoie de același calcul pentru Mers live, așa că blocul lui din src/index.js se copiază
# de aici, ca să nu existe două variante diferite. După orice schimbare la funcțiile din lista de mai jos:
#   python3 cloudflare-worker/genereaza-ture.py            rescrie blocul din src/index.js
#   python3 cloudflare-worker/genereaza-ture.py --verifica  doar spune dacă blocul e la zi
import os, re, sys

NUME = ['_TMP_DEP', '_linieK', 'SARB', 'getSarb', '_parcZi', 'repTipZi', '_normDepou', '_indPatchTabel', '_indIstoricPune', '_indAplicaUna',
        '_tempPentru', '_tempLinii', '_tempCache', '_tempTabel', '_tabelZiBaza', 'tabelZi', '_tabDep',
        '_gpsHM', '_gpsManevre', '_gpsBucle', '_gpsFaraIesire', '_gpsLinStraina', '_gpsTram', '_gpsTureZi', '_gpsCapN', '_GPS_DEP_SURSA', '_GPS_TITAN_LIN',
        '_gpsTuraProprie', '_gpsTuraDin', '_gpsAlocZi', '_gpsSchimburi']
INCEPUT, SFARSIT = '// >>> TURE-GPS (bloc generat din index.html cu genereaza-ture.py — nu se scrie de mână)', '// <<< TURE-GPS'

def bucata(linii, nume):
    poz = [i for i, l in enumerate(linii) if re.match(r'(async )?function ' + re.escape(nume) + r'\s*\(|(const|let) ' + re.escape(nume) + r'\s*=', l)]
    if len(poz) != 1: sys.exit(f'{nume}: găsit de {len(poz)} ori în index.html')
    i = poz[0]
    ad = lambda l: l.count('{') + l.count('(') + l.count('[') - l.count('}') - l.count(')') - l.count(']')
    if ad(re.sub(r'//.*$', '', linii[i])) <= 0: return linii[i]          # pe un singur rând
    for j in range(i + 1, len(linii)):
        if re.match(r'[}\])]+;?\s*(//.*)?$', linii[j]): return '\n'.join(linii[i:j + 1])
    sys.exit(f'{nume}: nu i-am găsit sfârșitul')

aici = os.path.dirname(os.path.abspath(__file__))
linii = open(os.path.join(aici, '..', 'index.html'), encoding='utf-8').read().split('\n')
cale = os.path.join(aici, 'src', 'index.js')
js = open(cale, encoding='utf-8').read()
a, b = js.find(INCEPUT), js.find(SFARSIT)
if a < 0 or b < a: sys.exit('lipsesc marcajele TURE-GPS din src/index.js')
nou = js[:a] + INCEPUT + '\n' + '\n'.join(bucata(linii, n) for n in NUME) + '\n' + js[b:]
if '--verifica' in sys.argv: sys.exit(0 if nou == js else 'Blocul TURE-GPS nu e la zi: rulează genereaza-ture.py')
open(cale, 'w', encoding='utf-8').write(nou)
print('la zi' if nou == js else 'bloc rescris')
