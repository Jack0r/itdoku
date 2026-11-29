"""Entwicklungswerkzeug: trägt nach Profiländerungen ProfileRoots (genau die gelesenen OIDs) und die Profil-Sperren
in src/ItDoku.Transports/Snmp/SafeSnmp.cs ein. Danach Tests laufen lassen (DeviceProfileTests prüft beides).
Aufruf (im Repository-Wurzelordner): python -I build/snmp-profile-roots.py .
Hinweis: Ersetzt den Block nach dem Kommentar „Aus den Geräteprofilen“ in DeniedRoots komplett."""
import json, os, re, sys
root = sys.argv[1]
prof_dir = os.path.join(root, 'src/ItDoku.Collectors/Snmp/Profiles')
used, denied = {}, {}
def key(o): return [int(x) for x in o.split('.')]
for f in sorted(os.listdir(prof_dir)):
    if not f.endswith('.json'): continue
    text = re.sub(r'^\s*//.*$', '', open(os.path.join(prof_dir, f), encoding='utf-8').read(), flags=re.M)
    p = json.loads(text)
    name = f[:-5]
    for v in p.get('values', []): used.setdefault(v['oid'], f"{name} {v['object']}")
    for t in p.get('tables', []):
        for c in t['columns']: used.setdefault(f"{t['entry']}.{c['column']}", f"{name} {c['object']}")
    if p['match'].get('probe'): used.setdefault(p['match']['probe'], f"{name} Probe")
    for d in p.get('denied', []): denied.setdefault(d['oid'], f"{name} {d['object']}: {d['reason']}")
# Sperren, die schon unter einer anderen Sperre liegen, weglassen.
dk = sorted(denied, key=key)
kept = [d for d in dk if not any(d != o and d.startswith(o + '.') for o in dk)]
bad = [u for u in used if any(u == d or u.startswith(d + '.') for d in kept)]
if bad: raise SystemExit('Profil liest gesperrt: ' + ', '.join(bad))
nonvendor = [u for u in used if not u.startswith('1.3.6.1.4.1.')]
if nonvendor: raise SystemExit('Nicht-Herstellerobjekt in Profil: ' + ', '.join(nonvendor))
def esc(s): return s.replace('\\', '/').replace('"', "'")
roots = ''.join(f'        "{u}", // {esc(used[u])}\n' for u in sorted(used, key=key))
den = ''.join(f'        "{d}", // {esc(denied[d])}\n' for d in kept)
p = os.path.join(root, 'src/ItDoku.Transports/Snmp/SafeSnmp.cs')
s = open(p, encoding='utf-8', newline='').read()
a = '    internal static IReadOnlyList<string> ProfileRoots { get; } =\n    [\n'
i = s.index(a) + len(a); j = s.index('    ];', i)
s = s[:i] + roots + s[j:]
marker = '        "1.3.6.1.6.3", // SNMP-Rahmen: Communities, USM-Benutzer, VACM\n'
i = s.index(marker) + len(marker); j = s.index('    ];', i)
s = s[:i] + '\n        // Aus den Geräteprofilen (je Hersteller recherchiert; Wirkung beim Lesen, Geheimnisse, Steuerung):\n' + den + s[j:]
open(p, 'w', encoding='utf-8', newline='').write(s)
print(len(used), 'Freigaben,', len(kept), 'Sperren (von', len(denied), ')')
