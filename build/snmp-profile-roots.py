"""Development tool: after profile changes, writes ProfileRoots (exactly the OIDs read) and the profile blocks into
src/ItDoku.Transports/Snmp/SafeSnmp.cs. Run the tests afterwards (DeviceProfileTests checks both).
Usage (in the repository root folder): python -I build/snmp-profile-roots.py .
Note: completely replaces the block after the comment "From the device profiles" in DeniedRoots."""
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
# Leave out blocks that are already below another block.
dk = sorted(denied, key=key)
kept = [d for d in dk if not any(d != o and d.startswith(o + '.') for o in dk)]
bad = [u for u in used if any(u == d or u.startswith(d + '.') for d in kept)]
if bad: raise SystemExit('Profile reads blocked OIDs: ' + ', '.join(bad))
nonvendor = [u for u in used if not u.startswith('1.3.6.1.4.1.')]
if nonvendor: raise SystemExit('Non-vendor object in profile: ' + ', '.join(nonvendor))
def esc(s): return s.replace('\\', '/').replace('"', "'")
roots = ''.join(f'        "{u}", // {esc(used[u])}\n' for u in sorted(used, key=key))
den = ''.join(f'        "{d}", // {esc(denied[d])}\n' for d in kept)
p = os.path.join(root, 'src/ItDoku.Transports/Snmp/SafeSnmp.cs')
s = open(p, encoding='utf-8', newline='').read(); crlf = '\r\n' in s; s = s.replace('\r\n', '\n')
a = '    internal static IReadOnlyList<string> ProfileRoots { get; } =\n    [\n'
i = s.index(a) + len(a); j = s.index('    ];', i)
s = s[:i] + roots + s[j:]
marker = '        "1.3.6.1.6.3", // SNMP framework: communities, USM users, VACM\n'
i = s.index(marker) + len(marker); j = s.index('    ];', i)
s = s[:i] + '\n        // From the device profiles (researched per vendor; effect on reading, secrets, control):\n' + den + s[j:]
open(p, 'w', encoding='utf-8', newline='').write(s.replace('\n', '\r\n') if crlf else s)
print(len(used), 'allowed,', len(kept), 'blocked (of', len(denied), ')')
