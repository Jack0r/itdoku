"""Entwicklungswerkzeug (nicht Teil des Programms): prüft SNMP-Geräteprofile gegen MIB-Dateien.
Objektname -> OID muss zur Profil-OID passen. Die MIB-Dateien liegen nicht im Repository (Lizenzen der Hersteller);
Quelle je Profil steht im Feld "source" (meist LibreNMS). Gleich benannte Objekte verschiedener MIBs: je Profil nur
mit dessen MIB-Dateien prüfen.
Aufruf: python -I build/snmp-mibcheck.py <mib-ordner...> -- <profil.json...>"""
import json, os, re, sys

BASE = {
    'iso': '1', 'org': '1.3', 'dod': '1.3.6', 'internet': '1.3.6.1', 'mgmt': '1.3.6.1.2', 'mib-2': '1.3.6.1.2.1',
    'private': '1.3.6.1.4', 'enterprises': '1.3.6.1.4.1', 'transmission': '1.3.6.1.2.1.10',
    'ccitt': '0', 'joint-iso-ccitt': '2', 'snmpV2': '1.3.6.1.6', 'snmpModules': '1.3.6.1.6.3',
    'experimental': '1.3.6.1.3', 'system': '1.3.6.1.2.1.1', 'interfaces': '1.3.6.1.2.1.2', 'host': '1.3.6.1.2.1.25',
}
defs = {}
pat = re.compile(r'([A-Za-z][\w-]*)\s+(?:OBJECT-TYPE|OBJECT IDENTIFIER|MODULE-IDENTITY|OBJECT-IDENTITY|OBJECT-GROUP|NOTIFICATION-TYPE|NOTIFICATION-GROUP|MODULE-COMPLIANCE|AGENT-CAPABILITIES)\b(?:(?!::=).)*?::=\s*\{\s*([^}]*)\}', re.S)

def strip_comments(text):
    return '\n'.join(re.sub(r'--.*?(--|$)', '', line) for line in text.splitlines())

def load(path):
    try:
        text = open(path, encoding='utf-8', errors='replace').read()
    except OSError:
        return
    text = strip_comments(text)
    # IMPORTS-Listen enthalten Makronamen und würden den Abgleich verwirren.
    text = re.sub(r'(?<![\w-])IMPORTS(?![\w-]).*?;', ' ', text, flags=re.S)
    # Zeichenketten (DESCRIPTION) können ::= oder Schlüsselwörter enthalten.
    text = re.sub(r'"[^"]*"', '""', text)
    for m in pat.finditer(text):
        name, body = m.group(1), m.group(2).split()
        if name in ('SYNTAX', 'OBJECT'):
            continue
        defs.setdefault(name, []).append(body)

def resolve(name, depth=0):
    if name in BASE: return BASE[name]
    if depth > 60 or name not in defs: return None
    for body in defs[name]:
        parts = []
        ok = True
        for i, tok in enumerate(body):
            num = re.fullmatch(r'(?:[\w-]+\()?(\d+)\)?', tok)
            if i == 0 and not tok.isdigit() and not re.fullmatch(r'[\w-]+\(\d+\)', tok):
                p = resolve(tok, depth + 1)
                if p is None: ok = False; break
                parts.append(p)
            elif num:
                parts.append(num.group(1))
            else:
                ok = False; break
        if ok: return '.'.join(parts)
    return None

def walk(d):
    for root, _, files in os.walk(d):
        for f in files:
            load(os.path.join(root, f))

args = sys.argv[1:]
sep = args.index('--')
for d in args[:sep]:
    walk(d) if os.path.isdir(d) else load(d)

def strip_json_comments(text):
    return re.sub(r'^\s*//.*$', '', text, flags=re.M)

bad = 0
for f in args[sep + 1:]:
    p = json.loads(strip_json_comments(open(f, encoding='utf-8').read()))
    checks = [(v['object'], v['oid'], True) for v in p.get('values', [])]
    for t in p.get('tables', []):
        checks.append((t['object'], t['entry'], False))
        for c in t['columns']:
            checks.append((c['object'], f"{t['entry']}.{c['column']}", False))
    for obj, oid, scalar in checks:
        want = oid[:-2] if scalar and oid.endswith('.0') else oid
        got = resolve(obj)
        status = 'OK' if got == want else ('UNBEKANNT' if got is None else 'FALSCH')
        if status != 'OK':
            bad += 1
            print(f"{os.path.basename(f)}: {status} {obj}: Profil {want}, MIB {got}")
        if scalar and not oid.endswith('.0'):
            bad += 1; print(f"{os.path.basename(f)}: Skalar ohne .0: {obj}")
print(f"{bad} Abweichungen")
