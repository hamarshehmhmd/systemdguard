#!/usr/bin/env python3
"""Regenerate src/directives.rs from systemd's gperf directive tables.

Usage: scripts/gen_directives.py <systemd-checkout> [commit]

Reads:
  src/core/load-fragment-gperf.gperf.in   (unit files)
  src/network/networkd-network-gperf.gperf (.network)
  src/network/netdev/netdev-gperf.gperf    (.netdev)
  src/udev/net/link-config-gperf.gperf     (.link)
"""
import re, sys, os

ENTRY = re.compile(r'^([A-Za-z0-9-]+|\{\{type\}\})\.([A-Za-z0-9]+),\s*([A-Za-z0-9_]+),\s*([A-Za-z0-9_]+)')

def parse_lines(lines):
    out = []
    legacy_next = 0
    compat_block = False
    for line in lines:
        s = line.strip()
        if 'legacy alias name for compatibility' in s:
            legacy_next = 1
            continue
        if 'only exist for compatibility, they moved into Unit' in s:
            legacy_next = 5
            continue
        if s.startswith('/* backwards compatibility'):
            compat_block = True
            continue
        m = ENTRY.match(s)
        if not m:
            continue
        sec, key, parser, ltype = m.groups()
        legacy = parser in ('config_parse_warn_compat', 'config_parse_obsolete_unit_deps') and ltype != 'DISABLED_CONFIGURATION'
        if parser == 'config_parse_warn_compat' and ltype == 'DISABLED_CONFIGURATION':
            # Compiled-out feature on this build; still a valid key.
            parser = 'feature'
        if legacy_next:
            legacy = True
            legacy_next -= 1
        if compat_block:
            legacy = True
        out.append((sec, key, parser, legacy))
    return out

def unit_entries(path):
    text = open(path).read().splitlines()
    macros = {}
    body = []
    cur = None
    for line in text:
        m = re.match(r'\{%-?\s*macro (\w+)\(type\)', line)
        if m:
            cur = m.group(1); macros[cur] = []; continue
        if re.match(r'\{%-?\s*endmacro', line):
            cur = None; continue
        (macros[cur] if cur else body).append(line)
    lines = []
    for line in body:
        m = re.match(r"\{\{\s*(\w+)\('(\w+)'\)\s*\}\}", line.strip())
        if m:
            lines.extend(l.replace('{{type}}', m.group(2)) for l in macros[m.group(1)])
        else:
            lines.append(line)
    return parse_lines(lines)

def dedup(entries):
    seen = {}
    for e in entries:
        k = (e[0], e[1])
        if k in seen:
            old = seen[k]
            seen[k] = (e[0], e[1], old[2] if old[2] != 'feature' else e[2], old[3] and e[3])
        else:
            seen[k] = e
    return sorted(seen.values(), key=lambda e: (e[0], e[1]))

def emit(name, entries):
    rows = ['    ("%s", "%s", "%s", %s),' % (s, k, p.replace('config_parse_', ''), 'true' if l else 'false') for s, k, p, l in entries]
    return 'pub const %s: &[Directive] = &[\n%s\n];\n' % (name, '\n'.join(rows))

def main():
    root = sys.argv[1]
    commit = sys.argv[2] if len(sys.argv) > 2 else 'unknown'
    unit = dedup(unit_entries(os.path.join(root, 'src/core/load-fragment-gperf.gperf.in')))
    net = dedup(parse_lines(open(os.path.join(root, 'src/network/networkd-network-gperf.gperf')).read().splitlines()))
    netdev = dedup(parse_lines(open(os.path.join(root, 'src/network/netdev/netdev-gperf.gperf')).read().splitlines()))
    link = dedup(parse_lines(open(os.path.join(root, 'src/udev/net/link-config-gperf.gperf')).read().splitlines()))
    out = ['//! Directive tables generated from systemd\'s gperf sources by',
           '//! `scripts/gen_directives.py`. Do not edit by hand.',
           '//!',
           '//! systemd commit: %s' % commit,
           '//! Data derived from systemd (LGPL-2.1-or-later); only key names and parser kinds are used.',
           '',
           '/// (section, key, parser kind, legacy/deprecated)',
           'pub type Directive = (&\'static str, &\'static str, &\'static str, bool);',
           '',
           '/// systemd version the tables were generated from.',
           'pub const SYSTEMD_COMMIT: &str = "%s";' % commit,
           '',
           emit('UNIT', unit), emit('NETWORK', net), emit('NETDEV', netdev), emit('LINK', link)]
    sys.stdout.write('\n'.join(out))
    print('unit=%d network=%d netdev=%d link=%d' % (len(unit), len(net), len(netdev), len(link)), file=sys.stderr)

main()
