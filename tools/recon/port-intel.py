#!/usr/bin/env python3
"""LTX-QUASAR port-intel — correlate nmap open ports with attack surface intel.
Source: blitzstrike (MIT) intelligence/port_correlations.json — 103 ports -> vulns/tools/CVE.
Usage: port-intel.py <nmap.txt> [more nmap files...] > report.txt
"""
import json, os, re, sys

INTEL = os.path.join(os.path.dirname(__file__), "..", "intel", "port_correlations.json")

def main():
    if not os.path.exists(INTEL):
        print("[!] intel file missing: %s" % INTEL, file=sys.stderr); sys.exit(1)
    corr = json.load(open(INTEL))
    ports = set()
    for path in sys.argv[1:]:
        if not os.path.exists(path): continue
        for line in open(path, errors="ignore"):
            m = re.match(r"^(\d+)/(tcp|udp)\s+open", line.strip())
            if m: ports.add(int(m.group(1)))
    if not ports:
        print("[port-intel] no open ports parsed"); return
    hits = 0
    lines = []
    for p in sorted(ports):
        e = corr.get(str(p))
        if not e: continue
        hits += 1
        lines.append("\n== PORT %d — %s ==" % (p, e.get("service", "?")))
        for v in e.get("vulns", [])[:6]:
            lines.append("  VULN: %s" % v)
        for t in e.get("tools", [])[:6]:
            lines.append("  TOOL: %s" % t)
    print("[port-intel] %d open ports parsed, %d matched correlation DB (blitzstrike port_correlations)" % (len(ports), hits))
    for l in lines:
        print(l)
    if hits == 0:
        print("[port-intel] 0 ports matched correlation DB")

if __name__ == "__main__":
    main()
