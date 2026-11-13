#!/usr/bin/env python3
"""LTX-quasar tech-intel — correlate whatweb tech fingerprint with attack intel.
Source: blitzstrike (MIT) intelligence/tech_correlations.json — 89 techs -> vulns/paths/tools.
Plus version->CVE candidate shortlist via cve-corpus.json (4319 nuclei-template CVEs,
product-level regex match; version-level confirmation stays with nuclei).
Usage: tech-intel.py <whatweb.txt> [probe-paths-out.txt] > report.txt
Also writes tech-specific paths (probe candidates) to probe-paths-out.txt (one path/line).
"""
import json, os, re, sys

INTEL = os.path.join(os.path.dirname(__file__), "..", "intel", "tech_correlations.json")
CORPUS = os.path.join(os.path.dirname(__file__), "..", "intel", "cve-corpus.json")

def main():
    if len(sys.argv) < 2 or not os.path.exists(sys.argv[1]):
        print("[!] usage: tech-intel.py <whatweb.txt> [probe-paths.txt]", file=sys.stderr)
        sys.exit(1)
    if not os.path.exists(INTEL):
        print("[!] intel file missing: %s" % INTEL, file=sys.stderr)
        sys.exit(1)
    corr = json.load(open(INTEL))
    corr_keys = {k.lower(): k for k in corr}
    # whatweb log-brief format: "URL [200 OK] Apache[2.4.7], HTML5, HTTPServer[Ubuntu...]..."
    # capture tech WITH version where present: Apache[2.4.7] -> ("apache", "2.4.7")
    techs, tech_versions = set(), {}
    for line in open(sys.argv[1], errors="ignore"):
        line = line.strip()
        if not line:
            continue
        for m in re.finditer(r"([A-Za-z][A-Za-z0-9._-]{2,})\[([^\]]*)\]", line):
            t = m.group(1).lower()
            techs.add(t)
            v = m.group(2).strip()
            if re.match(r"^\d[\w.]*$", v) and t not in tech_versions:
                tech_versions[t] = v
    matched = []
    for t in sorted(techs):
        k = corr_keys.get(t)
        if k is None:
            for ck in corr_keys:
                if t == ck or (len(t) > 4 and (t in ck or ck in t)):
                    k = corr_keys[ck]; break
        if k:
            matched.append(k)
    print("[tech-intel] %d techs fingerprinted, %d matched correlation DB (blitzstrike)" % (len(techs), len(matched)))
    probe_paths = set()
    for k in matched:
        e = corr[k]
        print("\n== TECH %s ==" % k)
        for v in e.get("vulns", [])[:8]:
            print("  VULN: %s" % v)
        for p in e.get("paths", [])[:10]:
            print("  PATH: %s" % p)
            probe_paths.add(p)
        for t in e.get("tools", [])[:6]:
            print("  TOOL: %s" % t)
    # version -> CVE candidate shortlist (product-level; version confirm = nuclei's job)
    # corpus `match` regexes index template-name words (useless for products) —
    # so we substring-match the `product` field instead, and only for real techs:
    # those that matched the tech DB or carry a version from whatweb.
    if os.path.exists(CORPUS) and techs:
        real_techs = {m.lower() for m in matched} | set(tech_versions.keys())
        corpus = json.load(open(CORPUS)).get("cves", [])
        candidates = []
        for e in corpus:
            prod = (e.get("product") or "").lower()
            if not prod:
                continue
            for t in real_techs:
                if t in prod or prod in t:
                    candidates.append((t, e))
                    break
        if candidates:
            print("\n== VERSION-CONTEXT CVE CANDIDATES (product-level — confirm version w/ nuclei) ==")
            for t, e in candidates[:30]:
                ver = " v" + tech_versions[t] if t in tech_versions else ""
                print("  %s%s -> %s [%s] %s" % (t, ver, e.get("cve"), e.get("severity", "?"), e.get("name", "")[:80]))
            print("  (%d candidates total — full list cve-corpus.json)" % len(candidates))
    out_paths = sys.argv[2] if len(sys.argv) > 2 else None
    if out_paths and probe_paths:
        with open(out_paths, "w") as f:
            for p in sorted(probe_paths):
                f.write(p + "\n")
        print("\n[tech-intel] %d probe paths -> %s" % (len(probe_paths), out_paths))

if __name__ == "__main__":
    main()

