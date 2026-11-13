#!/usr/bin/env python3
"""LTX-quasar waf-detect — WAF fingerprint from live headers + body.
Source: blitzstrike (MIT) intelligence/waf_signatures.json — header+body signatures,
confidence additive across independent signals, capped 1.0.
Fallback for wafw00f misses; complements Bluegrave WAF cookie doctrine.
Usage: waf-detect.py <url> [more urls...] > report.txt
"""
import json, os, re, sys, urllib.request

INTEL = os.path.join(os.path.dirname(__file__), "..", "intel", "waf_signatures.json")

def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (X11; Linux x86_64)"})
    try:
        r = urllib.request.urlopen(req, timeout=10)
        return dict(r.headers), r.read(4096).decode("utf-8", "ignore"), r.getcode()
    except urllib.error.HTTPError as e:
        return dict(e.headers or {}), (e.read(4096).decode("utf-8", "ignore") if e.fp else ""), e.code
    except Exception as e:
        return {}, "", None

def main():
    if not sys.argv[1:]:
        print("[!] usage: waf-detect.py <url> [more...]", file=sys.stderr); sys.exit(1)
    if not os.path.exists(INTEL):
        print("[!] intel missing: %s" % INTEL, file=sys.stderr); sys.exit(1)
    d = json.load(open(INTEL))
    hsigs = d.get("header_signatures", [])
    bsigs = d.get("body_signatures", [])
    for url in sys.argv[1:]:
        headers, body, code = fetch(url)
        if code is None:
            print("[waf-detect] %s — unreachable" % url); continue
        scores, reasons = {}, []
        for s in hsigs:
            h = headers.get(s["header"]) or headers.get(s["header"].capitalize())
            if h is None: continue
            pat = s.get("pattern", "")
            hit = (pat == "") or (pat.lower() in h.lower())
            if hit:
                w = s["waf"]; scores[w] = scores.get(w, 0.0) + float(s.get("confidence", 0.5))
                reasons.append("hdr %s%s -> %s" % (s["header"], ("~" + pat) if pat else "", w))
        for s in bsigs:
            try:
                if re.search(s["pattern"], body, re.I):
                    w = s["waf"]; scores[w] = scores.get(w, 0.0) + float(s.get("confidence", 0.5))
                    reasons.append("body /%s/ -> %s" % (s["pattern"][:40], w))
            except re.error:
                pass
        if scores:
            best = max(scores.items(), key=lambda kv: kv[1])
            conf = "SOLID" if best[1] >= 0.9 else ("PLAUSIBLE" if best[1] >= 0.6 else "WEAK")
            print("[waf-detect] %s -> WAF: %s (confidence %.2f, %s)" % (url, best[0], min(best[1], 1.0), conf))
            for r in reasons[:6]:
                print("    %s" % r)
        else:
            print("[waf-detect] %s -> no WAF signals (HTTP %d)" % (url, code))

if __name__ == "__main__":
    main()
