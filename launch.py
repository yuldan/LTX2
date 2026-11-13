#!/usr/bin/env python3
"""
LTX-QUASAR — Full Toolchain Integration
Wraps every installed tool into a unified assessment pipeline.
Usage: python3 launch.py <target> [--full] [--stealth]
"""

import subprocess, sys, json, os, time, logging
from pathlib import Path

BASE = Path(__file__).resolve().parent
OUT = BASE / "_runs"

logging.basicConfig(level=logging.INFO, format="[%(asctime)s] %(message)s")
log = logging.getLogger("launch")

TOOLS = {
    "recon":   ["subfinder", "amass", "dnsx", "httpx", "whatweb", "wafw00f", "gau", "theHarvester"],
    "exploit": ["nuclei", "sqlmap", "dalfox", "commix", "wpscan", "ffuf", "arjun"],
    "scan":    ["nmap", "naabu", "masscan", "katana", "gobuster", "feroxbuster"],
    "crypto":  ["hashcat", "john"],
    "ad":      ["certipy", "mimikatz", "impacket-secretsdump"],
    "forensic":["vol", "exiftool", "binwalk", "steghide"],
    "scrape":  ["scrapling"],
}

def check_tools():
    """Inventory all tools and report gaps."""
    available = {}
    for cat, tools in TOOLS.items():
        available[cat] = []
        for t in tools:
            try:
                subprocess.run(["which", t], capture_output=True, check=True)
                available[cat].append(f"[OK] {t}")
            except:
                available[cat].append(f"[--] {t}")
    return available

def run_recon(target, full=False, stealth=False):
    """Run the enhanced kali_recon.sh pipeline."""
    cmd = [str(BASE / "kali_recon.sh"), target]
    if full: cmd.append("--full")
    if stealth: cmd.append("--stealth")
    if not full: cmd.append("--no-brute")
    
    log.info(f"Launching recon: {' '.join(cmd)}")
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    for line in proc.stdout.split("\n"):
        if "SUMMARY" in line or "subs:" in line or "alive:" in line or "ports:" in line:
            log.info(line.strip())
    return proc

def find_latest_run(target):
    """Find latest recon run directory for target."""
    runs = sorted(OUT.glob(f"recon_{target}_*"))
    return runs[-1] if runs else None

def run_post_recon(run_dir):
    """Post-recon analysis: chain findings across tools."""
    meta = run_dir / "meta"
    report = []
    
    # 1. Parse nuclei findings
    nuclei_file = run_dir / "nuclei" / "hits.txt"
    if nuclei_file.exists():
        hits = nuclei_file.read_text().strip().split("\n")
        report.append(f"nuclei findings: {len([h for h in hits if h])}")
    
    # 2. Parse dalfox XSS
    xss_file = run_dir / "xss" / "dalfox.txt"
    if xss_file.exists():
        xss = xss_file.read_text().strip().split("\n")
        report.append(f"XSS findings: {len([x for x in xss if x])}")
    
    # 3. Parse alive hosts
    alive = run_dir / "http" / "alive.txt"
    if alive.exists():
        report.append(f"alive hosts: {len(alive.read_text().strip().split())}")
    
    # 4. Summary
    summary = run_dir / "meta" / "summary.txt"
    if summary.exists():
        report.append(f"summary: {summary.read_text().strip()}")

    # 5. Intel correlation outputs (blitzstrike) — port/tech/waf/cve intel
    port_intel = run_dir / "ports" / "port_intel.txt"
    if port_intel.exists():
        ports = [l for l in port_intel.read_text().splitlines() if l.startswith("== PORT")]
        report.append(f"port-intel: {len(ports)} ports with attack-surface intel -> ports/port_intel.txt")

    tech_intel = run_dir / "http" / "tech_intel.txt"
    if tech_intel.exists():
        techs = [l for l in tech_intel.read_text().splitlines() if l.startswith("== TECH")]
        report.append(f"tech-intel: {len(techs)} techs matched -> http/tech_intel.txt")

    tech_paths = run_dir / "http" / "tech_paths.txt"
    if tech_paths.exists():
        hits = [l for l in tech_paths.read_text().splitlines() if l.strip()]
        if hits:
            report.append(f"tech paths FOUND (200): {len(hits)} -> http/tech_paths.txt")

    waf = run_dir / "http" / "waf_detect.txt"
    if waf.exists():
        waf_hits = [l for l in waf.read_text().splitlines() if "WAF:" in l]
        report.append(f"waf-detect: {len(waf_hits)} WAF detected -> http/waf_detect.txt")

    cve_intel = run_dir / "meta" / "cve_intel.txt"
    if cve_intel.exists():
        cves = [l for l in cve_intel.read_text().splitlines() if l.startswith("[cve-intel] ") or "==" in l[:4]]
        report.append(f"cve-intel: {len([c for c in cves if c.startswith('==')])} CVEs correlated -> meta/cve_intel.txt")

    # 6. Env-leak probe results (Bluegrave RE intel)
    env_leaks = run_dir / "api" / "env_leaks.txt"
    if env_leaks.exists():
        leaks = [l for l in env_leaks.read_text().splitlines() if l.startswith("[")]
        if leaks:
            report.append(f"ENV LEAKS: {len(leaks)} found -> api/env_leaks.txt")

    return report

def main():
    args = sys.argv[1:]
    if not args:
        print("Usage: launch.py <target> [--full] [--stealth]")
        print("       launch.py --inventory")
        sys.exit(1)
    
    if "--inventory" in args:
        inv = check_tools()
        print("\n=== LTX-QUASAR TOOL INVENTORY ===")
        for cat, tools in inv.items():
            print(f"\n[{cat.upper()}]")
            for t in tools: print(f"  {t}")
        print()
        total = sum(1 for v in inv.values() for t in v if "[OK]" in t)
        print(f"Total: {total} tools available")
        return
    
    target = args[0]
    full = "--full" in args
    stealth = "--stealth" in args
    
    # Phase 1: Run recon
    log.info(f"Target: {target} | full={full} | stealth={stealth}")
    result = run_recon(target, full, stealth)
    
    # Phase 2: Post-recon analysis
    run_dir = find_latest_run(target)
    if run_dir:
        findings = run_post_recon(run_dir)
        log.info("=== POST-RECON FINDINGS ===")
        for f in findings: log.info(f)
    
    log.info("Assessment complete.")

if __name__ == "__main__":
    main()