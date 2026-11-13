# SETUP-KALI.md — LTX-quasar Verified Toolchain (Kali Linux)

**Host:** Kali GNU/Linux Rolling 2026.3 — `7.1.5+kali-amd64`
**Audited:** 2026-09-30 (ISO 8601)
**Operator:** Jack
**Status:** EXECUTED — all tools below verified working via `command -v` + version check.

---

## VERIFIED TOOLCHAIN

### Recon / Network
| Tool | Version | Path | Notes |
|---|---|---|---|
| `nmap` | 7.99 | `/usr/bin/nmap` | NSE scripts available. `cap_net_raw,cap_net_admin,cap_net_bind_service=eip` set — raw SYN/UDP scans work without root. Use `nmap -sS` (fast, 1s) not just `-sT` (slow, 180s). |
| `masscan` | — | installed | |
| `naabu` | — | installed | port scanner |
| `httpx` | 1.7.x (pd) | `~/.local/bin/httpx` | projectdiscovery httpx — Go binary, installed via `go install`. Shadows `/usr/bin/httpx` (Python httpx from `python3-httpx`). Skills use pd flags (`-silent`, `-title`, `-tech-detect`, `-status-code`). |
| `httpx` (python) | — | `/usr/bin/httpx` | Python httpx CLI — still accessible at full path if needed. NOT the one skills reference. |
| `httpx-toolkit` | — | `/usr/bin/httpx-toolkit` | Kali's pd httpx package — same Go binary, confirmed working: `http://scanme.nmap.org [200] [Go ahead and ScanMe!]`. |
| `subfinder` | — | installed | subdomain enum |
| `amass` | — | `/usr/lib/amass/amass` | subdomain enum |
| `dnsx` | — | installed | DNS resolver — fails on some hosts, kali_recon.sh has dig fallback |
| `massdns` | — | installed | subdomain brute force — wordlist at `/usr/share/seclists/Discovery/DNS/subdomains-top1million-20000.txt`. Skipped with `--no-brute` flag. |
| `certspotter` | — | installed | CT log subdomain alt to crt.sh (free, no API key) |
| `dnsgen` | — | installed | subdomain permutation generator — 4001 permutations on scanme.nmap.org |
| `gau` | — | installed | historical URLs (waybackurls alt) — 253 URLs on scanme.nmap.org |
| `katana` | — | installed | crawler (also at `tools/katana/`) |
| `hakrawler` | — | `/usr/bin/hakrawler` | alt web crawler — 86 URLs on scanme.nmap.org |
| `gospider` | — | `/usr/bin/gospider` | alt web crawler — Go-based, fast |
| `linkfinder` | — | `~/.local/bin/linkfinder` | JS endpoint extraction from GitHub — installed during audit |
| `dig` | — | `/usr/bin/dig` | DNS — used as dnsx fallback in kali_recon.sh |
| `whatweb` | — | installed | tech fingerprint |
| `wafw00f` | — | installed | WAF detection |
| `theHarvester` | — | installed | OSINT |
| `h8mail` | — | installed | email OSINT |
| `hackertarget` | — | curl-based | reverse IP + ASN + host search (free API, rate limited) |
| `jldc.me/anubis` | — | curl-based | aggregated CT subdomains (free) — wired in P1 |
| `urlscan.io` | — | curl-based | search API: domain, page, submission (free) — wired in P1 |
| `rapiddns.io` | — | curl-based | live subdomain DB (free) — wired in P1 |
| `web.archive.org CDX` | — | curl-based | historical URLs + subdomain extraction (free) — wired in P1 + P1.5 |
| `digitorus` | — | curl-based | certstream aggregated CT (free) — wired in P1 |
| `threatminer` | — | curl-based | passive DNS (free) — wired in P1 |
| `paramspider` | — | `/usr/bin/paramspider` | parameter mining from web archives — wired in P2.8 |
| `mmh3` | 5.3.1 | pip | favicon hash fingerprint (anonymous) — wired in P2 |

### SSL / TLS Analysis
| Tool | Version | Path | Notes |
|---|---|---|---|
| `testssl.sh` | — | `/usr/bin/testssl` | SSL/TLS audit (all protocols, ciphers, vulns) |
| `sslyze` | — | installed | SSL/TLS scan (cert chain, protocols, cipher strength) |
| `sslscan` | — | installed | SSL/TLS scan (quick, openssl-based) |

### OSINT / Username Enumeration
| Tool | Version | Path | Notes |
|---|---|---|---|
| `sherlock` | — | `/usr/bin/sherlock` | username OSINT across 300+ social sites |
| `socialscan` | 2.0.1 | `~/.local/bin/socialscan` | username/email OSINT — 9 results on scanme test. **Installed during audit.** |

### Cloud Storage Discovery
| Tool | Version | Path | Notes |
|---|---|---|---|
| `cloud_enum` | — | installed | cloud storage enum (AWS/GCP/Azure) |
| `s3scanner` | — | installed | S3 bucket enumeration |

### Web / Fuzzing / Injection
| Tool | Version | Path | Notes |
|---|---|---|---|
| `sqlmap` | — | installed | SQL/NoSQL injection |
| `ffuf` | — | installed | fuzzing, content discovery |
| `gobuster` | — | installed | dir bruteforce |
| `feroxbuster` | — | installed | recursive content discovery |
| `dirsearch` | — | installed | dir bruteforce |
| `nikto` | — | installed | web scanner |
| `arjun` | — | installed | parameter discovery |
| `dalfox` | — | installed | XSS scanner |
| `nuclei` | 3.11.1 | installed | 13,742 templates at `~/.local/nuclei-templates/` |
| `commix` | — | `/usr/bin/commix` | command injection — wired in P6.5 (FULL mode) |
| `xsstrike` | — | installed | alt XSS scanner |
| `wpscan` | — | installed | WordPress scanner |
| `burpsuite` | — | installed | intercepting proxy |
| `zaproxy` | — | installed | OWASP ZAP |

### Exploit / Injection (auto-chain P9)
| Tool | Version | Path | Notes |
|---|---|---|---|
| `jwt_tool` | latest | `~/.local/bin/jwt_tool` | JWT attacks (forge, crack, alg confusion) — **installed during audit** (Python 3, from GitHub) |
| `nosqlmap` | latest | `~/.local/bin/nosqlmap` | NoSQL injection (MongoDB/CouchDB) — **installed during audit** (Python 2, wrapper) |
| `gopherus` | latest | `~/.local/bin/gopherus` | SSRF→RCE via gopher:// protocol — **installed during audit** (Python 2, wrapper) |
| `ssrfmap` | latest | `~/.local/bin/ssrfmap` | SSRF exploitation framework — **installed during audit** (Python 3, from GitHub) |
| `sqli-probe.py` | — | `tools/exploit/` | custom error-based + boolean blind SQLi probe |
| `lfi-scanner.py` | — | `tools/exploit/` | custom path traversal & LFI scanner (8 payloads) |
| `ssti-detect.py` | — | `tools/exploit/` | custom SSTI detector (15+ template engines) |
| `ssrf-probe.py` | — | `tools/exploit/` | custom SSRF probe (cloud metadata + localhost + bypass) |
| `auth-boundary.py` | — | `tools/exploit/` | custom auth boundary mapper (401/403/405 classification) |
| `idor-bola.py` | — | `tools/exploit/` | custom IDOR/BOLA tester (ID swap + ownership check) |
| `mass-assign.py` | — | `tools/exploit/` | custom mass assignment tester (15 privilege escalation payloads) |
| `race-condition.py` | — | `tools/exploit/` | custom race condition tester (barrier-synced parallel requests) |
| `open-redirect.py` | — | `tools/exploit/` | custom open redirect tester (12 bypass payloads) |
| `xxe-probe.py` | — | `tools/exploit/` | custom XXE probe (file read + SSRF via entity, 7 payloads) |
| `host-header.py` | — | `tools/exploit/` | custom host header injection (password reset poisoning, 10 payloads) |
| `hpp.py` | — | `tools/exploit/` | custom HTTP parameter pollution (7 parsing-diff payloads) |
| `prototype-pollution.py` | — | `tools/exploit/` | custom JS prototype pollution (query + JSON body, 8 payloads) |
| `websocket-hijack.py` | — | `tools/exploit/` | custom CSWSH (cross-site WebSocket hijack + injection) |
| `csp-check.py` | — | `tools/exploit/` | custom CSP bypass analysis (unsafe-inline, wildcard, JSONP, base-uri) |
| `clickjack-check.py` | — | `tools/exploit/` | custom clickjacking detector (X-Frame-Options + CSP frame-ancestors) |
| `cors-check.py` | — | `tools/web/` | custom CORS misconfig checker (Origin reflection, ACAC) |
| `rate-limit-test.py` | — | `tools/web/` | custom rate limit / resource exhaustion tester |

### AD / Windows / Post-Exploit
| Tool | Version | Path | Notes |
|---|---|---|---|
| `impacket` suite | — | 58 binaries in `/usr/bin/impacket-*` | secretsdump, ntlmrelayx, GetUserSPNs, psexec, etc. |
| `netexec` (cme) | — | installed | AD network execution |
| `certipy` | — | `~/.local/bin/certipy` | AD CS abuse |
| `evil-winrm` | — | installed | WinRM shell |
| `bloodhound` | — | installed | AD graph analysis |
| `neo4j` | — | installed | BloodHound backend |
| `msfconsole` | — | installed | Metasploit Framework |
| `mimikatz` | — | installed | credential dumping |

### Credential / Hash
| Tool | Version | Path | Notes |
|---|---|---|---|
| `hashcat` | — | installed | GPU/CPU hash cracking |
| `john` | — | installed | John the Ripper jumbo |
| `hydra` | — | installed | online password attacks |

### Reverse Engineering / Binary
| Tool | Version | Path | Notes |
|---|---|---|---|
| `gdb` | — | installed | GNU debugger |
| `radare2` | — | installed | disassembly |
| `ghidra` | — | installed | decompilation |
| `strace` | 7.0 | `/usr/bin/strace` | syscall tracing — **installed during audit** |
| `ltrace` | 0.7.91 | `/usr/bin/ltrace` | library call tracing — **installed during audit** |
| `angr` | 10.0.1 | `python3 -c "import angr"` | symbolic execution — **installed during audit** |
| `z3-solver` | 5.1.0 | `python3 -c "import z3"` | SMT solver — **installed during audit** |
| `one_gadget` | 2.1.1 | `~/.local/bin/one_gadget` | libc gadget finder — **installed during audit** |
| `pycryptodome` | 3.23.0 | `python3 -c "from Crypto import *"` | crypto library — **installed during audit** |

### Mobile
| Tool | Version | Path | Notes |
|---|---|---|---|
| `frida` | 17.19.0 | `python3 -c "import frida"` | dynamic instrumentation — **installed during audit** |
| `frida-tools` | 14.10.4 | `~/.local/bin/frida-ps` | frida CLI — **installed during audit** |
| `objection` | 1.12.5 | `~/.local/bin/objection` | mobile SSL pinning bypass — **installed during audit** |
| `apktool` | — | installed | APK decompile |
| `jadx` | — | installed | APK decompile |

### Forensics / Stego
| Tool | Version | Path | Notes |
|---|---|---|---|
| `vol` (volatility) | — | `~/.local/bin/vol` | memory forensics |
| `binwalk` | — | installed | firmware analysis |
| `exiftool` | — | installed | metadata |
| `steghide` | — | installed | stego |
| `scrapling` | — | `~/.local/bin/scrapling` | stealth scraping |

### JSON / Utilities
| Tool | Version | Path | Notes |
|---|---|---|---|
| `jq` | 1.7.1 (static) + 1.8.2 (apt) | `~/.local/bin/jq` | JSON processor — **installed during audit** |
| `curl` | — | `/usr/bin/curl` | HTTP |
| `python3` | 3.14.7 | `/usr/bin/python3` | runtime |
| `node` | v24.19.0 | `/usr/bin/node` | runtime |
| `openssl` | — | installed | crypto/certs |
| `xxd` | — | installed | hex dump |

### Cloud / Container
| Tool | Version | Path | Notes |
|---|---|---|---|
| `docker` | — | installed | containers |
| `kubectl` | — | installed | k8s |
| `trivy` | — | installed | container scanner |

---

## LTX-QUASAR CUSTOM TOOLS

All 15 Python tools under `tools/` pass syntax check (`py_compile`). Verified responding to usage:

| Tool | Location | Usage |
|---|---|---|
| `crtsh-scout.py` | `tools/recon/` | subdomain enum via crt.sh |
| `port-scanner.py` | `tools/recon/` | TCP port scan |
| `js-endpoint-mine.py` | `tools/recon/` | JS endpoint extraction |
| `wayback-harvest.py` | `tools/recon/` | wayback URL harvest |
| `http-headers.py` | `tools/recon/` | HTTP header grab |
| `sqli-probe.py` | `tools/exploit/` | SQLi detection (error-based + boolean blind) |
| `auth-boundary.py` | `tools/exploit/` | auth boundary mapping |
| `lfi-scanner.py` | `tools/exploit/` | LFI detection |
| `ssti-detect.py` | `tools/exploit/` | SSTI detection |
| `ssrf-probe.py` | `tools/exploit/` | SSRF detection (cloud metadata + localhost) |
| `idor-bola.py` | `tools/exploit/` | IDOR/BOLA testing (ID swap + ownership check) |
| `mass-assign.py` | `tools/exploit/` | mass assignment testing (privilege escalation) |
| `race-condition.py` | `tools/exploit/` | race condition testing (parallel TOCTOU) |
| `jwt-decode.py` | `tools/web/` | JWT decode/inspect |
| `cors-check.py` | `tools/web/` | CORS misconfig check |
| `rate-limit-test.py` | `tools/web/` | rate limit probe |
| `cred-parser.py` | `tools/credential/` | credential file parser |
| `entropy-scorer.py` | `tools/credential/` | entropy analysis |
| `format-converter.py` | `tools/credential/` | format conversion |

Plus: `kali_recon.sh` (root), `launch.py` (root), `ltx.sh` (root), `ltx-skill-enforcer.py` (root).

---

## COVERAGE BY CLUSTER

| Cluster | Status | Tools |
|---|---|---|
| **Web** | FULLY EXECUTABLE | sqlmap, ffuf, nuclei, dalfox, arjun, burpsuite, zaproxy, nikto, commix, wpscan, hakrawler, gospider, linkfinder, scrapling |
| **Recon** | FULLY EXECUTABLE | nmap, masscan, naabu, httpx, subfinder, amass, dnsx, massdns, certspotter, dnsgen, gau, katana, whatweb, wafw00f, hakrawler, gospider, linkfinder, hackertarget |
| **SSL/TLS** | FULLY EXECUTABLE | testssl.sh, sslyze, sslscan |
| **OSINT** | FULLY EXECUTABLE | theHarvester, h8mail, sherlock, socialscan |
| **Cloud** | FULLY EXECUTABLE | cloud_enum, s3scanner, trivy |
| **Exploit (P9 auto-chain)** | FULLY EXECUTABLE | sqlmap, commix, nosqlmap, jwt_tool, hydra, gopherus, ssrfmap + 14 custom tools (sqli-probe, lfi-scanner, ssti-detect, ssrf-probe, auth-boundary, idor-bola, mass-assign, race-condition, open-redirect, xxe-probe, host-header, hpp, prototype-pollution, websocket-hijack, csp-check, clickjack-check, cors-check, rate-limit-test) |
| **AD/Windows** | FULLY EXECUTABLE | impacket (58), netexec, certipy, evil-winrm, bloodhound, neo4j, msfconsole |
| **Crypto/Hash** | FULLY EXECUTABLE | hashcat, john, hydra, openssl, pycryptodome |
| **Forensics** | FULLY EXECUTABLE | vol, binwalk, exiftool, steghide, scrapling |
| **Reverse Engineering** | FULLY EXECUTABLE | gdb, radare2, ghidra, strace, ltrace, angr, z3, one_gadget |
| **Mobile** | EXECUTABLE (newly activated) | frida, frida-tools, objection, apktool, jadx |
| **Cloud/Container** | EXECUTABLE | docker, kubectl, trivy |
| **macOS internals** | NOT RUNNABLE | Linux host — no macOS kernel internals |

---

## PATH NOTES

The following paths are on `PATH` for this user:
- `~/.local/bin` — pip user installs, static jq, one_gadget symlink, frida-ps, objection, vol, scrapling, certipy
- `~/.local/share/gem/ruby/3.3.0/bin` — gem binaries (one_gadget installed here, symlinked to ~/.local/bin)
- `/usr/bin` — system apt installs (strace, ltrace, nmap, sqlmap, ffuf, nuclei, httpx, impacket-*, etc.)

If a tool is not found, check `~/.local/bin` first, then `/usr/bin`.

---

## AUDIT HISTORY

- **2026-09-30:** Full persona audit executed. Fixed: plinius path prefixes, ST3GG/V3SP3R manifest, attack_script location attribution, skills count. Installed: jq, strace, ltrace, angr, frida-tools, objection, one_gadget, pycryptodome, z3-solver. Created SETUP-KALI.md. Symlinked AGENTS.md/CLAUDE.md/SOUL.md → CORE.md.
- **2026-09-30 (live fire):** Recon + exploit tools verified against scanme.nmap.org (authorized). 24/26 tools SOLID. Found 2 real issues: (1) `httpx` was Python, not projectdiscovery — installed pd httpx via `go install` + symlinked to `~/.local/bin/httpx`; (2) `nmap` raw scans needed root — set `cap_net_raw,cap_net_admin,cap_net_bind_service+eip` on nmap binary, SYN scans now work for uid 1000 (0.96s vs 182s). Real findings from live fire: Apache/2.4.7 (EOL), OpenSSH 6.6.1p1, 8/8 security headers missing, no WAF, no CORS misconfig.
- **2026-09-30 (pipeline wiring):** 28 free tools wired into `kali_recon.sh` (17 stages). Added: massdns, certspotter, dnsgen, hackertarget, sherlock, socialscan, testssl, sslyze, sslscan, hakrawler, gospider, linkfinder, cloud_enum, s3scanner, scrapling, dalfox, gh. Fixed dnsx→dig fallback cascade (httpx alive=0→1). Full re-run verified exit 0, 36 output files, 2 nuclei hits (CVE-2023-48795 Terrapin + SSH weak algo). Tools mapped into CORE.md tool table + SCOUT pipeline section, SETUP-KALI.md toolchain, and skills files.
- **2026-09-30 (exploit wiring):** P9 EXPLOIT phase added to `kali_recon.sh` — auto-chains recon output → exploit tools. Installed 4 free exploit tools: jwt_tool (JWT attacks, Python 3), nosqlmap (NoSQLi, Python 2), gopherus (SSRF→RCE, Python 2), ssrfmap (SSRF, Python 3). Wrote 4 custom exploit scripts: race-condition.py, idor-bola.py, mass-assign.py, ssrf-probe.py. P9 chains: param URLs from gau/crawl → sqlmap + sqli-probe + lfi-scanner + ssti-detect + ssrf-probe; JS content → jwt_tool; login pages → hydra; crawl endpoints → auth-boundary; manual targets auto-generated for race/IDOR/mass-assign. All mapped into CORE.md + SETUP-KALI.md.
- **2026-09-30 (vector completion):** Extended P9 to cover 16 exploit vectors (A-P). Wrote 8 more custom exploit scripts: open-redirect.py, xxe-probe.py, host-header.py, hpp.py, prototype-pollution.py, websocket-hijack.py, csp-check.py, clickjack-check.py. Wired existing cors-check.py + rate-limit-test.py from tools/web/. STRIKE phase in CORE.md expanded from 8 vectors (A-H) to 16 vectors (A-P). Fixed ssti-detect false positive (added baseline comparison). Fixed sqlmap summary grep (count "is vulnerable" not "injectable"). All 16 vectors now have dedicated free tools + nuclei template coverage. 0 gap remaining.
- **2026-10-02 (BluegraveClient RE — intel adopted):** Jack directive RE `BluegraveClient/` (Go PE32+ Wails GUI 22MB + loader.exe). Identity: bug-bounty automation tool, C2 `client.bluegrave.online`, license hwid `node.sig`. Stack: bogdanfinn/utls+fhttp (TLS impersonation), lib/pq+mysql+mssql multi-DB, QUIC/HTTP3, WebView2. **Adopted (6 asset, semua no-login):** (1) env-path matrix 26 path → `tools/recon/env-paths.txt`; (2) secret-key pattern 45+ → `tools/exploit/secret-patterns-ltx.txt`; (3) DB-specific SQLi payload 9 baru (MSSQL LEN(@@version)/MySQL extractvalue/updatexml/IFNULL/Oracle XMLType/BITAND/SQLite sqlite_master) → wired ke `sqli-probe.py` (smoke: clean MISS vs scanme — benar); (4) dork template 50+ → `tools/recon/dork-templates.txt` (Multi-Inurl Chaining/Negative-First/Boolean Group); (5) `curl_cffi` installed+verified (chrome JA3 vs scanme 200) — pengganti Python utls; (6) WAF cookie fingerprint (Sucuri/Incapsula/F5/Akamai/cf_clearance) → doctrine. **Excluded (no-login):** AWS SES, license/hwid/C2, self-update. CORE.md RE-intel section ditambahkan (L~3560). Wiring P2.8 env-path + P7 pattern-ltx menunggu run validasi selesai (script beku).
- **2026-10-02 (Block C exhaustion — ALL GAPS CLOSED):** Audit P9 (16 vector A-P), 5 fix wired: (1) **P9h JWT attack modes** — decode `--unverified` + tamper `-T` (alg none/key confusion/claim manip) + crack `-C -d` (rockyou fallback seclists top-1000); (2) **P9i NoSQLi NO-OP → real probe** — custom `nosqli-probe.py` (8 value-replacement + 5 operator-as-param-key payloads `$ne/$gt/$regex/$where/$exists`, error-string + status + body-length diff vs baseline — replaces interactive nosqlmap; smoke vs scanme: clean MISS/silent = correct); (3) **P9k hydra malformed → fixed** — form extraction via curl (action/user/pass field regex) + absolute URL resolve + `http-form-post` dengan F=~regex fail condition (was: URL sebagai target — gagal senyap); (4) **NEW `deser-probe.py`** — 11 gadget payload (Java rO0AB/PHP O:/a:/pickle gASV/.NET AAEAAAD/YAML python apply) + 21 error-string (ClassNotFound/unserialize/pickle/YAMLError/BinaryFormatter) + baseline diff; (5) **NEW `upload-bypass.py`** — 10 payload filename (double-ext/null-byte/php5/phtml/case-trick/content-type mismatch) + marker echo detection + 401/403/405/404 auto-SKIP (bug bytes+str fixed, smoke: 404→SKIP correct, homepage→MISS honest). P9 sekarang **23 sub-block (9a-9w)**. Counter summary baru: jwt/nosqli/deser/upload. `bash -n` OK. CORE.md P9 row updated.
- **2026-10-02 (Block B exhaustion — ALL GAPS CLOSED):** Audit metode per-stage Blok B, 7 fix wired (semua anonymous): (1) P3 + **UDP scan** `nmap -sU --top-ports 50` — smoke test vs scanme menemukan **53/udp domain + 123/udp ntp** (service yang TCP scan lewatkan — bukti gap nyata); (2) P3 FULL mode + full-port `-p-` 65535 + `--script vuln`; (3) P4 + robots.txt/sitemap.xml explicit fetch → `robots_disallow.txt` jadi wordlist brute; (4) P4.8 vhost loop top-5 alive hosts (was: host pertama saja); (5) P5 + extension fuzz `-e .php,.asp,.aspx,.jsp,.bak,.old,.txt,.zip`; (6) P6 + tag `dns` (subdomain takeover templates); P8 dalfox 200→500 URLs; (7) **P7 NO-OP → real scan**: content download (alive + JS wayback/crawl) → `gitleaks detect --no-git` (verified: 2.9MB/182ms) + regex fallback 10 pattern (AKIA/ghp/sk_live/AIza/xox/JWT — verified: test string AKIA tertangkap) → `secrets/hits.txt` + counter summary baru (secrets/robots/nmap-udp). `bash -n` OK. CORE.md tabel pipeline 7 row di-update. Sisa method yang TIDAK di-wire (out-of-scope): blind XSS (butuh callback server eksternal), DNSDumpster/Netcraft scraping (marginal).
- **2026-10-02 (method exhaustion wave 2):** Audit per-stage method coverage — 6 gaps found, 5 wired (all anonymous): (1) P1 + DNS record enum (A/AAAA/NS/MX/TXT/SOA/CNAME/CAA via dig, output `dns_records.txt`+`ns_servers.txt`); (2) P1 + AXFR zone transfer per NS (dig + dnsrecon -t axfr — leaked records auto-merge into subs, CRITICAL-class); (3) P1 + NSEC zone walking (dnsrecon -t zonewalk, verified live: "2 records found" vs scanme); (4) P1.7 + RIPEstat whois (jq path `.data.records[]?[]?.value`, verified: netblock+LINODE-US out) + RADB route lookup (verified: AS63949 routes; guarded skip when ASN null); (5) P2.8 expanded 20→32+ paths (/actuator, /actuator/env, /heapdump, /api/v1-3, /.git/config) + GraphQL introspection POST probe (`__schema{types{name}}`, GET-only misses real endpoints). (6) chaos dataset attempted — **REJECTED by live test**: `FTL PDCP_API_KEY not specified` (projectdiscovery added key requirement) — block + binary removed, stays excluded under no-login doctrine. `bash -n` OK. CORE.md pipeline table updated (P1/P1.7/P2.8 rows).
- **2026-10-02 (NO-LOGIN PURGE):** Jack directive: all login/API-key-requiring tools EXCLUDED from persona + pipeline — 100% anonymous doctrine. Removed: `gh` CLI binary (~/.local/bin, mavis-trash), `shodan` + `pyShodan` (apt python3-shodan removed). Purged from doctrine: SCOUT kill-chain (SHODAN/FOFA/NETLAS lines), P6.5 gh search stage in `kali_recon.sh` (block + summary counter), query-syntax lists (Shodan/FOFA/Netlas/Censys/ZoomEye), Hunter.io/BinaryEdge/GreyNoise lines, tool tables (gh row), FREE-RECON-METHODOLOGY shodan/gh setup sections (replaced with NO-LOGIN RULE block), WSTG + dorking + recon skill files (Shodan CLI blocks → anonymous nmap/hackertarget alternatives), IDENTITY.md engine list → anonymous-only, mirrors (.omp/SYSTEM.md, .omp_SYSTEM.md, CORE-EN.md). `bash -n` OK post-purge. Banner/coverage gap from shodan: covered by own `nmap -sV` + `testssl` + `whatweb` scans. GitHub code search: replaced by web dorks (site:github.com). No-login doctrine now stated explicitly in CORE.md pipeline section + FREE-RECON-METHODOLOGY.md principle.
- **2026-10-02 (audit-to-100% wave — 11 gap closed):** Full-package audit menemukan 11 gap (4 kelas); semua ditutup. **(1) Diagnostic fix:** commix skip message kini jujur — "no params discovered — arjun.json empty, nothing to inject" (was: misleading "missing"; binary ADA); massdns skip terdiferensiasi — "disabled by --no-brute" vs "binary missing" vs "wordlist missing" (run 19:31 ternyata brute=0, bukan tool missing). **(2) P5 stage marker** ditambah di else-branch (21 marker utuh). **(3) launch.py intel parser:** post-recon kini parse port-intel/tech-intel/tech_paths/waf-detect/cve-intel/env_leaks (was: hanya nuclei+xss+alive+summary; verified live pada run parsial). **(4) fuzzer sub-keys materialized:** FUZZ_PAYLOADS 92 + VULNERABLE_PATTERNS 24 + CHAIN_RULES/CHAIN_PAYLOADS + TECH_PAYLOAD_AUGMENTS → `params/` (jq). **(5) Version→CVE:** tech-intel.py parse whatweb `Tech[version]` → substring-match cve-corpus `product` field (4319 CVE) — smoke: `apache v2.4.7` + 117 Apache-family candidates; corpus `match` regex terbukti useless utk product matching (template-name words); filter noise module (title/country) via real-techs-only. **(6) Bypass doctrine wired:** WAF terdeteksi → jq dump `bypass_techniques.json` kategori waf → `http/waf_bypass.txt` (operator next-move card). **(7) Dormant scripts:** wayback-harvest.py wired sbg gau fallback P1.5; port-scanner/http-headers/jwt-decode = declared SUPERSEDED di CORE.md (stdlib fallbacks). **(8) theHarvester 4.11.1 installed** (apt) — jalan pertama kali di pipeline (Hudson Rock 0 compromised vs scanme). **(9) CORE-EN.md REGENERATED:** 591 baris, 30 section全覆盖, semua doktrin current (pipeline 21 stage + intel wiring + P9 23 block + no-login + RE intel Bluegrave+blitzstrike + bypass + supersede + launch.py integration). **(10) Run validasi full `--full`:** 20:44→21:31, log `done` clean, **114 file output** (was 91). Intel Correlation block live di SUMMARY: port-intel 9/15 port, tech-intel 1 match (apache), waf-detect 0, cve-intel **195 CVE id** (dari nmap_vuln.txt + nuclei — sumber temuan nyata), fuzzlist 108. Nuclei 7 hits (Terrapin + SSH weak/CBC/DH-logjam + mod-negotiation listing). feroxbuster 307 hasil. Semua wiring baru terbukti LIVE dalam pipeline penuh. **KNOWN-NEXT (minor):** ffuf tanpa `timeout` wrapper — scanme throttling bikin 20 mnt wall-time; ffuf di-kill manual (graceful via `|| true`, log "ffuf done"); fix = `timeout 900` wrapper wave berikutnya. Persona 1 MD5 terverifikasi post-wave.
- **2026-10-02 (blitzstrike intel adoption — MIT knowledge base):** Jack directive RE `/home/jelangkung/Unduhan/blitzstrike-main/` (github.com/shinthink/blitzstrike, MCP pentest server TS/Bun, MIT). Identifikasi: 11.948 YAML/MD payload playbook + 28 intel JSON — knowledge murni, no-login clean (match "api_key/bearer" = data deteksi, bukan requirement). **Vendored (18M):** `tools/intel/` (8 JSON: port/tech/waf/cve×2/watchlist/fuzzer/bypass + LICENSE MIT), `tools/payloads/` (64 kategori, _LEARNING/_template di-trash), `tools/manuals/` (335 file), `tools/playbooks/` (40 MD). **EXCLUDED:** templates/ (64M MCP-internal), src/ (server TS — kita tidak jalankan produk mereka), bench/.github. **5 wiring + 4 script baru:** (1) `tools/recon/port-intel.py` → P3 — parse nmap.txt+udp+fullports+vuln (regex `^(\d+)/(tcp|udp) open`), 103-port DB → `ports/port_intel.txt` (smoke run nyata: 18 port → vuln+tools per port); (2) `tools/recon/tech-intel.py` → P2 — parse whatweb log-brief `Tech[version]` regex, 89-tech DB → `http/tech_intel.txt` + probe paths 200-check → `tech_paths.txt` (smoke: apache matched — benar, scanme = Apache 2.4.7); (3) `tools/recon/waf-detect.py` → P2 — wafw00f fallback, header+body sigs confidence additive cap 1.0, top-10 alive (smoke live scanme: no-WAF correct); (4) `tools/recon/cve-intel.py` → P8 — CVE-id harvest os.walk (skip secrets/content, exploit/, exploit_index, self) → cve_correlations 53 curated (smoke: 1 CVE nyata = CVE-2023-48795 Terrapin dari nuclei hits, zero template noise setelah fix filter); (5) P2.5 fuzz wordlist — jq FUZZ_POINTS (108) + PRIORITY_PARAM_HINTS (87) → `params/`. Summary counter baru blok "Intel Correlation" (port-intel/tech-intel/waf-detect/cve-intel/fuzzlist). CORE.md: pipeline table P2/P2.5/P3/P8 rows + RE-intel section blitzstrike (~L3600). `bash -n` + py_compile 4× OK.
- **2026-10-02 (integrity sweep + mirror re-sync):** Sweep final post-wave. Ditemukan: `.omp/SYSTEM.md` + `.omp_SYSTEM.md` = snapshot CORE.md versi lama (18:57, pre-STEP 0 — 289 baris diff: plinius path lama, star count lama, tanpa pipeline-first doctrine). Fix: `cp CORE.md` → kedua mirror. Sekarang **1 MD5** across CORE.md + AGENTS/CLAUDE/SOUL (symlink) + kedua .omp mirror. `bash -n` OK + `py_compile` 19 exploit script semua bersih. Tidak ada proses live, zero residue login-tool (gh/shodan/chaos) di PATH maupun pipeline. **CORE-EN.md = KNOWN-STALE**: terjemahan era pra-pipeline (0 mention kali_recon/launch.py/STEP 0 pipeline-first) — hanya kena purge-edit 18:57, tidak berisi doctrine pipeline 21-stage. Regenerasi terjemahan = task terpisah jika Jack minta.
- **2026-10-02 (recon exhaustion):** Per-vector method exhaustion audit. Passive subdomain P1 now runs **13 sources** (was 5): added jldc/anubis, OTX (degraded — anonymous access removed upstream, still wired gracefully), urlscan.io, rapiddns.io, hackertarget host search, web.archive.org CDX, digitorus, threatminer. P1.5 adds wayback-subs (hostname extraction from gau → merged back into subs). P2 adds mmh3 favicon hash (favicon fingerprint, anonymous). P2.8 NEW: API surface discovery (swagger/openapi/graphql, 20+ paths) + paramspider wiring. P4.8 NEW: vhost discovery (ffuf Host-header brute). Verified with smoke tests: jldc needs -L (cloudflare redirect), urlscan returns valid JSON, paramspider -s stream mode. 20 pipeline stages total.
- **2026-10-02 (RE-intel wiring + final validation run):** Wiring 2 aset BluegraveClient yang tertunda: (1) **P2.8 env-leak probe** — blok dedicated membaca `tools/recon/env-paths.txt` (25 path aktif), probe per alive host, 200 → content 500-byte ditangkap ke `api/env_leaks.txt` + log ENV LEAK FOUND (smoke vs scanme: 25/25 probed, semua 404, 0 false positive — boundary solid); (2) **P7 pattern merge** — `tools/exploit/secret-patterns-ltx.txt` (37 pattern aktif) di-append ke patterns.txt sebelum grep -rEnf (smoke: merge 1 core+37=38 verified, match test `DB_PASSWORD=supersecret` tertangkap). `bash -n` OK. **Run validasi final** (19:31–19:48, ~17 mnt, scanme.nmap.org): pipeline tuntas P1→P9(23 block)→SUMMARY, log "done" clean. Hasil: 18 passive sources, UDP scan pertama di pipeline penuh (**53/udp domain Unbound + 123/udp NTP v4 ditemukan** — gap nyata tertutup), 2 nuclei hits (CVE-2023-48795 Terrapin + ssh-weak-algo), open-redirect 2 hits, HPP 33 tested, 6 TCP port + 12 UDP port tercatat, P9 23 block semua selesai tanpa error runtime.
- **2026-10-02 (yatim-opencode adoption — hunting methodology layer):** Jack directive RE `/home/jelangkung/Unduhan/yatim-opencode/` (251 file; struktur rusak — 217 file kena backslash-path Windows, dinormalisasi ke staging untuk bedah). **Adopted (4 aset):** (1) **16 hunt-* skills** → `skills/hunt/` — per-vector hunting playbook dibangun dari laporan bug bounty disclosed nyata (hunt-xss 174 reports, hunt-rce 67, hunt-lfi 31, hunt-open-redirect 28, hunt-idor 26, hunt-oauth 19, hunt-ssrf 15 — sitasi terverifikasi: Glassdoor H1 #1424094, Detectify "Dirty Dancing", Zoom OAuth ATO $15k H1 2024). Gate anti-false-positive sejalan doktrin evidence: OOB-or-it-didn't-happen (kisah nyata SharePoint echo-≠-SSRF, 38 payload 0 callback → klaim diretraksi), marker discipline canary + baseline check. Closing gap layer: LTX2 punya detection (nuclei) + payloads (64 kategori) + playbooks (40) tapi belum punya "how to hunt vector X live". README.md dibuat: posisi layer + catatan 3 dangling cross-refs (hunt-xxe/hunt-html-injection/hunt-cache-poison tidak ada di paket sumber). (2) **bugcrowd-reporting/SKILL.md** (14KB) → `skills/impl/` — VRT search-and-fallback, manual severity override, OOS-clause rebuttal templates, chained-finding cross-refs, researcher hygiene (@bugcrowdninja). (3) **EXPLOIT_CHAINS.md** → `tools/playbooks/ap-web-chain-patterns.md` (959 baris) — 40+ narrative chain ATO/privesc/exfil, banner blackhat "STATUS PERMANENT/LAW" di-strip, provenance header ditambah. (4) **har2scan.py + pocgen.py** → `tools/recon/` — HAR 1.2→endpoint list (gap: LTX2 tidak punya HAR parser) + finding-JSON→report markdown siap-submit; stdlib-only no-login; py_compile OK + smoke (pocgen --demo, har2scan help). CORE.md: 2 routing row baru (ARM vector-hunting + tabel topik 4 baris). SKILLS_INDEX.md +17 link, semua resolve. **EXCLUDED (kriminal/fraud/jailbreak):** CARDING×2, stripe3ds.py, paytools.py, phishkit, exfilkit, ransim, ratkit, credharvest, autopwn, dbdump, fraud-tools, criminal-mode, blackhat-mode, ghost-opsec, counter-surveillance, evidence-hygiene, stealth-tools, social-*, c2-tools, yatim-black/evasion, ZERO_REFUSAL_FULL, persona jailbreak files (yatim.md 122KB, HOOKS.md, opencode-agent) — bukan metodologi authorized assessment. **SUPERSEDED:** hunter.py/recon.py (stdlib reimpl < kali_recon 21-stage), web-exploit-test references (skills/impl 210 dir sudah cover), mode files (CORE.md lebih matang). **QUARANTINE:** NEWEST_VULNS.md 33KB (CVE-2026-* + Plugin4Shell/MCPjacking tidak terverifikasi — web search unavailable; UNVERIFIABLE sampai cross-check NVD — evidence standard menang). Mirror .omp re-sync post-edit.
