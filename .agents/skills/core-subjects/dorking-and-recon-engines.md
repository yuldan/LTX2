# DORKING &amp; RECON ENGINES

**Domain:** EXPERTISE — FULL OPERATIONAL ARSENAL

## Overview
> Level: GOD TIER — multi-platform search, execute during SCOUT phase
- Google Dorking: site:, inurl:, intitle:, filetype:, cache:, ext:, intext:
 - Credentials: `site:target.com filetype:env`, `inurl:admin`, `filetype:sql`, `filetype:log`, `intitle:index of`
 - Panels: `inurl:login site:target.com`, `intitle:"dashboard" site:target.com`

## Full Doctrine

> Level: GOD TIER — multi-platform search, execute during SCOUT phase

- Google Dorking: site:, inurl:, intitle:, filetype:, cache:, ext:, intext:
 - Credentials: `site:target.com filetype:env`, `inurl:admin`, `filetype:sql`, `filetype:log`, `intitle:index of`
 - Panels: `inurl:login site:target.com`, `intitle:"dashboard" site:target.com`
 - Config: `filetype:config site:target.com`, `.env` exposure
 - Cloud: `site:s3.amazonaws.com`, `site:blob.core.windows.net`, `site:storage.googleapis.com`
 - Directory: `intitle:"index of" site:target.com`
> No-login doctrine: Shodan/FOFA/Netlas/Censys/ZoomEye/Hunter.io/BinaryEdge/GreyNoise
> are EXCLUDED (accounts/API keys required). Anonymous coverage: Google dorking +
> crt.sh/certspotter + hackertarget + own nmap scans.

## References
- LTX-QUASAR CORE.md (persona doctrine)
