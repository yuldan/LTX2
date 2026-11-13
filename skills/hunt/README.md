# skills/hunt — Per-Vector Bug Bounty Hunting Playbooks

**Provenance:** Adopted 2026-10-02 dari `yatim-opencode` (`/home/jelangkung/Unduhan/yatim-opencode`).
16 skill, dibangun dari laporan bug bounty disclosed (HackerOne/Bugcrowd public, vendor research:
Detectify, PortSwigger, Synacktiv, Salt Labs) — total ratusan laporan dirujuk, dengan gate
anti-false-positive yang sejalan doktrin evidence LTX2.

## Isi (16 skill)

| Skill | Laporan | Skill | Laporan |
|---|---|---|---|
| hunt-xss | 174 | hunt-oauth | 19 |
| hunt-rce | 67 | hunt-ssrf | 15 |
| hunt-lfi | 31 | hunt-graphql | 12 |
| hunt-open-redirect | 28 | hunt-sqli | 12 |
| hunt-idor | 26 | hunt-cors | — |
| hunt-csrf | 15 | hunt-api-misconfig, hunt-auth-bypass, hunt-cloud-misconfig, hunt-file-upload, hunt-subdomain | — |

## Posisi dalam arsitektur LTX2

- **Detection layer**: nuclei 4.320 template (kali_recon P6)
- **Payload layer**: tools/payloads/ 64 kategori
- **Hunting methodology layer**: SKILL INI — *bagaimana memburu vector X di target live*:
  crown-jewel target, acceptance gates (OOB-or-it-didn't-happen, marker discipline,
  baseline-reflection check), payout context, dan pola triage.
- Pada pipeline: gunakan setelah SCOUT selesai (surface map + parameter inventory dari
  P2-P5) untuk memilih 3 vector berbasis evidence — lihat CORE.md PHASE 2 (ARM).

## Catatan adopsi (dangling references)

Skill ini saling cross-reference 3 skill yang **tidak ada di paket sumber**:
`hunt-xxe`, `hunt-html-injection`, `hunt-cache-poison`. Referensi tersebut
dangling-by-adoption — konteks chain-nya tetap terbaca, tapi file targetnya tidak ada.
Untuk XXE gunakan `tools/payloads/` + nuclei xxe tags; cache poisoning lihat
hunt-cors/hunt-subdomain + research PortSwigger "Practical Web Cache Poisoning".

Doktrin LTX2 menang jika divergen: klaim SSRF/XSS tanpa OOB/eksekusi nyata = bukan
finding — sama persis dengan gate internal skill ini.
