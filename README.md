# Phishing Analyzer

A simple command-line tool that helps SOC L1 analysts triage suspicious `.eml` emails quickly and safely. It runs completely offline with built-in Python modules (no extra packages or paid API keys needed), and also supports optional threat-intel lookups when you pass `--enrich`.

Every email gets a transparent **0–100 risk score**, a clear verdict (`BENIGN`, `SUSPICIOUS`, or `MALICIOUS`), **MITRE ATT&CK** mappings, **defanged IOCs**, and ready-to-paste analyst next steps — in plain text, Markdown ticket format, or JSON.

## How it works

```mermaid
flowchart LR
    eml[".eml file or folder"] --> parser["parser.py<br/>Headers, body & attachments<br/>(in memory only)"]
    parser --> headers["headers.py<br/>SPF/DKIM/DMARC, spoofing,<br/>Received hops"]
    parser --> urls["urls.py<br/>Link mismatch, IP/punycode,<br/>shorteners, lookalikes"]
    parser --> att["attachments.py<br/>Hashes, double ext, ZIP scan,<br/>magic-byte mismatch"]
    parser --> content["content.py<br/>Urgency/BEC cues, hidden HTML,<br/>defanged IOCs"]
    headers & urls & att & content --> enrich["enrich.py (optional --enrich)<br/>VirusTotal, AbuseIPDB, URLhaus<br/>+ 24h local cache"]
    enrich --> scoring["scoring.py<br/>0–100 score, verdict &<br/>MITRE ATT&CK tags"]
    scoring --> report["report.py<br/>Text · Markdown ticket · JSON"]
```

## Sample output

A full generated SOC triage ticket is available in [docs/sample-ticket.md](docs/sample-ticket.md). Running `make eval` across the 10-email synthetic sample set gives:

```text
Email file                           Expected     Got            Score  Time (ms)
----------------------------------------------------------------------------------
sample_benign.eml                    BENIGN       BENIGN           0/100      0.76  [OK]
benign_internal_hr.eml               BENIGN       BENIGN           0/100      0.21  [OK]
benign_bulk_mailer.eml               BENIGN       BENIGN          10/100      0.18  [OK]
benign_invoice_pdf.eml               BENIGN       BENIGN           0/100      0.23  [OK]
sample_phish.eml                     MALICIOUS    MALICIOUS      100/100      0.48  [OK]
phish_forged_auth_bec.eml            MALICIOUS    MALICIOUS      100/100      0.15  [OK]
phish_html_smuggling.eml             MALICIOUS    MALICIOUS      100/100      0.21  [OK]
phish_ip_punycode.eml                MALICIOUS    MALICIOUS      100/100      0.34  [OK]
phish_embedded_form.eml              MALICIOUS    MALICIOUS      100/100      0.32  [OK]
suspicious_shortener_urgent.eml      SUSPICIOUS   SUSPICIOUS      30/100      0.18  [OK]
----------------------------------------------------------------------------------
Exact verdict match: 10/10
Flagged threat detection (MALICIOUS/SUSPICIOUS vs BENIGN):
  True positives:  6 | False negatives: 0
  True negatives:  4 | False positives: 0
  Precision:       100.0%
  Recall:          100.0%
  False positives: 0.0%
Average scan time: 0.31 ms per email
```

> **Honest note:** These 10 emails are handcrafted synthetic samples used to verify that each rule behaves as designed and doesn't trigger falsely on common benign emails. Real-world phishing campaigns are noisier and require ongoing tuning and sandboxing.

## Quick start

```bash
# Scan a single email or an entire folder
python3 -m phish_analyzer samples/

# Create a Markdown SOC triage ticket
python3 -m phish_analyzer samples/sample_phish.eml --format md -o reports/ticket.md

# Export JSON (ready to feed into a SOAR script or Splunk later)
python3 -m phish_analyzer samples/sample_phish.eml --format json

# Optional: also check hashes, IPs, and URLs via API keys in .env
cp .env.example .env   # add any keys you want; leave blank to stay offline
python3 -m phish_analyzer samples/sample_phish.eml --enrich
```

Shortcut commands via `Makefile`:

```bash
make demo         # Scan all sample emails
make demo-md      # Print a Markdown ticket for sample_phish.eml
make demo-json    # Print JSON output for sample_phish.eml
make enrich-demo  # Test --enrich (skips cleanly if no API keys are set)
make test         # Run the 13 automated unit tests
make eval         # Run the labeled benchmark
```

## Detection rules

| Category | Rules | What they look for | MITRE ATT&CK |
|---|---|---|---|
| **Headers** | `HDR-001` – `HDR-011` | SPF/DKIM/DMARC failures, missing auth headers, `From` vs. `Reply-To` / `Return-Path` mismatch, display-name brand/role/email spoofing, conflicting `Authentication-Results` headers, `Message-ID` anomaly, negative relay timestamp jumps | T1566, T1566.002, T1656 |
| **URLs** | `URL-001` – `URL-008` | Visible text vs. destination mismatch, raw IP URLs, `@`-trick obfuscation, punycode (`xn--`), shorteners, risky TLDs, embedded HTML `<form action>`, lookalike brand domains (including brand subdomains on unrelated hosts) | T1566.002 |
| **Attachments** | `ATT-001` – `ATT-008` | Double extensions (`invoice.pdf.exe`), high-risk script/executable types, macro Office files, HTML/SVG phishing/smuggling cues, file-header (magic byte) mismatch vs. PDF/image, password-protected ZIPs, risky files inside ZIPs | T1566.001, T1036.008, T1027, T1027.006 |
| **Content** | `CNT-001` – `CNT-004` | Urgency/threat phrasing, credential prompts, payment/BEC language, hidden CSS styling (`display:none`, `font-size:0`, etc.) | T1566, T1566.002, T1027 |
| **Threat Intel** *(optional)* | `TI-001` – `TI-003` | VirusTotal (hash/IP/URL), AbuseIPDB (IP), and URLhaus (URL) reputation hits when `--enrich` is enabled | T1566, T1566.002 |

Verdict thresholds: **`0–24` BENIGN** · **`25–59` SUSPICIOUS** · **`60–100` MALICIOUS** (capped at 100).

## Problems caught & fixed while building

- **Substring false positives in display names:** Checking `"hr"` directly would have matched `"Christopher"`, and `"ups"` would have matched `"Groups"`. Fixed with word-boundary regex matching and covered with a unit test.
- **Brand subdomain bypass:** Early lookalike logic skipped any domain containing a known brand label, which would have missed `microsoft.attacker.test`. Tightened so only official base domains pass.
- **Compound leetspeak domains:** `micros0ft-secure-login.xyz` slipped past `brand in main_label` because of the `0` substitution. Checking the normalized string (`0→o`, `1→l`, etc.) fixed `URL-008`.
- **Fake auth header risk:** Mail gateways prepend `Authentication-Results` at the top, so lower headers can be forged by senders. The analyzer trusts only the top header and raises `HDR-009` if a lower header disagrees.
- **Mid-test base64 padding:** Caught a quick mistake in a synthetic test attachment and replaced it with clean encoded dummy text so decoding is accurate.

## Safety & privacy

- **Static inspection only:** Attachments are hashed and scanned in memory — never written to disk or executed.
- **Defanged output:** URLs, domains, IPs, and emails are defanged (`hxxps[:]//...`, `1[.]2[.]3[.]4`, `user[@]domain[.]test`) before display.
- **No raw file uploads:** `--enrich` only sends SHA-256 hashes, IPs, and URLs — never attachment contents or email bodies.
- **Safe test data:** Every file in `samples/` uses reserved fake domains (`.example`, `.test`), documentation IP ranges (RFC 5737), and harmless dummy bytes.

## Repository layout

```text
phishing-analyzer/
├── phish_analyzer/       # Core modules (parser, headers, urls, attachments, content, enrich, scoring, report, cli)
├── samples/              # 10 safe synthetic .eml files + labels.json
├── tests/                # Automated unittest suite (13 tests)
├── scripts/benchmark.py  # Runs corpus and prints precision, recall, FP rate, and runtime
├── docs/
│   └── sample-ticket.md  # Example Markdown SOC triage ticket output
├── Makefile              # Demo, test, enrich-demo, and benchmark shortcuts
├── .env.example          # Optional API key template
└── LICENSE               # MIT
```

## Limitations & next steps

- **Static only:** Does not render web pages, follow URL redirects, or run attachments in a sandbox.
- **Not covered yet:** QR codes in images (quishing), nested forwarded `.eml` (`message/rfc822`) attachments, live WHOIS/domain-age checks, and inspecting files inside encrypted ZIPs.
- **Small rule lists:** Brand names, risky TLDs, and phishing phrases are starter lists meant to be extended as you tune against real SOC queues.
- **Next steps:** Feed the JSON output directly into a **SOAR-lite** enrichment service connected to [soclab](https://github.com/ARN089-main/soclab) for automated alert triage and retro-hunting.

## License

[MIT](LICENSE)
