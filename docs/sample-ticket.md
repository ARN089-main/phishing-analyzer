# Email Triage Ticket — MALICIOUS (100/100)

## Summary

| Field | Value |
|---|---|
| File | `samples/sample_phish.eml` |
| Verdict | **MALICIOUS** (100/100) |
| Subject | URGENT: Action Required - Account Suspended Within 24 Hours |
| Date | 2026-12-17T09:11:30+05:30 |
| From | Microsoft IT Support `alerts@micros0ft-support.xyz` |
| Reply-To | `helpdesk.verify@gmail.com` |
| Return-Path | `bounce@sender-box.test` |
| Auth Results | SPF=`fail` · DKIM=`fail` · DMARC=`fail` |
| Originating IP | `none detected` |
| MITRE ATT&CK | T1027, T1036.008, T1566, T1566.001, T1566.002, T1656 |

## Triggered Findings

| Rule | Severity | Points | MITRE | Finding | Evidence |
|---|---|---|---|---|---|
| `ATT-001` | HIGH | +35 | T1566.001 | Double extension hides a risky file type | `invoice.pdf.exe (sha256=e6d17ea3552a9438...)` |
| `ATT-005` | HIGH | +35 | T1036.008 | Attachment file header does not match PDF type | `invoice.pdf.exe \| declared=application/pdf \| detected=Windows executable (PE/EXE/DLL)` |
| `HDR-003` | HIGH | +25 | T1656 | DMARC check failed | `dmarc=fail` |
| `HDR-007` | HIGH | +25 | T1656 | Display name impersonates 'microsoft' | `Display name: "Microsoft IT Support" <alerts@micros0ft-support.xyz>` |
| `URL-001` | HIGH | +25 | T1566.002 | Link text disagrees with its real destination | `Shown: login[.]microsoft[.]com \| Actual: hxxps[:]//micros0ft-secure-login[.]xyz/auth` |
| `URL-008` | HIGH | +25 | T1566.002 | Link domain looks like an impersonation of 'microsoft' | `Domain: micros0ft-secure-login[.]xyz` |
| `HDR-001` | HIGH | +20 | T1566 | SPF check failed (fail) | `spf=fail (from=micros0ft-support.xyz)` |
| `HDR-002` | HIGH | +20 | T1566 | DKIM signature check failed (fail) | `dkim=fail` |
| `HDR-005` | HIGH | +20 | T1566.002 | Reply-To domain does not match From domain | `From: alerts@micros0ft-support.xyz \| Reply-To: helpdesk.verify@gmail.com` |
| `CNT-002` | MEDIUM | +15 | T1566.002 | Credential or account-verification prompt detected | `confirm your password` |
| `CNT-001` | MEDIUM | +14 | T1566 | Urgency or threat language detected | `urgent, immediately, action required, within 24 hours, account suspended` |
| `CNT-004` | MEDIUM | +10 | T1027 | Hidden HTML styling found in email body | `Found CSS hiding text (display:none, visibility:hidden, font-size:0, or opacity:0)` |
| `HDR-006` | MEDIUM | +10 | - | Return-Path domain differs from From domain | `From: micros0ft-support.xyz \| Return-Path: bounce@sender-box.test` |
| `URL-006` | MEDIUM | +10 | T1566.002 | Link uses a frequently abused top-level domain (.xyz) | `Domain: micros0ft-secure-login[.]xyz` |
| `HDR-010` | LOW | +6 | - | Message-ID uses an unrelated free email domain | `From: micros0ft-support.xyz \| Message-ID domain: gmail.com` |

## Attachments (Static Metadata Only)

| Filename | Size | Declared Type | Detected Type | SHA-256 | Notes |
|---|---|---|---|---|---|
| `invoice.pdf.exe` | 36 B | `application/pdf` | Windows executable (PE/EXE/DLL) | `e6d17ea3552a9438daf1a04afe863382f3aa284f3277469c92594a50c84fd93b` | Double extension (.pdf.exe); Mismatch: claims PDF, actually Windows executable (PE/EXE/DLL) |

## Defanged IOCs

- **Domains:** `gmail[.]com`, `micros0ft-secure-login[.]xyz`, `micros0ft-support[.]xyz`, `sender-box[.]test`
- **URLs:** `hxxps[:]//micros0ft-secure-login[.]xyz/auth`
- **Email Addresses:** `alerts[@]micros0ft-support[.]xyz`, `bounce[@]sender-box[.]test`, `helpdesk[.]verify[@]gmail[.]com`
- **SHA-256 Hashes:** `e6d17ea3552a9438daf1a04afe863382f3aa284f3277469c92594a50c84fd93b`

## Recommended Analyst Actions

1. Quarantine the email and block the sender domain/address at the mail gateway.
2. Search mail logs for other recipients who received the same subject, sender, or IOCs.
3. Check extracted URLs safely in a sandbox or URL reputation tool; do not open them directly.
4. Check proxy/DNS logs to see if any user clicked the link, and reset passwords if credentials were entered.
5. Look up the attachment SHA-256 hash in threat-intel tools (do not upload sensitive company files).
6. If any user opened the attachment, isolate the endpoint and trigger an EDR/AV scan.
7. Document the SPF/DKIM/DMARC failures and originating IP in the SOC ticket.
8. Notify the targeted user with clear guidance and record the incident in the ticketing system.

