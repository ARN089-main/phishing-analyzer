"""Format analysis results for the terminal, Markdown tickets, or JSON."""

import json

from .scoring import AnalysisResult
from .urls import defang


def format_terminal(result: AnalysisResult) -> str:
    h = result.headers
    lines = [
        "=" * 68,
        f"File:    {result.email.source_path}",
        f"Verdict: {result.verdict}  (Score: {result.score}/100 | {result.elapsed_ms:.1f} ms)",
        f"Subject: {result.email.subject or '(no subject)'}",
        f"From:    {h.from_name + ' ' if h.from_name else ''}<{h.from_addr or 'unknown'}>",
    ]
    if h.reply_to_addr:
        lines.append(f"Reply-To: {h.reply_to_addr}")
    if h.return_path:
        lines.append(f"Return:  {h.return_path}")
    lines.append(
        f"Auth:    SPF={h.spf} | DKIM={h.dkim} | DMARC={h.dmarc}"
    )
    if h.originating_ip:
        lines.append(f"Orig IP: {defang(h.originating_ip)}  ({len(h.hops)} relay hop(s))")
    else:
        lines.append(f"Hops:    {len(h.hops)} relay hop(s) (no public originating IP found)")

    if result.mitre_techniques:
        lines.append(f"MITRE:   {', '.join(result.mitre_techniques)}")

    lines.append("-" * 68)
    if result.findings:
        lines.append(f"Findings ({len(result.findings)}):")
        for f in result.findings:
            mitre_tag = f" [{f.mitre}]" if f.mitre else ""
            lines.append(f"  [{f.severity.upper():6}] {f.rule_id} (+{f.points:2}){mitre_tag} {f.title}")
            lines.append(f"           Evidence: {f.evidence}")
            lines.append(f"           Why:      {f.explanation}")
    else:
        lines.append("Findings: None triggered.")

    if result.attachments.items:
        lines.append("-" * 68)
        lines.append(f"Attachments ({len(result.attachments.items)}):")
        for a in result.attachments.items:
            notes = f" | Flags: {', '.join(a.notes)}" if a.notes else ""
            lines.append(f"  - {a.filename} ({a.size} bytes, detected: {a.detected_type}){notes}")
            lines.append(f"    SHA-256: {a.sha256}")

    defanged = result.content.iocs.defanged()
    has_iocs = any(defanged.values())
    if has_iocs:
        lines.append("-" * 68)
        lines.append("Defanged IOCs:")
        for label, key in (
            ("IPs", "ips"),
            ("Domains", "domains"),
            ("URLs", "urls"),
            ("Emails", "emails"),
            ("SHA-256", "sha256_hashes"),
        ):
            items = defanged[key]
            if items:
                lines.append(f"  {label}: {', '.join(items[:8])}" + (f" (+{len(items) - 8} more)" if len(items) > 8 else ""))

    if result.enrichment and result.enrichment.enabled:
        lines.append("-" * 68)
        used = ", ".join(result.enrichment.providers_used) if result.enrichment.providers_used else "none"
        lines.append(f"Threat Intel (--enrich): providers used = {used} ({len(result.enrichment.lookups)} lookup(s))")
        for note in result.enrichment.notes:
            lines.append(f"  Note: {note}")

    lines.append("-" * 68)
    lines.append("Next steps for L1 analyst:")
    for idx, action in enumerate(result.recommended_actions, start=1):
        lines.append(f"  {idx}. {action}")
    lines.append("=" * 68)
    return "\n".join(lines)


def format_markdown(result: AnalysisResult) -> str:
    h = result.headers
    defanged = result.content.iocs.defanged()

    lines = [
        f"# Email Triage Ticket — {result.verdict} ({result.score}/100)",
        "",
        "## Summary",
        "",
        "| Field | Value |",
        "|---|---|",
        f"| File | `{result.email.source_path}` |",
        f"| Verdict | **{result.verdict}** ({result.score}/100) |",
        f"| Subject | {result.email.subject or '(no subject)'} |",
        f"| Date | {result.email.date_iso or result.email.date_raw or 'unknown'} |",
        f"| From | {h.from_name + ' ' if h.from_name else ''}`{h.from_addr or 'unknown'}` |",
        f"| Reply-To | `{h.reply_to_addr or 'none'}` |",
        f"| Return-Path | `{h.return_path or 'none'}` |",
        f"| Auth Results | SPF=`{h.spf}` · DKIM=`{h.dkim}` · DMARC=`{h.dmarc}` |",
        f"| Originating IP | `{defang(h.originating_ip) if h.originating_ip else 'none detected'}` |",
        f"| MITRE ATT&CK | {', '.join(result.mitre_techniques) if result.mitre_techniques else 'none'} |",
        "",
        "## Triggered Findings",
        "",
    ]

    if result.findings:
        lines.extend([
            "| Rule | Severity | Points | MITRE | Finding | Evidence |",
            "|---|---|---|---|---|---|",
        ])
        for f in result.findings:
            evidence = f.evidence.replace("|", "\\|")
            lines.append(
                f"| `{f.rule_id}` | {f.severity.upper()} | +{f.points} | {f.mitre or '-'} | {f.title} | `{evidence}` |"
            )
    else:
        lines.append("No suspicious indicators were triggered.")

    if result.attachments.items:
        lines.extend([
            "",
            "## Attachments (Static Metadata Only)",
            "",
            "| Filename | Size | Declared Type | Detected Type | SHA-256 | Notes |",
            "|---|---|---|---|---|---|",
        ])
        for a in result.attachments.items:
            notes = "; ".join(a.notes) if a.notes else "none"
            lines.append(
                f"| `{a.filename}` | {a.size} B | `{a.content_type}` | {a.detected_type} | `{a.sha256}` | {notes} |"
            )

    lines.extend(["", "## Defanged IOCs", ""])
    any_ioc = False
    for label, key in (
        ("IPs", "ips"),
        ("Domains", "domains"),
        ("URLs", "urls"),
        ("Email Addresses", "emails"),
        ("SHA-256 Hashes", "sha256_hashes"),
    ):
        if defanged[key]:
            any_ioc = True
            lines.append(f"- **{label}:** " + ", ".join(f"`{v}`" for v in defanged[key]))
    if not any_ioc:
        lines.append("- None extracted.")

    if result.enrichment and result.enrichment.enabled:
        used = ", ".join(result.enrichment.providers_used) if result.enrichment.providers_used else "none"
        lines.extend([
            "",
            "## Threat-Intel Enrichment",
            "",
            f"- **Providers used:** {used} ({len(result.enrichment.lookups)} lookup(s))",
        ])
        for skipped in result.enrichment.providers_skipped:
            lines.append(f"- **Skipped:** {skipped}")
        for note in result.enrichment.notes:
            lines.append(f"- **Note:** {note}")

    lines.extend(["", "## Recommended Analyst Actions", ""])
    for idx, action in enumerate(result.recommended_actions, start=1):
        lines.append(f"{idx}. {action}")

    return "\n".join(lines) + "\n"


def format_json(results: list[AnalysisResult]) -> str:
    payload = results[0].to_dict() if len(results) == 1 else [r.to_dict() for r in results]
    return json.dumps(payload, indent=2)
