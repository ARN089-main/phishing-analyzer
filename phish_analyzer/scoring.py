"""Combine findings from all checks into one clear score and verdict."""

from dataclasses import dataclass, field
import time

from .attachments import AttachmentAnalysis, analyze_attachments
from .content import ContentAnalysis, analyze_content
from .enrich import EnrichmentResult, enrich_iocs
from .headers import HeaderAnalysis, analyze_headers
from .models import Finding
from .parser import ParsedEmail, parse_eml_file
from .urls import UrlAnalysis, analyze_urls

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}


@dataclass
class AnalysisResult:
    email: ParsedEmail
    headers: HeaderAnalysis
    urls: UrlAnalysis
    attachments: AttachmentAnalysis
    content: ContentAnalysis
    findings: list[Finding] = field(default_factory=list)
    score: int = 0
    verdict: str = "BENIGN"  # BENIGN | SUSPICIOUS | MALICIOUS
    mitre_techniques: list[str] = field(default_factory=list)
    recommended_actions: list[str] = field(default_factory=list)
    enrichment: EnrichmentResult | None = None
    elapsed_ms: float = 0.0

    def to_dict(self) -> dict:
        return {
            "file": self.email.source_path,
            "subject": self.email.subject,
            "date": self.email.date_iso or self.email.date_raw,
            "verdict": self.verdict,
            "score": self.score,
            "elapsed_ms": round(self.elapsed_ms, 2),
            "mitre_techniques": self.mitre_techniques,
            "headers": {
                "from": self.headers.from_addr,
                "from_name": self.headers.from_name,
                "reply_to": self.headers.reply_to_addr,
                "return_path": self.headers.return_path,
                "spf": self.headers.spf,
                "dkim": self.headers.dkim,
                "dmarc": self.headers.dmarc,
                "originating_ip": self.headers.originating_ip,
                "hop_count": len(self.headers.hops),
            },
            "findings": [
                {
                    "rule_id": f.rule_id,
                    "category": f.category,
                    "title": f.title,
                    "severity": f.severity,
                    "points": f.points,
                    "evidence": f.evidence,
                    "explanation": f.explanation,
                    "mitre": f.mitre,
                }
                for f in self.findings
            ],
            "attachments": [
                {
                    "filename": a.filename,
                    "content_type": a.content_type,
                    "detected_type": a.detected_type,
                    "size": a.size,
                    "md5": a.md5,
                    "sha1": a.sha1,
                    "sha256": a.sha256,
                    "notes": a.notes,
                }
                for a in self.attachments.items
            ],
            "iocs_defanged": self.content.iocs.defanged(),
            "enrichment": {
                "enabled": self.enrichment.enabled if self.enrichment else False,
                "providers_used": self.enrichment.providers_used if self.enrichment else [],
                "providers_skipped": self.enrichment.providers_skipped if self.enrichment else [],
                "lookup_count": len(self.enrichment.lookups) if self.enrichment else 0,
                "notes": self.enrichment.notes if self.enrichment else [],
            },
            "recommended_actions": self.recommended_actions,
        }


def _pick_verdict(score: int) -> str:
    if score >= 60:
        return "MALICIOUS"
    if score >= 25:
        return "SUSPICIOUS"
    return "BENIGN"


def _build_actions(verdict: str, findings: list[Finding], has_attachments: bool) -> list[str]:
    rule_ids = {f.rule_id for f in findings}
    if verdict == "BENIGN":
        return [
            "No strong phishing indicators found; release or close as a false positive after a quick sanity check.",
            "If a user still suspects fraud, verify the sender through a separate channel (phone or internal chat).",
        ]

    actions = []
    if verdict == "MALICIOUS":
        actions.append("Quarantine the email and block the sender domain/address at the mail gateway.")
        actions.append("Search mail logs for other recipients who received the same subject, sender, or IOCs.")
    else:
        actions.append("Keep the email quarantined pending manual review and verify the sender out-of-band.")

    if any(rid.startswith("URL-") for rid in rule_ids):
        actions.append("Check extracted URLs safely in a sandbox or URL reputation tool; do not open them directly.")
        actions.append("Check proxy/DNS logs to see if any user clicked the link, and reset passwords if credentials were entered.")

    if has_attachments and any(rid.startswith("ATT-") for rid in rule_ids):
        actions.append("Look up the attachment SHA-256 hash in threat-intel tools (do not upload sensitive company files).")
        actions.append("If any user opened the attachment, isolate the endpoint and trigger an EDR/AV scan.")

    if any(rid in {"HDR-001", "HDR-002", "HDR-003", "HDR-009"} for rid in rule_ids):
        actions.append("Document the SPF/DKIM/DMARC failures and originating IP in the SOC ticket.")

    actions.append("Notify the targeted user with clear guidance and record the incident in the ticketing system.")
    return actions


def analyze_email(email: ParsedEmail, enrich: bool = False) -> AnalysisResult:
    start = time.perf_counter()

    header_res = analyze_headers(email)
    url_res = analyze_urls(email)
    att_res = analyze_attachments(email)
    content_res = analyze_content(email, header_res, url_res, att_res)

    enrichment_res: EnrichmentResult | None = None
    if enrich:
        enrichment_res = enrich_iocs(
            ips=content_res.iocs.ips,
            urls=content_res.iocs.urls,
            sha256_hashes=content_res.iocs.sha256_hashes,
        )

    findings = header_res.findings + url_res.findings + att_res.findings + content_res.findings
    if enrichment_res:
        findings.extend(enrichment_res.findings)
    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), -f.points, f.rule_id))

    score = min(100, sum(f.points for f in findings))
    verdict = _pick_verdict(score)
    mitre = sorted({f.mitre for f in findings if f.mitre})
    actions = _build_actions(verdict, findings, bool(att_res.items))
    elapsed_ms = (time.perf_counter() - start) * 1000.0

    return AnalysisResult(
        email=email,
        headers=header_res,
        urls=url_res,
        attachments=att_res,
        content=content_res,
        findings=findings,
        score=score,
        verdict=verdict,
        mitre_techniques=mitre,
        recommended_actions=actions,
        enrichment=enrichment_res,
        elapsed_ms=elapsed_ms,
    )


def analyze_file(path: str, enrich: bool = False) -> AnalysisResult:
    return analyze_email(parse_eml_file(path), enrich=enrich)
