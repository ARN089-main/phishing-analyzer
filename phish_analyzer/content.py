"""Inspect email text and HTML for social-engineering clues and extract IOCs."""

from dataclasses import dataclass, field
import ipaddress
import re

from .attachments import AttachmentAnalysis
from .headers import HeaderAnalysis
from .models import Finding
from .parser import ParsedEmail
from .urls import UrlAnalysis, defang

URGENCY_PHRASES = [
    "urgent", "immediately", "action required", "within 24 hours",
    "within 12 hours", "account suspended", "account will be closed",
    "account locked", "final notice", "last warning", "verify now",
    "expire today", "expires soon", "unusual activity", "unauthorized access",
]

CREDENTIAL_PHRASES = [
    "verify your account", "confirm your password", "reset your password",
    "update your payment", "sign in to continue", "keep your same password",
    "re-enter your credentials", "validate your mailbox", "login required",
    "click below to verify", "update billing",
]

PAYMENT_BEC_PHRASES = [
    "wire transfer", "gift card", "bank details changed", "updated invoice",
    "new bank account", "keep this confidential", "are you at your desk",
    "process this payment", "outstanding balance", "urgent payment",
]

HIDDEN_HTML_REGEX = re.compile(
    r"display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:px|pt|em)?|opacity\s*:\s*0\b",
    re.IGNORECASE,
)

EMAIL_REGEX = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b")
IP_REGEX = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
TAG_STRIP_REGEX = re.compile(r"<[^>]+>")


@dataclass
class IocBundle:
    ips: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    emails: list[str] = field(default_factory=list)
    sha256_hashes: list[str] = field(default_factory=list)

    def defanged(self) -> dict[str, list[str]]:
        return {
            "ips": [defang(x) for x in self.ips],
            "domains": [defang(x) for x in self.domains],
            "urls": [defang(x) for x in self.urls],
            "emails": [x.replace("@", "[@]").replace(".", "[.]") for x in self.emails],
            "sha256_hashes": list(self.sha256_hashes),
        }


@dataclass
class ContentAnalysis:
    urgency_hits: list[str] = field(default_factory=list)
    credential_hits: list[str] = field(default_factory=list)
    bec_hits: list[str] = field(default_factory=list)
    has_hidden_html: bool = False
    iocs: IocBundle = field(default_factory=IocBundle)
    findings: list[Finding] = field(default_factory=list)


def _visible_text(email: ParsedEmail) -> str:
    if email.plain_body:
        return email.plain_body
    if email.html_body:
        text = re.sub(r"(?is)<(script|style).*?>.*?</\1>", " ", email.html_body)
        return " ".join(TAG_STRIP_REGEX.sub(" ", text).split())
    return ""


def _is_valid_public_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.IPv4Address(ip_str)
    except ValueError:
        return False
    return ip.is_global


def analyze_content(
    email: ParsedEmail,
    header_res: HeaderAnalysis,
    url_res: UrlAnalysis,
    att_res: AttachmentAnalysis,
) -> ContentAnalysis:
    result = ContentAnalysis()

    combined = f"{email.subject}\n{_visible_text(email)}".lower()
    result.urgency_hits = [p for p in URGENCY_PHRASES if p in combined]
    result.credential_hits = [p for p in CREDENTIAL_PHRASES if p in combined]
    result.bec_hits = [p for p in PAYMENT_BEC_PHRASES if p in combined]

    if result.urgency_hits:
        result.findings.append(
            Finding(
                rule_id="CNT-001",
                category="Content",
                title="Urgency or threat language detected",
                severity="low" if len(result.urgency_hits) == 1 else "medium",
                points=8 if len(result.urgency_hits) == 1 else 14,
                evidence=", ".join(result.urgency_hits[:5]),
                explanation="Attackers pressure users to act quickly so they skip normal checks.",
                mitre="T1566",
            )
        )

    if result.credential_hits:
        result.findings.append(
            Finding(
                rule_id="CNT-002",
                category="Content",
                title="Credential or account-verification prompt detected",
                severity="medium",
                points=15,
                evidence=", ".join(result.credential_hits[:5]),
                explanation="The message asks the reader to verify a password, login, or payment details.",
                mitre="T1566.002",
            )
        )

    if result.bec_hits:
        result.findings.append(
            Finding(
                rule_id="CNT-003",
                category="Content",
                title="Payment diversion or BEC-style phrasing detected",
                severity="medium",
                points=15,
                evidence=", ".join(result.bec_hits[:5]),
                explanation="Phrases like gift cards, secrecy, or changed bank details match Business Email Compromise.",
                mitre="T1566",
            )
        )

    # Hidden HTML tricks (common for bypassing keyword filters)
    if email.html_body and HIDDEN_HTML_REGEX.search(email.html_body):
        result.has_hidden_html = True
        result.findings.append(
            Finding(
                rule_id="CNT-004",
                category="Content",
                title="Hidden HTML styling found in email body",
                severity="medium",
                points=10,
                evidence="Found CSS hiding text (display:none, visibility:hidden, font-size:0, or opacity:0)",
                explanation="Phishing kits hide random text to confuse spam filters while showing a clean message.",
                mitre="T1027",
            )
        )

    # Collect unique IOCs across headers, URLs, body, and attachments
    ips: set[str] = set()
    if header_res.originating_ip:
        ips.add(header_res.originating_ip)
    for hop in header_res.hops:
        for ip in hop.ip_addresses:
            if _is_valid_public_ip(ip):
                ips.add(ip)
    for ip in IP_REGEX.findall(_visible_text(email)):
        if _is_valid_public_ip(ip):
            ips.add(ip)

    domains: set[str] = set(url_res.domains)
    for d in (header_res.from_domain, header_res.reply_to_domain, header_res.return_path_domain):
        if d:
            domains.add(d)

    emails: set[str] = set()
    for addr in (header_res.from_addr, header_res.reply_to_addr, header_res.return_path):
        if addr and "@" in addr:
            emails.add(addr)
    for addr in EMAIL_REGEX.findall(_visible_text(email)):
        emails.add(addr.lower())

    urls = sorted({link.url for link in url_res.links})
    sha256_hashes = sorted({item.sha256 for item in att_res.items})

    result.iocs = IocBundle(
        ips=sorted(ips),
        domains=sorted(domains),
        urls=urls,
        emails=sorted(emails),
        sha256_hashes=sha256_hashes,
    )
    return result
