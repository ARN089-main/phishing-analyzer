"""Check email headers for spoofing, auth failures, and relay clues."""

from dataclasses import dataclass, field
from datetime import datetime
from email.utils import parsedate_to_datetime
import ipaddress
import re

from .models import Finding
from .parser import ParsedEmail

# Simple list of common impersonation keywords found in display names
IMPERSONATED_BRANDS = {
    "microsoft", "office 365", "office365", "outlook", "google", "gmail",
    "paypal", "amazon", "apple", "icloud", "dhl", "fedex", "ups", "netflix",
    "linkedin", "zoom", "slack", "github", "adobe", "dropbox", "docusign",
    "hdfc", "icici", "sbi", "axis bank", "kotak", "paytm",
}

ROLE_NAMES = {
    "it support", "it helpdesk", "helpdesk", "security team", "admin",
    "administrator", "hr", "human resources", "payroll", "accounts payable",
    "billing", "ceo", "cfo", "director", "finance",
}

FREE_EMAIL_DOMAINS = {
    "gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "live.com",
    "icloud.com", "proton.me", "protonmail.com", "yandex.com", "mail.com",
    "aol.com", "rediffmail.com", "zoho.com",
}

IP_REGEX = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
AUTH_RESULT_REGEX = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z0-9_-]+)", re.IGNORECASE)
MSG_ID_DOMAIN_REGEX = re.compile(r"@([a-zA-Z0-9.-]+)")
MULTI_WORD_DOMAIN_SPLIT = re.compile(r"[^a-z0-9]+")


@dataclass
class ReceivedHop:
    raw: str
    from_part: str
    by_part: str
    ip_addresses: list[str] = field(default_factory=list)
    timestamp_iso: str = ""
    delay_seconds: int | None = None


@dataclass
class HeaderAnalysis:
    from_addr: str = ""
    from_name: str = ""
    from_domain: str = ""
    reply_to_addr: str = ""
    reply_to_domain: str = ""
    return_path: str = ""
    return_path_domain: str = ""
    message_id_domain: str = ""
    spf: str = "not found"
    dkim: str = "not found"
    dmarc: str = "not found"
    auth_header_count: int = 0
    originating_ip: str = ""
    hops: list[ReceivedHop] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)


def _domain_from_email(addr: str) -> str:
    if "@" in addr:
        return addr.rsplit("@", 1)[1].lower().strip("<> ")
    return ""


def _base_domain(domain: str) -> str:
    """Return a simple organizational domain (good enough for common TLDs)."""
    parts = [p for p in domain.lower().strip(".").split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    # Handle common two-part country suffixes like .co.in, .co.uk, .org.in
    two_part_suffixes = {
        "co.in", "org.in", "net.in", "gov.in", "ac.in",
        "co.uk", "org.uk", "ac.uk", "com.au", "co.jp",
    }
    if ".".join(parts[-2:]) in two_part_suffixes and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _same_org(domain_a: str, domain_b: str) -> bool:
    if not domain_a or not domain_b:
        return False
    return _base_domain(domain_a) == _base_domain(domain_b)


def _is_public_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return ip.is_global


def _parse_auth_header(value: str) -> dict[str, str]:
    results: dict[str, str] = {}
    for mech, status in AUTH_RESULT_REGEX.findall(value):
        results[mech.lower()] = status.lower()
    return results


def _parse_received_hops(received_headers: list[str]) -> tuple[list[ReceivedHop], str]:
    """Parse Received headers from oldest (sender) to newest (recipient)."""
    hops_newest_first: list[ReceivedHop] = []
    for raw in received_headers:
        from_match = re.search(r"\bfrom\s+(.*?)(?=\s+\bby\b|\s+\bwith\b|;|$)", raw, re.IGNORECASE | re.DOTALL)
        by_match = re.search(r"\bby\s+(.*?)(?=\s+\bwith\b|\s+\bvia\b|\s+\bfor\b|\s+\bid\b|;|$)", raw, re.IGNORECASE | re.DOTALL)
        ips = [ip for ip in IP_REGEX.findall(raw) if _is_valid_ipv4(ip)]

        ts_iso = ""
        if ";" in raw:
            date_part = raw.rsplit(";", 1)[1].strip()
            try:
                ts_iso = parsedate_to_datetime(date_part).isoformat()
            except (TypeError, ValueError, IndexError):
                ts_iso = ""

        hops_newest_first.append(
            ReceivedHop(
                raw=" ".join(raw.split()),
                from_part=" ".join(from_match.group(1).split()) if from_match else "",
                by_part=" ".join(by_match.group(1).split()) if by_match else "",
                ip_addresses=ips,
                timestamp_iso=ts_iso,
            )
        )

    # Reverse so hop 1 is the earliest relay seen
    hops = list(reversed(hops_newest_first))
    originating_ip = ""
    prev_dt: datetime | None = None

    for hop in hops:
        for ip in hop.ip_addresses:
            if _is_public_ip(ip) and not originating_ip:
                originating_ip = ip
        if hop.timestamp_iso:
            try:
                cur_dt = datetime.fromisoformat(hop.timestamp_iso)
                if prev_dt is not None and cur_dt.tzinfo and prev_dt.tzinfo:
                    hop.delay_seconds = int((cur_dt - prev_dt).total_seconds())
                prev_dt = cur_dt
            except ValueError:
                pass

    return hops, originating_ip


def _is_valid_ipv4(ip_str: str) -> bool:
    try:
        ipaddress.IPv4Address(ip_str)
        return True
    except ValueError:
        return False


def analyze_headers(email: ParsedEmail) -> HeaderAnalysis:
    result = HeaderAnalysis()

    if email.from_addrs:
        result.from_addr = email.from_addrs[0].email
        result.from_name = email.from_addrs[0].name
        result.from_domain = email.from_addrs[0].domain

    if email.reply_to_addrs:
        result.reply_to_addr = email.reply_to_addrs[0].email
        result.reply_to_domain = email.reply_to_addrs[0].domain

    result.return_path = email.return_path
    result.return_path_domain = _domain_from_email(email.return_path)

    msg_id_match = MSG_ID_DOMAIN_REGEX.search(email.message_id)
    if msg_id_match:
        result.message_id_domain = msg_id_match.group(1).lower().strip("> ")

    # Parse Received hop chain
    result.hops, result.originating_ip = _parse_received_hops(email.received_headers)

    # Parse Authentication-Results.
    # The top-most header (index 0) is normally added by the receiving server.
    auth_headers = email.headers.get("authentication-results", [])
    result.auth_header_count = len(auth_headers)
    if auth_headers:
        top_auth = _parse_auth_header(auth_headers[0])
        result.spf = top_auth.get("spf", "not found")
        result.dkim = top_auth.get("dkim", "not found")
        result.dmarc = top_auth.get("dmarc", "not found")

        # Check whether a lower header contradicts the top header (possible forgery)
        if len(auth_headers) > 1:
            for lower in auth_headers[1:]:
                lower_auth = _parse_auth_header(lower)
                conflicts = [
                    f"{k}: top={top_auth[k]} vs lower={lower_auth[k]}"
                    for k in ("spf", "dkim", "dmarc")
                    if k in top_auth and k in lower_auth and top_auth[k] != lower_auth[k]
                ]
                if conflicts:
                    result.findings.append(
                        Finding(
                            rule_id="HDR-009",
                            category="Headers",
                            title="Conflicting Authentication-Results headers",
                            severity="high",
                            points=20,
                            evidence="; ".join(conflicts),
                            explanation=(
                                "An older Authentication-Results header disagrees with the top header "
                                "added by the receiving server. Attackers sometimes inject fake "
                                "'pass' headers before sending."
                            ),
                            mitre="T1656",
                        )
                    )
                    break

    # Fall back to Received-SPF if SPF wasn't listed in Authentication-Results
    if result.spf == "not found":
        spf_headers = email.headers.get("received-spf", [])
        if spf_headers:
            first_word = spf_headers[0].split()[0].lower().strip(";")
            if first_word in {"pass", "fail", "softfail", "neutral", "none", "temperror", "permerror"}:
                result.spf = first_word

    # Check if DKIM-Signature exists when status is missing
    has_dkim_sig = bool(email.headers.get("dkim-signature"))
    if result.dkim == "not found" and not has_dkim_sig:
        result.dkim = "missing"

    # Rule checks
    if result.spf in {"fail", "softfail", "permerror"}:
        is_hard_fail = result.spf in {"fail", "permerror"}
        result.findings.append(
            Finding(
                rule_id="HDR-001",
                category="Headers",
                title=f"SPF check failed ({result.spf})",
                severity="high" if is_hard_fail else "medium",
                points=20 if is_hard_fail else 12,
                evidence=f"spf={result.spf} (from={result.from_domain or 'unknown'})",
                explanation="The sending server is not authorized to send email for this domain.",
                mitre="T1566",
            )
        )

    if result.dkim in {"fail", "permerror"}:
        result.findings.append(
            Finding(
                rule_id="HDR-002",
                category="Headers",
                title=f"DKIM signature check failed ({result.dkim})",
                severity="high",
                points=20,
                evidence=f"dkim={result.dkim}",
                explanation="The cryptographic signature on this message did not validate.",
                mitre="T1566",
            )
        )

    if result.dmarc in {"fail"}:
        result.findings.append(
            Finding(
                rule_id="HDR-003",
                category="Headers",
                title="DMARC check failed",
                severity="high",
                points=25,
                evidence=f"dmarc={result.dmarc}",
                explanation="Both SPF and DKIM failed to align with the visible From domain.",
                mitre="T1656",
            )
        )

    # Missing all authentication headers is slightly suspicious (common in raw fake sends)
    if result.spf == "not found" and result.dmarc == "not found" and result.dkim in {"not found", "missing"}:
        result.findings.append(
            Finding(
                rule_id="HDR-004",
                category="Headers",
                title="No email authentication results present",
                severity="low",
                points=8,
                evidence="No Authentication-Results or Received-SPF headers found",
                explanation="Legitimate mail gateways normally record SPF, DKIM, and DMARC checks.",
            )
        )

    # From vs Reply-To mismatch
    if result.from_domain and result.reply_to_domain and not _same_org(result.from_domain, result.reply_to_domain):
        points = 20 if result.reply_to_domain in FREE_EMAIL_DOMAINS else 15
        result.findings.append(
            Finding(
                rule_id="HDR-005",
                category="Headers",
                title="Reply-To domain does not match From domain",
                severity="high" if points >= 20 else "medium",
                points=points,
                evidence=f"From: {result.from_addr} | Reply-To: {result.reply_to_addr}",
                explanation="Replies will go to a different organization than the sender shown to the user.",
                mitre="T1566.002",
            )
        )

    # From vs Return-Path mismatch
    if result.from_domain and result.return_path_domain and not _same_org(result.from_domain, result.return_path_domain):
        result.findings.append(
            Finding(
                rule_id="HDR-006",
                category="Headers",
                title="Return-Path domain differs from From domain",
                severity="medium",
                points=10,
                evidence=f"From: {result.from_domain} | Return-Path: {result.return_path}",
                explanation=(
                    "Bounce messages go to a different domain. This can happen with bulk mailing "
                    "services, so confirm whether it matches a known provider."
                ),
            )
        )

    # Display name spoofing (brand or role name in display name, unrelated sender domain)
    if result.from_name and result.from_domain:
        display_lower = result.from_name.lower()
        sender_base = _base_domain(result.from_domain)
        sender_label = sender_base.split(".")[0]

        matched_brand = next(
            (b for b in IMPERSONATED_BRANDS if re.search(rf"\b{re.escape(b)}\b", display_lower)),
            None,
        )
        if matched_brand:
            normalized_brand = "".join(MULTI_WORD_DOMAIN_SPLIT.split(matched_brand))
            if normalized_brand not in sender_label:
                result.findings.append(
                    Finding(
                        rule_id="HDR-007",
                        category="Headers",
                        title=f"Display name impersonates '{matched_brand}'",
                        severity="high",
                        points=25,
                        evidence=f'Display name: "{result.from_name}" <{result.from_addr}>',
                        explanation="The display name mentions a well-known brand, but the real email domain does not match.",
                        mitre="T1656",
                    )
                )

        # Look for an email address typed inside the display name (classic mobile trick)
        fake_addr = re.search(r"[\w.+-]+@[\w.-]+\.\w+", result.from_name)
        if fake_addr and fake_addr.group(0).lower() != result.from_addr:
            result.findings.append(
                Finding(
                    rule_id="HDR-007B",
                    category="Headers",
                    title="Fake email address embedded in display name",
                    severity="high",
                    points=25,
                    evidence=f'Display name: "{result.from_name}" <{result.from_addr}>',
                    explanation="Attackers put a trusted email inside the display name so victims miss the real address.",
                    mitre="T1656",
                )
            )

        # Role impersonation (CEO/IT/Payroll) from a free email provider
        matched_role = next(
            (r for r in ROLE_NAMES if re.search(rf"\b{re.escape(r)}\b", display_lower)),
            None,
        )
        if matched_role and result.from_domain in FREE_EMAIL_DOMAINS:
            result.findings.append(
                Finding(
                    rule_id="HDR-008",
                    category="Headers",
                    title="Corporate role name sent from a free email account",
                    severity="medium",
                    points=18,
                    evidence=f'Display name: "{result.from_name}" <{result.from_addr}>',
                    explanation="Internal roles like IT Support, HR, or CEO rarely email staff from personal webmail.",
                    mitre="T1566.002",
                )
            )

    # Suspicious Message-ID domain mismatch (lower weight because relays rewrite it sometimes)
    if (
        result.from_domain
        and result.message_id_domain
        and not _same_org(result.from_domain, result.message_id_domain)
        and result.message_id_domain in FREE_EMAIL_DOMAINS
    ):
        result.findings.append(
            Finding(
                rule_id="HDR-010",
                category="Headers",
                title="Message-ID uses an unrelated free email domain",
                severity="low",
                points=6,
                evidence=f"From: {result.from_domain} | Message-ID domain: {result.message_id_domain}",
                explanation="The Message-ID header suggests the email was created outside the claimed sender's mail system.",
            )
        )

    # Noticeable clock skew or negative hop delay (worth checking manually)
    for hop in result.hops:
        if hop.delay_seconds is not None and hop.delay_seconds < -300:
            result.findings.append(
                Finding(
                    rule_id="HDR-011",
                    category="Headers",
                    title="Negative timestamp jump in Received headers",
                    severity="low",
                    points=5,
                    evidence=f"Jump of {hop.delay_seconds}s at relay '{hop.by_part or hop.from_part}'",
                    explanation="Mail relay timestamps went backward by more than 5 minutes (clock skew or forged header).",
                )
            )
            break

    return result
