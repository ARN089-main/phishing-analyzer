"""Extract and inspect URLs from plain-text and HTML email bodies."""

from dataclasses import dataclass, field
from html.parser import HTMLParser
import ipaddress
import re
from urllib.parse import urlparse

from .models import Finding
from .parser import ParsedEmail

URL_REGEX = re.compile(r"https?://[^\s<>'\"()\[\]]+", re.IGNORECASE)

SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "rb.gy", "cutt.ly", "shorturl.at", "tiny.cc", "rebrand.ly", "buff.ly",
}

SUSPICIOUS_TLDS = {
    "zip", "mov", "xyz", "top", "click", "link", "support", "rest",
    "gq", "tk", "ml", "cf", "ga", "icu", "monster", "buzz", "work", "cfd",
}

KNOWN_BRANDS = {
    "microsoft", "google", "paypal", "amazon", "apple", "netflix",
    "linkedin", "github", "docusign", "dropbox", "outlook", "office365",
    "adobe", "zoom", "slack", "hdfcbank", "icicibank", "onlinesbi",
}


@dataclass
class ExtractedLink:
    url: str
    domain: str
    anchor_text: str = ""
    source: str = "text"  # text | html_href | html_form


@dataclass
class UrlAnalysis:
    links: list[ExtractedLink] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)


class _LinkExtractor(HTMLParser):
    """Simple HTML parser that pulls out <a href> links and <form action> targets."""

    def __init__(self) -> None:
        super().__init__()
        self.links: list[tuple[str, str, str]] = []  # (url, anchor_text, source)
        self._in_anchor = False
        self._current_href = ""
        self._anchor_chunks: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {k.lower(): (v or "").strip() for k, v in attrs}
        if tag.lower() == "a" and attr_map.get("href"):
            self._in_anchor = True
            self._current_href = attr_map["href"]
            self._anchor_chunks = []
        elif tag.lower() == "form" and attr_map.get("action"):
            self.links.append((attr_map["action"], "", "html_form"))

    def handle_data(self, data: str) -> None:
        if self._in_anchor:
            self._anchor_chunks.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "a" and self._in_anchor:
            text = " ".join("".join(self._anchor_chunks).split())
            self.links.append((self._current_href, text, "html_href"))
            self._in_anchor = False
            self._current_href = ""
            self._anchor_chunks = []


def defang(value: str) -> str:
    """Make URLs, domains, and IPs non-clickable for safe sharing in tickets."""
    out = re.sub(r"^https://", "hxxps[:]//", value, flags=re.IGNORECASE)
    out = re.sub(r"^http://", "hxxp[:]//", out, flags=re.IGNORECASE)
    out = out.replace(".", "[.]")
    return out


def _clean_url(raw: str) -> str:
    return raw.rstrip(".,;:!?\"')]>")


def _extract_domain(url: str) -> str:
    try:
        parsed = urlparse(url)
        return (parsed.hostname or "").lower().strip(".")
    except ValueError:
        return ""


def _is_ip_host(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _edit_distance(a: str, b: str) -> int:
    """Simple Levenshtein distance to spot typosquatted domains like 'paypa1'."""
    if len(a) < len(b):
        return _edit_distance(b, a)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ch_a in enumerate(a, start=1):
        curr = [i]
        for j, ch_b in enumerate(b, start=1):
            cost = 0 if ch_a == ch_b else 1
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def _normalize_lookalike(label: str) -> str:
    """Replace common number/letter swaps used in fake domains."""
    table = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "@": "a"})
    return label.replace("rn", "m").translate(table)


def _find_lookalike_brand(domain: str) -> str:
    labels = [p for p in domain.lower().split(".") if p]
    if not labels:
        return ""
    # Skip exact official-looking domains like login.microsoft.com or google.co.in
    official_bases = {"com", "org", "net", "in", "co.in", "co.uk", "io"}
    main_label = labels[-2] if len(labels) >= 2 else labels[0]
    suffix = ".".join(labels[-2:]) if len(labels) >= 3 and ".".join(labels[-2:]) in official_bases else labels[-1]
    if main_label in KNOWN_BRANDS and suffix in official_bases:
        return ""
    if len(labels) >= 3 and labels[-3] in KNOWN_BRANDS and ".".join(labels[-2:]) in official_bases:
        return ""
    # Flag subdomains trying to impersonate a brand on an unrelated domain (e.g. microsoft.evil.example)
    for sub in labels[:-2]:
        if sub in KNOWN_BRANDS and len(sub) >= 5:
            return sub
    # Check main domain label against known brands
    normalized = _normalize_lookalike(main_label)
    for brand in KNOWN_BRANDS:
        if main_label == brand:
            continue
        # Either "micros0ft" normalizes to "microsoft", or is 1 edit away,
        # or puts the brand inside a compound domain like "microsoft-secure-login"
        if normalized == brand and len(brand) >= 5:
            return brand
        if len(brand) >= 6 and _edit_distance(main_label, brand) == 1:
            return brand
        if len(brand) >= 6 and (brand in main_label or brand in normalized) and main_label != brand:
            return brand
    return ""


def _anchor_shows_different_domain(anchor_text: str, real_domain: str) -> str:
    """Check if clickable text looks like a domain/URL that differs from href."""
    match = re.search(r"(?:https?://)?([a-z0-9-]+(?:\.[a-z0-9-]+)+)", anchor_text.lower())
    if not match or not real_domain:
        return ""
    shown_domain = match.group(1).strip(".")
    # Ignore normal filenames like invoice.pdf
    if shown_domain.endswith((".pdf", ".doc", ".docx", ".xls", ".xlsx", ".zip", ".png", ".jpg")):
        return ""
    if shown_domain == real_domain:
        return ""
    if real_domain.endswith("." + shown_domain) or shown_domain.endswith("." + real_domain):
        return ""
    return shown_domain


def analyze_urls(email: ParsedEmail) -> UrlAnalysis:
    result = UrlAnalysis()
    seen: set[tuple[str, str, str]] = set()

    def add_link(url: str, anchor: str, source: str) -> None:
        cleaned = _clean_url(url)
        if not cleaned.lower().startswith(("http://", "https://")):
            return
        domain = _extract_domain(cleaned)
        key = (cleaned, anchor, source)
        if key in seen:
            return
        seen.add(key)
        result.links.append(ExtractedLink(url=cleaned, domain=domain, anchor_text=anchor, source=source))

    # Extract plain text URLs
    for match in URL_REGEX.findall(email.plain_body):
        add_link(match, "", "text")

    # Extract HTML links and forms
    if email.html_body:
        extractor = _LinkExtractor()
        extractor.feed(email.html_body)
        for url, anchor, source in extractor.links:
            add_link(url, anchor, source)

    result.domains = sorted({link.domain for link in result.links if link.domain})

    # Track rule hits so ten identical links don't add ten times the same penalty
    fired_rules: set[str] = set()

    for link in result.links:
        parsed = urlparse(link.url)
        host = link.domain

        # Form submitting straight to an external URL
        if link.source == "html_form" and "URL-007" not in fired_rules:
            fired_rules.add("URL-007")
            result.findings.append(
                Finding(
                    rule_id="URL-007",
                    category="URLs",
                    title="HTML form posts directly from the email body",
                    severity="high",
                    points=25,
                    evidence=f"Form action: {defang(link.url)}",
                    explanation="Phishing emails sometimes embed fake login forms inside HTML emails.",
                    mitre="T1566.002",
                )
            )

        # Anchor text shows one domain, href goes to another
        if link.anchor_text and "URL-001" not in fired_rules:
            shown = _anchor_shows_different_domain(link.anchor_text, host)
            if shown:
                fired_rules.add("URL-001")
                result.findings.append(
                    Finding(
                        rule_id="URL-001",
                        category="URLs",
                        title="Link text disagrees with its real destination",
                        severity="high",
                        points=25,
                        evidence=f"Shown: {defang(shown)} | Actual: {defang(link.url)}",
                        explanation="The visible link looks trusted, but clicking sends the user to another domain.",
                        mitre="T1566.002",
                    )
                )

        # IP address used instead of domain name
        if host and _is_ip_host(host) and "URL-002" not in fired_rules:
            fired_rules.add("URL-002")
            result.findings.append(
                Finding(
                    rule_id="URL-002",
                    category="URLs",
                    title="Link uses a raw IP address instead of a domain",
                    severity="high",
                    points=20,
                    evidence=f"URL: {defang(link.url)}",
                    explanation="Normal business emails almost never link users to bare IP addresses.",
                    mitre="T1566.002",
                )
            )

        # '@' trick hides the real host before the browser navigates
        if "@" in (parsed.netloc or "") and "URL-003" not in fired_rules:
            fired_rules.add("URL-003")
            result.findings.append(
                Finding(
                    rule_id="URL-003",
                    category="URLs",
                    title="URL uses '@' obfuscation",
                    severity="high",
                    points=20,
                    evidence=f"URL: {defang(link.url)}",
                    explanation="Text before '@' is treated as a username; the real website is after '@'.",
                    mitre="T1566.002",
                )
            )

        # Punycode / IDN homograph domain
        if "xn--" in host and "URL-004" not in fired_rules:
            fired_rules.add("URL-004")
            result.findings.append(
                Finding(
                    rule_id="URL-004",
                    category="URLs",
                    title="Link contains a punycode (IDN) domain",
                    severity="high",
                    points=20,
                    evidence=f"Domain: {defang(host)}",
                    explanation="Punycode domains can use lookalike non-Latin characters to mimic real brands.",
                    mitre="T1566.002",
                )
            )

        # URL shortener hides final destination
        if host in SHORTENER_DOMAINS and "URL-005" not in fired_rules:
            fired_rules.add("URL-005")
            result.findings.append(
                Finding(
                    rule_id="URL-005",
                    category="URLs",
                    title="Link uses a URL shortener",
                    severity="medium",
                    points=10,
                    evidence=f"URL: {defang(link.url)}",
                    explanation="Shortened links hide the true destination until clicked.",
                    mitre="T1566.002",
                )
            )

        # Risky TLD
        tld = host.rsplit(".", 1)[-1] if "." in host else ""
        if tld in SUSPICIOUS_TLDS and "URL-006" not in fired_rules:
            fired_rules.add("URL-006")
            result.findings.append(
                Finding(
                    rule_id="URL-006",
                    category="URLs",
                    title=f"Link uses a frequently abused top-level domain (.{tld})",
                    severity="medium",
                    points=10,
                    evidence=f"Domain: {defang(host)}",
                    explanation="Attackers heavily use cheap or deceptive TLDs for phishing pages.",
                    mitre="T1566.002",
                )
            )

        # Lookalike / typosquat domain
        if host and not _is_ip_host(host) and "URL-008" not in fired_rules:
            brand = _find_lookalike_brand(host)
            if brand:
                fired_rules.add("URL-008")
                result.findings.append(
                    Finding(
                        rule_id="URL-008",
                        category="URLs",
                        title=f"Link domain looks like an impersonation of '{brand}'",
                        severity="high",
                        points=25,
                        evidence=f"Domain: {defang(host)}",
                        explanation="The domain mimics a known brand using spelling tweaks or extra words.",
                        mitre="T1566.002",
                    )
                )

    return result
