"""Core heuristic URL analyzer for PhishGuard.

All analysis runs 100% locally using only the Python standard library —
no URLs are fetched, resolved, or sent to any external service.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import ipaddress
import re
from urllib.parse import urlparse

SUSPICIOUS_KEYWORDS: dict[str, tuple[int, str]] = {
    "login": (6, "authentication"),
    "signin": (6, "authentication"),
    "sign-in": (6, "authentication"),
    "verify": (8, "verification"),
    "verification": (8, "verification"),
    "confirm": (6, "verification"),
    "otp": (10, "credentials"),
    "password": (10, "credentials"),
    "passcode": (10, "credentials"),
    "kyc": (9, "banking"),
    "bank": (7, "banking"),
    "upi": (8, "banking"),
    "wallet": (7, "banking"),
    "billing": (6, "banking"),
    "refund": (7, "social"),
    "reward": (7, "social"),
    "prize": (8, "social"),
    "urgent": (8, "urgency"),
    "suspended": (9, "urgency"),
    "locked": (8, "urgency"),
    "update": (5, "account"),
    "secure": (5, "account"),
    "account": (5, "account"),
}

COMMONLY_ABUSED_TLDS = {
    "zip",
    "mov",
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "top",
    "click",
    "xyz",
    "icu",
    "work",
    "support",
    "loan",
}

URL_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "ow.ly",
    "is.gd",
    "rb.gy",
    "cutt.ly",
    "shorturl.at",
    "tiny.cc",
}

BRAND_ROOTS: dict[str, tuple[str, ...]] = {
    "paypal": ("paypal.com",),
    "google": ("google.com", "google.co.in", "accounts.google.com"),
    "microsoft": ("microsoft.com", "live.com", "office.com"),
    "apple": ("apple.com", "icloud.com"),
    "amazon": ("amazon.com", "amazon.in"),
    "netflix": ("netflix.com",),
    "hdfc": ("hdfcbank.com",),
    "sbi": ("onlinesbi.sbi", "sbi.co.in"),
    "icici": ("icicibank.com",),
}

LEET_TRANS = str.maketrans({
    "0": "o",
    "1": "l",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
})


@dataclass(frozen=True)
class Finding:
    """Single heuristic signal triggered by a URL."""

    rule: str
    severity: str
    points: int
    message: str


@dataclass(frozen=True)
class UrlAnalysis:
    """Structured result returned by `analyze_url`."""

    url: str
    normalized_url: str
    hostname: str | None
    scheme: str
    score: int
    risk_level: str
    findings: list[Finding] = field(default_factory=list)
    recommendation: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "url": self.url,
            "normalized_url": self.normalized_url,
            "hostname": self.hostname,
            "scheme": self.scheme,
            "score": self.score,
            "risk_level": self.risk_level,
            "findings": [asdict(f) for f in self.findings],
            "recommendation": self.recommendation,
        }


def _risk_level(score: int) -> str:
    if score >= 55:
        return "HIGH"
    if score >= 25:
        return "MEDIUM"
    return "LOW"


def _recommendation(risk: str) -> str:
    if risk == "HIGH":
        return (
            "Avoid opening this link or entering credentials, OTPs, or payment details. "
            "Navigate directly to the official website or app instead."
        )
    if risk == "MEDIUM":
        return (
            "Proceed with caution. Verify the sender and domain independently before "
            "clicking or sharing any personal information."
        )
    return (
        "Few or no heuristic phishing signals were detected. Always confirm unexpected "
        "requests, as clean-looking URLs can still host malicious content."
    )


def _is_ip_literal(hostname: str) -> bool:
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def _matches_official_domain(hostname: str, official_domains: tuple[str, ...]) -> bool:
    return any(
        hostname == domain or hostname.endswith(f".{domain}")
        for domain in official_domains
    )


def _check_brand_impersonation(hostname: str, findings: list[Finding]) -> int:
    normalized_host = hostname.translate(LEET_TRANS)
    points = 0
    for brand, official_domains in BRAND_ROOTS.items():
        if _matches_official_domain(hostname, official_domains):
            continue
        if brand in normalized_host:
            # Avoid noisy short matches like "sbi" inside unrelated words
            if len(brand) <= 3 and not re.search(rf"(^|[.-]){brand}([.-]|$)", normalized_host):
                continue
            pts = 22
            points += pts
            findings.append(
                Finding(
                    rule="brand_impersonation",
                    severity="high",
                    points=pts,
                    message=(
                        f"Hostname '{hostname}' resembles '{brand}' but is not an "
                        f"official domain ({', '.join(official_domains)})."
                    ),
                )
            )
            break
    return points


def analyze_url(raw_url: str) -> UrlAnalysis:
    """Analyze a single URL using offline phishing heuristics.

    Raises:
        ValueError: If the input string is empty or cannot be parsed cleanly.
    """
    original = raw_url.strip()
    if not original:
        raise ValueError("URL must not be empty.")

    if "://" not in original:
        normalized = f"http://{original}"
        implicit_scheme = True
    else:
        normalized = original
        implicit_scheme = False

    parsed = urlparse(normalized)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise ValueError(f"Unsupported URL scheme '{scheme}'. Only http and https are analyzed.")

    hostname = parsed.hostname.lower() if parsed.hostname else None
    if not hostname:
        raise ValueError("URL does not contain a valid hostname.")

    findings: list[Finding] = []
    score = 0

    # 1. Transport security
    if scheme == "http" and not implicit_scheme:
        score += 10
        findings.append(
            Finding(
                rule="insecure_scheme",
                severity="low",
                points=10,
                message="Uses unencrypted HTTP instead of HTTPS.",
            )
        )

    # 2. Userinfo / '@' obfuscation
    if "@" in parsed.netloc:
        score += 25
        findings.append(
            Finding(
                rule="userinfo_at_symbol",
                severity="high",
                points=25,
                message="Contains '@' in the authority section, which can disguise the real destination host.",
            )
        )

    # 3. IP-literal host
    if _is_ip_literal(hostname):
        score += 28
        findings.append(
            Finding(
                rule="ip_literal_host",
                severity="high",
                points=28,
                message="Uses a raw IP address instead of a registered domain name.",
            )
        )
    else:
        # 4. Punycode / IDN homograph check
        labels = hostname.split(".")
        if any(label.startswith("xn--") for label in labels):
            score += 20
            findings.append(
                Finding(
                    rule="punycode_idn",
                    severity="medium",
                    points=20,
                    message="Hostname uses punycode ('xn--'), which can mask lookalike characters.",
                )
            )

        # 5. Deep subdomain nesting
        if len(labels) >= 4:
            score += 12
            findings.append(
                Finding(
                    rule="deep_subdomains",
                    severity="medium",
                    points=12,
                    message=f"Hostname has {len(labels)} dot-separated labels (excessive subdomain nesting).",
                )
            )

        # 6. Commonly abused TLDs
        tld = labels[-1]
        if tld in COMMONLY_ABUSED_TLDS:
            score += 10
            findings.append(
                Finding(
                    rule="risky_tld",
                    severity="low",
                    points=10,
                    message=f"Uses top-level domain '.{tld}', which appears frequently in phishing campaigns.",
                )
            )

        # 7. URL shortener
        if hostname in URL_SHORTENERS:
            score += 15
            findings.append(
                Finding(
                    rule="url_shortener",
                    severity="medium",
                    points=15,
                    message="Uses a URL shortener that hides the final destination until followed.",
                )
            )

        # 8. Excessive hyphens in domain
        hyphen_count = hostname.count("-")
        if hyphen_count >= 3:
            score += 10
            findings.append(
                Finding(
                    rule="excessive_hyphens",
                    severity="low",
                    points=10,
                    message=f"Hostname contains {hyphen_count} hyphens, common in throwaway phishing domains.",
                )
            )

        # 9. Brand lookalike / impersonation
        score += _check_brand_impersonation(hostname, findings)

    # 10. Non-standard port
    try:
        port = parsed.port
    except ValueError:
        score += 12
        findings.append(
            Finding(
                rule="invalid_port",
                severity="medium",
                points=12,
                message="URL contains an invalid network port.",
            )
        )
    else:
        if port is not None and port not in {80, 443}:
            score += 12
            findings.append(
                Finding(
                    rule="non_standard_port",
                    severity="medium",
                    points=12,
                    message=f"Uses non-standard port {port} instead of 80 or 443.",
                )
            )

    # 11. Length check
    if len(original) >= 120:
        score += 12
        findings.append(
            Finding(
                rule="excessive_length",
                severity="medium",
                points=12,
                message=f"URL is unusually long ({len(original)} characters).",
            )
        )
    elif len(original) >= 85:
        score += 6
        findings.append(
            Finding(
                rule="long_url",
                severity="low",
                points=6,
                message=f"URL is relatively long ({len(original)} characters).",
            )
        )

    # 12. Percent encoding abuse
    encoded_matches = re.findall(r"%[0-9a-fA-F]{2}", original)
    if len(encoded_matches) >= 3 or "%25" in original:
        score += 10
        findings.append(
            Finding(
                rule="percent_encoding",
                severity="medium",
                points=10,
                message="Contains heavy or nested percent-encoding that may obscure the path.",
            )
        )

    # 13. Suspicious keywords (capped so one path cannot dominate unfairly)
    lower_target = f"{hostname}{parsed.path}?{parsed.query}".lower()
    matched_categories: set[str] = set()
    kw_points = 0
    matched_words: list[str] = []
    for word, (pts, category) in SUSPICIOUS_KEYWORDS.items():
        if word in lower_target:
            matched_words.append(word)
            if category not in matched_categories:
                matched_categories.add(category)
                kw_points += pts
    if matched_words:
        applied = min(kw_points, 24)
        score += applied
        preview = ", ".join(sorted(matched_words)[:5])
        findings.append(
            Finding(
                rule="suspicious_keywords",
                severity="medium" if applied >= 14 else "low",
                points=applied,
                message=f"Contains phishing-associated keyword(s): {preview}.",
            )
        )

    final_score = min(score, 100)
    risk = _risk_level(final_score)

    return UrlAnalysis(
        url=original,
        normalized_url=normalized,
        hostname=hostname,
        scheme=scheme,
        score=final_score,
        risk_level=risk,
        findings=findings,
        recommendation=_recommendation(risk),
    )
