import re
from urllib.parse import urlparse


def analyze_url(raw_url: str) -> dict:
    """Analyze a URL using transparent heuristic rules and return a risk report."""
    url = (raw_url or "").strip()
    if not url:
        return {
            "url": raw_url,
            "score": 0,
            "risk_level": "Invalid",
            "reasons": ["Please enter a URL to analyze."],
        }

    # Add scheme temporarily for parsing if omitted
    parse_target = url if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url) else f"http://{url}"
    parsed = urlparse(parse_target)

    score = 0
    reasons = []

    # 1. Check scheme (HTTP vs HTTPS)
    if parsed.scheme != "https":
        score += 20
        reasons.append("Uses HTTP instead of HTTPS (traffic is not encrypted in transit).")

    # 2. Check for '@' symbol in URL (can obscure actual destination host)
    if "@" in url:
        score += 25
        reasons.append("Contains '@' symbol, which can trick users about the real destination host.")

    hostname = (parsed.hostname or "").lower()
    if not hostname:
        return {
            "url": url,
            "score": 50,
            "risk_level": "High",
            "reasons": ["Could not parse a valid hostname from the URL."],
        }

    # 3. Check if hostname is a raw IPv4 address instead of a domain name
    if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", hostname):
        score += 25
        reasons.append("Uses a raw IP address instead of a domain name.")

    # 4. Check subdomain count
    parts = hostname.split(".")
    if len(parts) >= 4:
        score += 15
        reasons.append(f"Has multiple subdomains ({len(parts)} labels), sometimes used to mimic brands.")

    # 5. Check excessive hyphens in hostname
    hyphen_count = hostname.count("-")
    if hyphen_count >= 2:
        score += 15
        reasons.append(f"Contains {hyphen_count} hyphens in the domain name (common in lookalike domains).")

    # 6. Check unusually long URL
    if len(url) > 75:
        score += 10
        reasons.append(f"URL is quite long ({len(url)} characters), often used to hide deceptive paths.")

    # 7. Check common phishing/credential bait keywords in URL
    bait_keywords = ["login", "verify", "update", "secure", "account", "suspend", "confirm", "banking"]
    matched_keywords = [kw for kw in bait_keywords if kw in url.lower()]
    if matched_keywords:
        score += 15
        reasons.append(f"Contains sensitive/urgency keywords in URL: {', '.join(matched_keywords)}.")

    score = min(score, 100)

    if score >= 50:
        risk_level = "High"
    elif score >= 25:
        risk_level = "Medium"
    else:
        risk_level = "Low"

    if not reasons:
        reasons.append("No basic heuristic red flags detected (always verify context and sender).")

    return {
        "url": url,
        "score": score,
        "risk_level": risk_level,
        "reasons": reasons,
    }