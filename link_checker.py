"""Phishing Link Checker — educational, defender-focused.

Analyses a suspicious link LOCALLY (the link is never opened or visited)
and explains the warning signs in plain English and Bengali.

Usage:
    python3 link_checker.py "https://example.com/login"
"""
from __future__ import annotations

import re
import sys
from dataclasses import dataclass, field
from urllib.parse import urlparse, unquote, parse_qs

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "ln.run", "rb.gy", "cutt.ly", "shorturl.at", "rebrand.ly", "s.id",
}

# brand -> official domains (a link mentioning the brand elsewhere is suspect)
BRANDS = {
    "facebook": {"facebook.com", "fb.com", "meta.com"},
    "instagram": {"instagram.com"},
    "google": {"google.com", "gmail.com", "youtube.com"},
    "bkash": {"bkash.com"},
    "nagad": {"nagad.com.bd"},
    "whatsapp": {"whatsapp.com", "wa.me"},
    "paypal": {"paypal.com"},
    "microsoft": {"microsoft.com", "live.com", "outlook.com"},
    "apple": {"apple.com", "icloud.com"},
    "amazon": {"amazon.com"},
    "netflix": {"netflix.com"},
}

SUSPICIOUS_WORDS = ["login", "verify", "secure", "account", "update",
                    "confirm", "password", "otp", "bonus", "free",
                    "winner", "prize", "urgent", "suspended", "unlock"]


@dataclass
class Finding:
    level: str      # high | medium | low
    en: str
    bn: str


@dataclass
class Report:
    url: str
    score: int                      # 0 safe .. 100 very risky
    verdict_en: str
    verdict_bn: str
    findings: list[Finding] = field(default_factory=list)


def _registrable(host: str) -> str:
    parts = host.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def check_link(raw: str) -> Report:
    url = raw.strip()
    findings: list[Finding] = []
    score = 0
    if not url:
        return Report(url, 0, "No link given.", "কোনো link দেওয়া হয়নি।")

    candidate = url if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url) else "http://" + url
    parsed = urlparse(candidate)
    host = (parsed.hostname or "").lower()
    full = unquote(url).lower()

    if parsed.scheme not in ("http", "https"):
        score += 40
        findings.append(Finding("high",
            f"Unusual scheme '{parsed.scheme}:' — normal websites use https.",
            "অস্বাভাবিক scheme — সাধারণ website https ব্যবহার করে।"))
    elif parsed.scheme == "http":
        score += 15
        findings.append(Finding("medium",
            "Not HTTPS — data sent here is not encrypted.",
            "HTTPS নেই — এখানে পাঠানো তথ্য সুরক্ষিত নয়।"))

    if host in SHORTENERS:
        score += 30
        findings.append(Finding("high",
            f"'{host}' is a link shortener — the real destination is hidden.",
            f"'{host}' একটি short link — আসল গন্তব্য লুকানো আছে।"))

    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
        score += 30
        findings.append(Finding("high",
            "The address is a raw IP number, not a website name.",
            "ঠিকানাটা website-এর নাম নয়, শুধু IP সংখ্যা।"))

    if "xn--" in host:
        score += 35
        findings.append(Finding("high",
            "Punycode domain (xn--) — often used to fake look-alike names.",
            "Punycode domain (xn--) — নকল নাম বানাতে প্রায়ই ব্যবহৃত হয়।"))

    if "@" in parsed.netloc:
        score += 35
        findings.append(Finding("high",
            "Contains '@' before the host — the part before it is a decoy.",
            "Host-এর আগে '@' আছে — আগের অংশটা ধোঁকা।"))

    if host.count(".") >= 4:
        score += 15
        findings.append(Finding("medium",
            "Many subdomains — a common trick to look official.",
            "অনেক subdomain — অফিসিয়াল দেখানোর সাধারণ কৌশল।"))

    if re.search(r"\d", host) and re.search(r"[a-z]", host):
        score += 10
        findings.append(Finding("low",
            "Domain mixes letters and numbers (e.g. faceb00k).",
            "Domain-এ অক্ষর আর সংখ্যা মেশানো (যেমন faceb00k)।"))

    # Direct download of an installable/runnable file — a classic scam
    # pattern ("install this app to get your bonus"). A normal website
    # link almost never ends in one of these.
    if re.search(r"\.(apk|exe|scr|bat|cmd|msi|jar|ps1|vbs)(\?|#|$)", full):
        score += 40
        findings.append(Finding("high",
            "Link downloads an app/program file directly — do not install it.",
            "Link থেকে সরাসরি app/program file নামবে — install কোরো না।"))

    # Open-redirect trick: a trusted-looking address whose ?next=/url=
    # parameter quietly sends you to a different website.
    for key in ("next", "url", "redirect", "return", "continue", "goto"):
        for value in parse_qs(parsed.query).get(key, []):
            target_host = (urlparse(value).hostname or "").lower()
            if target_host and _registrable(target_host) != _registrable(host):
                score += 30
                findings.append(Finding("high",
                    f"Redirect parameter sends you to '{target_host}' — "
                    f"not the site the link appears to be.",
                    f"Redirect parameter তোমাকে '{target_host}'-এ পাঠাবে — "
                    f"link দেখে যা মনে হয় তা নয়।"))
                break
        else:
            continue
        break

    reg = _registrable(host)
    for brand, officials in BRANDS.items():
        if brand in full and reg not in officials:
            score += 50
            findings.append(Finding("high",
                f"Mentions '{brand}' but the real domain is '{reg}', "
                f"not an official {brand} domain.",
                f"'{brand}' নাম আছে কিন্তু আসল domain '{reg}' — "
                f"অফিসিয়াল {brand} domain নয়।"))
            break

    hits = [w for w in SUSPICIOUS_WORDS if w in full]
    if len(hits) >= 2:
        score += 15
        findings.append(Finding("medium",
            f"Pressure words in the link: {', '.join(hits[:4])}.",
            f"Link-এ চাপ দেওয়ার শব্দ আছে: {', '.join(hits[:4])}।"))

    if len(url) > 120:
        score += 10
        findings.append(Finding("low",
            "Very long link — real destinations are often buried inside.",
            "খুব লম্বা link — আসল গন্তব্য প্রায়ই ভেতরে লুকানো থাকে।"))

    score = max(0, min(100, score))
    if score >= 60:
        verdict_en = "HIGH RISK — do not open, do not enter any password or OTP."
        verdict_bn = "বেশি ঝুঁকি — খুলো না, password/OTP দিও না।"
    elif score >= 30:
        verdict_en = "Suspicious — verify through the official app/website first."
        verdict_bn = "সন্দেহজনক — আগে অফিসিয়াল app/website দিয়ে যাচাই করো।"
    elif score > 0:
        verdict_en = "Some warning signs — stay careful."
        verdict_bn = "কিছু সতর্ক সংকেত আছে — সাবধানে থাকো।"
    else:
        verdict_en = "No warning signs found (still, no checker is perfect)."
        verdict_bn = "কোনো সতর্ক সংকেত পাওয়া যায়নি (তবু কোনো checker-ই নিখুঁত নয়)।"
    return Report(url, score, verdict_en, verdict_bn, findings)


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print(__doc__)
        return 2
    r = check_link(argv[1])
    print(f"\nRisk score: {r.score}/100")
    print(r.verdict_en)
    print(r.verdict_bn)
    for f in r.findings:
        print(f"  [{f.level}] {f.en}")
        print(f"         {f.bn}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
