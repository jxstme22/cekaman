from __future__ import annotations

from typing import Dict, List
from urllib.parse import urlparse
import re


SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "cutt.ly",
    "s.id",
    "rb.gy",
    "t.co",
}

BRAND_DOMAINS = {
    "bca": ["bca.co.id"],
    "bri": ["bri.co.id"],
    "mandiri": ["bankmandiri.co.id", "mandiri.co.id"],
    "bpjs": ["bpjs-kesehatan.go.id"],
    "kominfo": ["kominfo.go.id"],
    "tokopedia": ["tokopedia.com"],
    "shopee": ["shopee.co.id"],
}


def normalize_domain(url: str) -> str:
    candidate = url if url.startswith(("http://", "https://")) else f"http://{url}"
    parsed = urlparse(candidate)
    domain = parsed.netloc.lower()
    if domain.startswith("www."):
        domain = domain[4:]
    return domain


def analyze_links(urls: List[str], message: str | None = None) -> Dict:
    findings = []
    text = (message or "").lower()

    for url in urls:
        domain = normalize_domain(url)
        reasons: List[str] = []

        if domain in SHORTENERS:
            reasons.append("Uses shortened URL")

        if re.search(r"\d+", domain):
            reasons.append("Domain contains unusual numbers")

        if domain.count("-") >= 2:
            reasons.append("Domain contains multiple hyphens")

        for brand, valid_domains in BRAND_DOMAINS.items():
            if brand in text and domain not in valid_domains and brand in domain:
                reasons.append(f"Brand-domain mismatch for {brand}")
            elif brand in text and brand in domain and domain not in valid_domains:
                reasons.append(f"Possible typosquatting for {brand}")

        if any(token in text for token in ["otp", "verifikasi", "hadiah", "transfer"]):
            reasons.append("Message context is high risk")

        findings.append(
            {
                "url": url,
                "domain": domain,
                "suspicious": bool(reasons),
                "reasons": sorted(set(reasons)),
            }
        )

    summary = "Tidak ada tautan yang ditemukan."
    if findings:
        suspicious_count = sum(1 for item in findings if item["suspicious"])
        if suspicious_count:
            summary = f"{suspicious_count} tautan terdeteksi mencurigakan berdasarkan analisis statis."
        else:
            summary = "Tautan ditemukan, tetapi belum ada indikator statis yang kuat."

    return {"summary": summary, "findings": findings}
