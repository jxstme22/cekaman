from __future__ import annotations

import asyncio
import logging
import re
from typing import Any, Dict, List

from app.config import settings
from app.clients.ollama_client import classify_text_with_ollama
from app.clients.ollama_guard import record_ollama_failure, should_attempt_ollama


SCAM_PATTERNS = {
    "Bank/OTP phishing": [
        r"\botp\b",
        r"kode verifikasi",
        r"verifikasi akun",
        r"blokir rekening",
        r"akun anda dibatasi",
        r"pin",
        r"password",
    ],
    "Fake prize/lottery": [
        r"selamat anda menang",
        r"hadiah",
        r"undian",
        r"voucher gratis",
        r"klaim hadiah",
    ],
    "Government impersonation": [
        r"bpjs",
        r"kominfo",
        r"bantuan sosial",
        r"data anda akan diblokir",
    ],
    "Investment scam": [
        r"profit harian",
        r"cuan",
        r"crypto",
        r"binary option",
        r"\brobot trading\b",
        r"\bponzi\b",
        r"\binvestasi\b.{0,24}\b(untung|profit|return|cepat|pasti|tinggi|jamin)",
        r"return tinggi",
    ],
    "Person impersonation": [
        r"ini mama",
        r"ini papa",
        r"nomor baru",
        r"tolong transfer",
        r"saya ganti nomor",
    ],
    "Job scam": [
        r"lowongan kerja",
        r"part\s?time",
        r"kerja dari rumah",
        r"biaya admin rekrutmen",
        r"deposit kerja",
        r"like dan subscribe dibayar",
    ],
    "Loan/debt scam": [
        r"pinjol ilegal",
        r"dc lapangan",
        r"pelunasan utang cepat",
        r"jasa hapus bi checking",
        r"restrukturisasi utang instan",
    ],
    "Delivery/package scam": [
        r"paket (anda )?(tertahan|ditahan|gagal kirim)",
        r"bea cukai",
        r"ongkir kurang",
        r"konfirmasi alamat.*paket",
        r"resi palsu",
    ],
    "Marketplace transaction scam": [
        r"rekening bersama",
        r"transfer dp",
        r"transaksi di luar aplikasi",
        r"admin marketplace palsu",
    ],
    "Account takeover": [
        r"akun (whatsapp|instagram|facebook|telegram).*(dibajak|kena hack)",
        r"kode pemulihan akun",
        r"verifikasi ulang akun",
        r"sesi login mencurigakan",
    ],
}

URGENCY_PATTERNS = [
    r"segera",
    r"sekarang juga",
    r"dalam 1x24 jam",
    r"jangan beri tahu siapa pun",
    r"akun akan diblokir",
    r"terakhir hari ini",
]

URL_PATTERN = re.compile(r"https?://[^\s]+|www\.[^\s]+", re.IGNORECASE)
URL_LIKE_PATTERN = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]{1,61}[a-z0-9])?\.)+(?:com|net|org|id|co\.id|xyz|top|site|online|info|biz|io)\b",
    re.IGNORECASE,
)
logger = logging.getLogger("cekaman.text_agent")

DEFENSIVE_CONTEXT_PATTERNS = [
    r"\bwaspada\b",
    r"\bhati[- ]?hati\b",
    r"\bedukasi\b",
    r"\bmodus\b",
    r"\bperingatan\b",
    r"\blaporkan\b",
    r"\bjangan\s+(berikan|bagikan|share|kirim|klik|transfer)\b",
    r"\bhindari\b",
]

SENSITIVE_REQUEST_PATTERN = re.compile(
    r"\b(masukkan|kirim|berikan|sebutkan|isi|input|bagikan|share|verifikasi)\b.{0,48}\b([o0]tp|pin|password|passw[o0]rd|cvv|kode verifikasi)\b"
    r"|\b([o0]tp|pin|password|passw[o0]rd|cvv|kode verifikasi)\b.{0,48}\b(masukkan|kirim|berikan|sebutkan|isi|input|bagikan|share|verifikasi)\b",
    re.IGNORECASE,
)


def build_heuristic_summary(
    detected_categories: List[str],
    detected_signals: List[str],
    impersonated_entities: List[str],
    urls: List[str],
) -> str:
    if not detected_categories and not detected_signals:
        return "Tidak ditemukan indikator kuat penipuan dari teks yang dikirim."

    reasons: List[str] = []
    if detected_categories:
        reasons.append(f"terdeteksi pola {', '.join(detected_categories)}")
    if impersonated_entities:
        reasons.append(f"pesan mengatasnamakan pihak seperti {', '.join(impersonated_entities)}")
    if urls:
        reasons.append(f"terdapat {len(urls)} tautan yang perlu diverifikasi")

    signal_checks = {
        "Requests sensitive credentials": "pesan meminta data sensitif seperti OTP/PIN/password",
        "Requests payment or transfer": "pesan meminta transfer atau pembayaran",
        "Contains URL": "pesan mendorong pengguna membuka tautan",
    }
    for signal, label in signal_checks.items():
        if signal in detected_signals and label not in reasons:
            reasons.append(label)

    urgency_hits = [s for s in detected_signals if s.lower().startswith("urgency signal")]
    if urgency_hits:
        reasons.append("bahasa pesan bersifat mendesak untuk menekan korban")

    if not reasons:
        return "Pesan memiliki indikasi risiko dan perlu diverifikasi lewat kanal resmi."

    return f"Pesan berisiko karena {', '.join(reasons)}."


def analyze_text_heuristic(message: str | None) -> Dict[str, Any]:
    text = (message or "").strip()
    lowered = text.lower()

    detected_categories: List[str] = []
    detected_signals: List[str] = []
    suspicious_phrases: List[str] = []
    impersonated_entities: List[str] = []
    has_defensive_context = any(
        re.search(pattern, lowered, flags=re.IGNORECASE) for pattern in DEFENSIVE_CONTEXT_PATTERNS
    )

    for category, patterns in SCAM_PATTERNS.items():
        matched = False
        for pattern in patterns:
            if re.search(pattern, lowered, flags=re.IGNORECASE):
                matched = True
                suspicious_phrases.append(pattern)
        if matched:
            detected_categories.append(category)

    for pattern in URGENCY_PATTERNS:
        if re.search(pattern, lowered, flags=re.IGNORECASE):
            detected_signals.append(f"Urgency signal: {pattern}")

    for brand in ["BCA", "BRI", "Mandiri", "BPJS", "Kominfo", "Shopee", "Tokopedia"]:
        if brand.lower() in lowered:
            impersonated_entities.append(brand)

    urls = URL_PATTERN.findall(text)
    url_like_domains = URL_LIKE_PATTERN.findall(text)
    for domain in url_like_domains:
        candidate = f"http://{domain.lower()}"
        if candidate not in [u.lower() for u in urls]:
            urls.append(candidate)
    if urls:
        detected_signals.append("Contains URL")

    has_sensitive_credential_mention = bool(
        re.search(r"\b([o0]tp|pin|password|passw[o0]rd|cvv|kode verifikasi)\b", lowered)
    )
    has_sensitive_request_pattern = bool(SENSITIVE_REQUEST_PATTERN.search(lowered))
    has_numeric_code_pattern = bool(
        re.search(r"\b(kode|k0de|code|[o0]tp)\b.{0,24}\b\d{4,8}\b", lowered)
    )

    if has_numeric_code_pattern or has_sensitive_request_pattern:
        detected_signals.append("Requests sensitive credentials")
    elif has_sensitive_credential_mention and not has_defensive_context:
        detected_signals.append("Requests sensitive credentials")

    has_payment_request_pattern = bool(re.search(r"\b(transfer|kirim uang|bayar|topup)\b", lowered))
    has_payment_prohibition_pattern = bool(re.search(r"\bjangan\s+(transfer|kirim uang|bayar|topup)\b", lowered))
    if has_payment_request_pattern and not has_payment_prohibition_pattern:
        detected_signals.append("Requests payment or transfer")

    summary = build_heuristic_summary(
        detected_categories=sorted(set(detected_categories)),
        detected_signals=sorted(set(detected_signals)),
        impersonated_entities=sorted(set(impersonated_entities)),
        urls=urls,
    )

    if has_defensive_context and not urls and "Requests payment or transfer" not in detected_signals:
        # Educational warnings often contain scam terms (OTP/PIN/investasi ilegal) without malicious intent.
        detected_categories = []
        detected_signals = [
            signal for signal in detected_signals if signal != "Requests sensitive credentials"
        ]
        summary = build_heuristic_summary(
            detected_categories=sorted(set(detected_categories)),
            detected_signals=sorted(set(detected_signals)),
            impersonated_entities=sorted(set(impersonated_entities)),
            urls=urls,
        )

    return {
        "summary": summary,
        "detected_categories": sorted(set(detected_categories)),
        "detected_signals": sorted(set(detected_signals)),
        "suspicious_phrases": sorted(set(suspicious_phrases)),
        "impersonated_entities": sorted(set(impersonated_entities)),
        "urls": urls,
        "analysis_method": "heuristic",
    }


async def analyze_text(message: str | None) -> Dict[str, Any]:
    heuristic_result = analyze_text_heuristic(message)

    if not settings.enable_ollama or not (message or "").strip():
        if settings.enable_ollama:
            logger.info("Ollama enabled but skipped because message is empty")
        else:
            logger.info("Ollama disabled, using heuristic analysis only")
        return heuristic_result

    allowed, cooldown_remaining = should_attempt_ollama()
    if not allowed:
        logger.info(
            "Skip Ollama text analysis due cooldown | remaining_seconds=%.1f",
            cooldown_remaining,
        )
        return heuristic_result

    try:
        logger.info(
            "Ollama analysis started | model=%s | message_chars=%d",
            settings.ollama_model,
            len(message or ""),
        )
        total_timeout = settings.ollama_connect_timeout_seconds + settings.ollama_timeout_seconds
        llm_result = await asyncio.wait_for(
            classify_text_with_ollama(message or ""),
            timeout=total_timeout,
        )
        merged_categories = sorted(set(heuristic_result["detected_categories"] + llm_result.get("detected_categories", [])))
        merged_signals = sorted(set(heuristic_result["detected_signals"] + llm_result.get("detected_signals", [])))
        merged_phrases = sorted(set(heuristic_result["suspicious_phrases"] + llm_result.get("suspicious_phrases", [])))
        merged_entities = sorted(set(heuristic_result["impersonated_entities"] + llm_result.get("impersonated_entities", [])))

        logger.info(
            "Ollama analysis merged | model=%s | llm_categories=%d | llm_signals=%d",
            settings.ollama_model,
            len(llm_result.get("detected_categories", [])),
            len(llm_result.get("detected_signals", [])),
        )

        return {
            "summary": llm_result.get("summary") or heuristic_result["summary"],
            "detected_categories": merged_categories,
            "detected_signals": merged_signals,
            "suspicious_phrases": merged_phrases,
            "impersonated_entities": merged_entities,
            "urls": heuristic_result["urls"],
            "analysis_method": "ollama+heuristic",
        }
    except asyncio.TimeoutError:
        record_ollama_failure("TimeoutError")
        logger.warning(
            "Ollama analysis timed out, fallback to heuristic | timeout_seconds=%s",
            settings.ollama_connect_timeout_seconds + settings.ollama_timeout_seconds,
        )
        return heuristic_result
    except Exception as exc:
        error_message = str(exc).strip() or exc.__class__.__name__
        logger.warning(
            "Ollama analysis failed, fallback to heuristic | error=%s",
            error_message,
        )
        return heuristic_result
