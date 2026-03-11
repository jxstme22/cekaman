from __future__ import annotations

import re
from typing import Dict, List


CATEGORY_TO_WARNING = {
    "Bank/OTP phishing": "Pesan meminta OTP, PIN, password, atau verifikasi akun.",
    "Fake prize/lottery": "Pesan memakai iming-iming hadiah, undian, atau voucher.",
    "Government impersonation": "Pesan mengatasnamakan instansi pemerintah atau layanan publik.",
    "Investment scam": "Pesan menawarkan keuntungan investasi yang tidak wajar.",
    "Person impersonation": "Pesan berpura-pura menjadi keluarga atau orang yang dikenal.",
    "Job scam": "Pesan menawarkan lowongan dengan syarat tidak wajar seperti biaya admin/deposit.",
    "Loan/debt scam": "Pesan terkait pinjol/utang dengan klaim instan yang berisiko penipuan.",
    "Delivery/package scam": "Pesan mengatasnamakan pengiriman paket atau bea cukai untuk memancing korban.",
    "Marketplace transaction scam": "Pesan mendorong transaksi di luar kanal marketplace resmi.",
    "Account takeover": "Pesan mencoba mengambil alih akun lewat verifikasi ulang atau kode pemulihan.",
}


def score_to_risk_level(score: int) -> str:
    if score >= 75:
        return "PENIPUAN"
    if score >= 40:
        return "MENCURIGAKAN"
    return "AMAN"


def normalize_warning_points(points: List[Dict]) -> List[Dict]:
    normalized: List[Dict] = []
    for item in points or []:
        title = str(item.get("title", "")).strip()
        detail = str(item.get("detail", "")).strip()
        if title and detail:
            normalized.append({"title": title, "detail": detail})
    return normalized


def normalize_advice_items(items: List[Dict]) -> List[Dict]:
    normalized: List[Dict] = []
    for item in items or []:
        label = str(item.get("label", "")).strip()
        detail = str(item.get("detail", "")).strip()
        if label and detail:
            normalized.append({"label": label, "detail": detail})
    return normalized


def apply_llm_aggregation(base_response: Dict, llm_patch: Dict) -> Dict:
    response = dict(base_response)
    rule_signals = set(response.get("text_analysis", {}).get("detected_signals", []))
    suspicious_links = any(f.get("suspicious") for f in response.get("link_analysis", {}).get("findings", []))
    has_rule_categories = bool(response.get("scam_category", []))
    has_sensitive_signal = "Requests sensitive credentials" in rule_signals
    has_payment_signal = "Requests payment or transfer" in rule_signals
    has_url_signal = "Contains URL" in rule_signals

    try:
        llm_score = int(llm_patch.get("risk_score", response["risk_score"]))
    except (TypeError, ValueError):
        llm_score = int(response["risk_score"])
    llm_score = max(0, min(llm_score, 100))

    llm_level = str(llm_patch.get("risk_level", "")).strip().upper()
    level_min_score = {"AMAN": 0, "MENCURIGAKAN": 40, "PENIPUAN": 75}.get(llm_level, 0)

    has_high_risk_rule_evidence = (
        suspicious_links
        or has_payment_signal
        or (has_sensitive_signal and (has_url_signal or has_rule_categories))
        or len(response.get("scam_category", [])) >= 2
    )
    if int(response.get("risk_score", 0)) < 40 and not has_high_risk_rule_evidence:
        # Prevent false-positive escalation when rule evidence is weak (common in educational warnings).
        llm_score = min(llm_score, 39)
        if llm_level in {"MENCURIGAKAN", "PENIPUAN"}:
            level_min_score = 0

    # Guardrail: LLM can only increase safety score, not lower it.
    final_score = max(int(response["risk_score"]), llm_score, level_min_score)
    response["risk_score"] = max(0, min(final_score, 100))
    response["risk_level"] = score_to_risk_level(response["risk_score"])

    llm_summary = str(llm_patch.get("summary", "")).strip()
    if llm_summary:
        response["summary"] = llm_summary

    llm_warning_points = normalize_warning_points(llm_patch.get("warning_points", []))
    if llm_warning_points:
        response["warning_points"] = llm_warning_points

    llm_advice = normalize_advice_items(llm_patch.get("advice", []))
    if llm_advice:
        response["advice"] = llm_advice

    response["aggregation_method"] = "ollama+rules"
    return response


def build_response(source: str, text_result: Dict, image_result: Dict, link_result: Dict) -> Dict:
    score = 5
    warning_points: List[Dict] = []
    advice: List[Dict] = []
    scam_categories = list(text_result.get("detected_categories", []))
    detected_signals = list(text_result.get("detected_signals", []))

    signal_count = len(detected_signals)
    suspicious_links = sum(1 for f in link_result.get("findings", []) if f.get("suspicious"))
    image_signals = image_result.get("suspicious_ui_signals", [])
    image_signal_count = len(image_signals)
    has_image = bool(image_result.get("has_image", False))
    ocr_ready = bool(image_result.get("ocr_ready", False))
    image_text = " ".join(image_result.get("extracted_text", [])).lower()

    weighted_signal_score = 0
    for signal in detected_signals:
        lowered_signal = signal.lower()
        if signal == "Requests sensitive credentials":
            weighted_signal_score += 24
        elif signal == "Requests payment or transfer":
            weighted_signal_score += 20
        elif signal == "Contains URL":
            weighted_signal_score += 12
        elif lowered_signal.startswith("urgency signal"):
            weighted_signal_score += 8
        else:
            weighted_signal_score += 6

    score += min(weighted_signal_score, 52)
    score += min(suspicious_links * 22, 44)
    score += min(len(scam_categories) * 14, 42)
    score += min(image_signal_count * 12, 36)

    has_sensitive_signal = "Requests sensitive credentials" in detected_signals
    has_payment_signal = "Requests payment or transfer" in detected_signals
    has_url_signal = "Contains URL" in detected_signals

    # Boost known high-risk combinations.
    if has_url_signal and has_sensitive_signal:
        score += 20
        score = max(score, 55)
    if has_url_signal and has_payment_signal:
        score += 14
        score = max(score, 50)
    if has_sensitive_signal and has_payment_signal:
        score += 12
        score = max(score, 55)
    if suspicious_links > 0 and (has_sensitive_signal or has_payment_signal or len(scam_categories) > 0):
        score += 12
        score = max(score, 60)

    image_has_urlish = bool(
        re.search(r"(https?://|www\.)", image_text)
        or re.search(
            r"\b(?:[a-z0-9](?:[a-z0-9-]{1,61}[a-z0-9])?\.)+(?:com|net|org|id|co\.id|xyz|top|site|online|info|biz|io)\b",
            image_text,
            flags=re.IGNORECASE,
        )
    )
    image_has_auth_word = bool(
        re.search(r"\b([o0]tp|pin|password|passw[o0]rd|verifikasi|login|kode|k0de)\b", image_text)
    )
    image_has_code = bool(re.search(r"\b\d{4,8}\b", image_text))
    image_link_credential_combo = has_image and ocr_ready and image_has_urlish and (image_has_auth_word or image_has_code)
    if image_link_credential_combo:
        score += 12
        score = max(score, 50)

    image_only_unverified = (
        has_image
        and not ocr_ready
        and signal_count == 0
        and suspicious_links == 0
        and len(scam_categories) == 0
        and image_signal_count == 0
    )
    if image_only_unverified:
        score = max(score, 40)

    score = max(0, min(score, 100))

    risk_level = score_to_risk_level(score)

    for category in scam_categories:
        warning_points.append(
            {
                "title": category,
                "detail": CATEGORY_TO_WARNING.get(category, "Terdapat pola yang perlu diverifikasi."),
            }
        )

    for signal in text_result.get("detected_signals", []):
        warning_points.append({"title": "Sinyal risiko", "detail": signal})

    for image_signal in image_signals:
        warning_points.append({"title": "Sinyal risiko dari gambar", "detail": image_signal})

    for finding in link_result.get("findings", []):
        if finding.get("suspicious"):
            warning_points.append(
                {
                    "title": f"Tautan mencurigakan: {finding['domain']}",
                    "detail": "; ".join(finding.get("reasons", [])) or "Analisis statis mendeteksi kejanggalan.",
                }
            )

    if image_only_unverified:
        warning_points.append(
            {
                "title": "Gambar belum bisa dipindai penuh",
                "detail": "OCR belum aktif, jadi teks pada screenshot belum bisa diverifikasi otomatis. Hindari langsung menganggap aman.",
            }
        )
    if image_link_credential_combo:
        warning_points.append(
            {
                "title": "Kombinasi berisiko pada screenshot",
                "detail": "Teks gambar mengandung tautan dan permintaan kode/kredensial. Pola ini sering dipakai untuk phishing.",
            }
        )

    advice.extend(
        [
            {
                "label": "Jangan klik atau lanjutkan tautan",
                "detail": "Hindari membuka link dari pesan yang meminta tindakan mendesak atau data sensitif.",
            },
            {
                "label": "Jangan berikan OTP, PIN, atau password",
                "detail": "Bank, marketplace, dan instansi resmi tidak meminta OTP lewat chat biasa.",
            },
            {
                "label": "Verifikasi lewat kanal resmi",
                "detail": "Hubungi nomor resmi dari aplikasi atau website resmi, bukan dari pesan tersebut.",
            },
        ]
    )

    summary = "Analisis awal tidak menemukan banyak sinyal berbahaya."
    if risk_level == "MENCURIGAKAN":
        summary = "Pesan memiliki beberapa ciri penipuan dan perlu diverifikasi sebelum ditindaklanjuti."
    elif risk_level == "PENIPUAN":
        summary = "Pesan sangat mungkin merupakan penipuan atau phishing. Jangan klik tautan dan jangan kirim data sensitif."
    if image_only_unverified:
        summary = "Gambar sudah diterima, tetapi OCR belum aktif sehingga isi screenshot belum bisa divalidasi. Status dibuat mencurigakan untuk keamanan."

    return {
        "risk_level": risk_level,
        "risk_score": score,
        "aggregation_method": "rules",
        "scam_category": scam_categories,
        "summary": summary,
        "warning_points": warning_points,
        "advice": advice,
        "text_analysis": {
            "summary": text_result.get("summary", ""),
            "analysis_method": text_result.get("analysis_method", "heuristic"),
            "detected_signals": text_result.get("detected_signals", []),
            "suspicious_phrases": text_result.get("suspicious_phrases", []),
            "impersonated_entities": text_result.get("impersonated_entities", []),
        },
        "image_analysis": image_result,
        "link_analysis": link_result,
        "whois_analysis": {
            "summary": "WHOIS belum diaktifkan pada starter ini.",
            "notes": [
                "Tahap berikutnya: tambahkan age-of-domain, registrar, dan sinkronisasi hasil reputasi domain.",
                f"Sumber pelaporan: {source}",
            ],
        },
    }
