from __future__ import annotations

import json
import logging
import re
import time
from typing import Any, Dict

import httpx

from app.config import settings
from app.clients.ollama_guard import (
    record_ollama_failure,
    record_ollama_success,
    should_attempt_ollama,
)


SYSTEM_PROMPT = """
Anda adalah agen deteksi penipuan Indonesia.
Tugas Anda adalah mengklasifikasikan pesan mencurigakan menjadi JSON yang valid.

Kategori yang diizinkan:
- Bank/OTP phishing
- Fake prize/lottery
- Government impersonation
- Investment scam
- Person impersonation
- Job scam
- Loan/debt scam
- Delivery/package scam
- Marketplace transaction scam
- Account takeover

Aturan:
- Fokus pada pesan scam/phishing konsumen di Indonesia.
- Jangan pernah menyatakan aman 100%.
- Jelaskan dengan Bahasa Indonesia yang sederhana.
- Jika bukti lemah, gunakan sinyal yang ada saja.
- Jika isi pesan berupa edukasi/peringatan (misalnya "jangan berikan OTP/PIN", "waspada modus") tanpa ajakan tindakan berisiko, anggap risiko rendah dan jangan klasifikasikan sebagai scam.
- Output HARUS JSON valid tanpa markdown.

Format output:
{
  "summary": "...",
  "detected_categories": ["..."],
  "detected_signals": ["..."],
  "suspicious_phrases": ["..."],
  "impersonated_entities": ["..."]
}
""".strip()

AGGREGATOR_SYSTEM_PROMPT = """
Anda adalah aggregator akhir deteksi penipuan Indonesia.
Gunakan semua sinyal (teks, link, gambar, hasil aturan) untuk menyusun keputusan akhir yang jelas untuk pengguna.

Aturan:
- Output HARUS JSON valid tanpa markdown.
- risk_level hanya: AMAN, MENCURIGAKAN, PENIPUAN.
- risk_score integer 0-100.
- Jelaskan alasan secara ringkas dan mudah dipahami (Bahasa Indonesia).
- warning_points dan advice maksimal 5 item masing-masing.
- Jika konteks adalah pesan edukasi/peringatan keamanan tanpa ajakan tindakan berbahaya, prioritaskan AMAN atau skor rendah.

Format output:
{
  "risk_level": "AMAN|MENCURIGAKAN|PENIPUAN",
  "risk_score": 0,
  "summary": "...",
  "warning_points": [{"title":"...","detail":"..."}],
  "advice": [{"label":"...","detail":"..."}]
}
""".strip()
logger = logging.getLogger("cekaman.ollama")


def _trim_text_for_ollama(text: str, max_chars: int) -> tuple[str, bool]:
    normalized = (text or "").strip()
    if max_chars <= 0 or len(normalized) <= max_chars:
        return normalized, False
    return f"{normalized[:max_chars].rstrip()}...", True


def _ollama_options() -> Dict[str, Any]:
    options: Dict[str, Any] = {}
    if settings.ollama_num_predict > 0:
        options["num_predict"] = settings.ollama_num_predict
    options["temperature"] = max(0.0, min(settings.ollama_temperature, 1.0))
    return options


def _strip_reasoning_blocks(text: str) -> str:
    # Some models emit reasoning tags before final JSON. Remove these blocks first.
    return re.sub(r"<think>.*?</think>", "", text, flags=re.IGNORECASE | re.DOTALL).strip()


def _extract_first_balanced_json_object(text: str) -> Dict[str, Any] | None:
    start = text.find("{")
    if start == -1:
        return None

    depth = 0
    for idx in range(start, len(text)):
        char = text[idx]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                candidate = text[start : idx + 1]
                try:
                    parsed = json.loads(candidate)
                except json.JSONDecodeError:
                    return None
                if isinstance(parsed, dict):
                    return parsed
                return None
    return None


def extract_json_object(raw_text: str | Dict[str, Any]) -> Dict[str, Any]:
    if isinstance(raw_text, dict):
        return raw_text

    text = _strip_reasoning_blocks(str(raw_text or ""))
    if not text:
        raise ValueError("Empty Ollama response content")

    if text.startswith("```"):
        parts = text.split("```")
        for part in parts:
            part = part.strip()
            if part.startswith("json"):
                part = part[4:].strip()
            if part.startswith("{") and part.endswith("}"):
                return json.loads(part)

    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass

    balanced = _extract_first_balanced_json_object(text)
    if balanced is not None:
        return balanced

    preview = text[:240].replace("\n", "\\n")
    raise ValueError(f"No valid JSON object found in Ollama response | preview={preview}")


def _normalize_content_candidate(value: Any) -> str | Dict[str, Any] | None:
    if isinstance(value, dict):
        return value
    if isinstance(value, list):
        chunks: list[str] = []
        for item in value:
            if isinstance(item, str):
                chunks.append(item)
            elif isinstance(item, dict):
                text = item.get("text")
                if isinstance(text, str):
                    chunks.append(text)
        merged = "\n".join(c for c in chunks if c.strip()).strip()
        return merged or None
    if isinstance(value, (str, int, float, bool)):
        return str(value)
    return None


def _collect_ollama_payload_candidates(data: Dict[str, Any]) -> list[str | Dict[str, Any]]:
    candidates: list[str | Dict[str, Any]] = []

    message = data.get("message")
    if isinstance(message, dict):
        content = _normalize_content_candidate(message.get("content"))
        if content:
            candidates.append(content)
        thinking = _normalize_content_candidate(message.get("thinking"))
        if thinking:
            candidates.append(thinking)

        tool_calls = message.get("tool_calls")
        if isinstance(tool_calls, list):
            for tool_call in tool_calls:
                if not isinstance(tool_call, dict):
                    continue
                direct_args = _normalize_content_candidate(tool_call.get("arguments"))
                if direct_args:
                    candidates.append(direct_args)
                function_obj = tool_call.get("function")
                if isinstance(function_obj, dict):
                    function_args = _normalize_content_candidate(function_obj.get("arguments"))
                    if function_args:
                        candidates.append(function_args)

    response = _normalize_content_candidate(data.get("response"))
    if response:
        candidates.append(response)

    choices = data.get("choices")
    if isinstance(choices, list):
        for choice in choices:
            if not isinstance(choice, dict):
                continue
            choice_message = choice.get("message")
            if isinstance(choice_message, dict):
                choice_content = _normalize_content_candidate(choice_message.get("content"))
                if choice_content:
                    candidates.append(choice_content)

    return candidates


def _payload_text_preview(data: Dict[str, Any]) -> str:
    return json.dumps(data, ensure_ascii=False)[:320].replace("\n", "\\n")


def extract_json_from_ollama_payload(data: Dict[str, Any]) -> Dict[str, Any]:
    candidates = _collect_ollama_payload_candidates(data)

    for candidate in candidates:
        try:
            return extract_json_object(candidate)
        except ValueError:
            continue

    payload_keys = sorted(str(k) for k in data.keys())
    raise ValueError(
        f"No valid JSON object found in Ollama payload | keys={payload_keys} | preview={_payload_text_preview(data)}"
    )


def _fallback_aggregator_patch_from_payload(
    data: Dict[str, Any],
    rule_response: Dict[str, Any],
) -> Dict[str, Any]:
    text_chunks: list[str] = []
    for candidate in _collect_ollama_payload_candidates(data):
        if isinstance(candidate, dict):
            continue
        chunk = str(candidate or "").strip()
        if chunk:
            text_chunks.append(chunk)

    joined = "\n".join(text_chunks).strip()
    if not joined:
        raise ValueError(
            f"Aggregator fallback found no textual content | keys={sorted(str(k) for k in data.keys())} | preview={_payload_text_preview(data)}"
        )

    explicit_level_match = re.search(
        r'"risk_level"\s*:\s*"(AMAN|MENCURIGAKAN|PENIPUAN)"',
        joined,
        flags=re.IGNORECASE,
    )
    explicit_score_match = re.search(
        r'"risk_score"\s*:\s*(\d{1,3})',
        joined,
        flags=re.IGNORECASE,
    )

    level = ""
    if explicit_level_match:
        level = explicit_level_match.group(1).upper()
    elif re.search(r"\bPENIPUAN\b", joined, flags=re.IGNORECASE):
        level = "PENIPUAN"
    elif re.search(r"\bMENCURIGAKAN\b", joined, flags=re.IGNORECASE):
        level = "MENCURIGAKAN"
    elif re.search(r"\bAMAN\b", joined, flags=re.IGNORECASE):
        level = "AMAN"

    score_match = explicit_score_match or re.search(
        r"(?:risk[_ ]?score|skor)\s*[:=]\s*(\d{1,3})",
        joined,
        flags=re.IGNORECASE,
    )
    if score_match:
        try:
            score = max(0, min(int(score_match.group(1)), 100))
        except ValueError:
            score = int(rule_response.get("risk_score", 0))
    else:
        if level == "PENIPUAN":
            score = 85
        elif level == "MENCURIGAKAN":
            score = 55
        elif level == "AMAN":
            score = 20
        else:
            score = int(rule_response.get("risk_score", 0))

    if not level:
        if score >= 75:
            level = "PENIPUAN"
        elif score >= 40:
            level = "MENCURIGAKAN"
        else:
            level = "AMAN"

    summary = joined.replace("\n\n", "\n")
    if len(summary) > 600:
        summary = summary[:600].rstrip() + "..."

    return {
        "risk_level": level,
        "risk_score": score,
        "summary": summary,
        "warning_points": [],
        "advice": [],
    }


async def classify_text_with_ollama(message: str) -> Dict[str, Any]:
    allowed, cooldown_remaining = should_attempt_ollama()
    if not allowed:
        raise RuntimeError(f"Ollama cooldown active ({cooldown_remaining:.1f}s remaining)")

    start = time.perf_counter()
    timeout = httpx.Timeout(
        connect=settings.ollama_connect_timeout_seconds,
        read=settings.ollama_timeout_seconds,
        write=10.0,
        pool=5.0,
    )
    normalized_message, is_truncated = _trim_text_for_ollama(
        message,
        settings.ollama_max_input_chars,
    )
    if is_truncated:
        logger.info(
            "Trim Ollama classification input | original_chars=%d | trimmed_chars=%d",
            len(message or ""),
            len(normalized_message),
        )

    payload = {
        "model": settings.ollama_model,
        "stream": False,
        "format": "json",
        "think": settings.ollama_think,
        "options": _ollama_options(),
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {
                "role": "user",
                "content": (
                    "Analisis pesan berikut dan keluarkan JSON valid sesuai format.\n\n"
                    f"Pesan: {normalized_message}"
                ),
            },
        ],
    }

    logger.info(
        "Calling Ollama API | base_url=%s | model=%s | think=%s | connect_timeout=%ss | read_timeout=%ss | message_chars=%d",
        settings.ollama_base_url,
        settings.ollama_model,
        settings.ollama_think,
        settings.ollama_connect_timeout_seconds,
        settings.ollama_timeout_seconds,
        len(normalized_message),
    )

    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            response = await client.post(f"{settings.ollama_base_url}/api/chat", json=payload)
            response.raise_for_status()
            data = response.json()

        parsed = extract_json_from_ollama_payload(data)
        record_ollama_success()

        duration_ms = int((time.perf_counter() - start) * 1000)
        logger.info(
            "Ollama response parsed | model=%s | duration_ms=%d | categories=%d | signals=%d",
            settings.ollama_model,
            duration_ms,
            len(parsed.get("detected_categories", [])),
            len(parsed.get("detected_signals", [])),
        )

        return {
            "summary": parsed.get("summary", "Analisis model tersedia."),
            "detected_categories": parsed.get("detected_categories", []),
            "detected_signals": parsed.get("detected_signals", []),
            "suspicious_phrases": parsed.get("suspicious_phrases", []),
            "impersonated_entities": parsed.get("impersonated_entities", []),
        }
    except ValueError:
        raise
    except Exception as exc:
        record_ollama_failure(exc.__class__.__name__)
        raise


async def aggregate_scan_with_ollama(
    source: str,
    analysis_input_text: str,
    text_result: Dict[str, Any],
    image_result: Dict[str, Any],
    link_result: Dict[str, Any],
    rule_response: Dict[str, Any],
) -> Dict[str, Any]:
    allowed, cooldown_remaining = should_attempt_ollama()
    if not allowed:
        raise RuntimeError(f"Ollama cooldown active ({cooldown_remaining:.1f}s remaining)")

    start = time.perf_counter()
    timeout = httpx.Timeout(
        connect=settings.ollama_connect_timeout_seconds,
        read=settings.ollama_timeout_seconds,
        write=10.0,
        pool=5.0,
    )

    trimmed_analysis_input_text, is_truncated = _trim_text_for_ollama(
        analysis_input_text,
        settings.ollama_max_input_chars,
    )
    if is_truncated:
        logger.info(
            "Trim Ollama aggregator input | original_chars=%d | trimmed_chars=%d",
            len(analysis_input_text or ""),
            len(trimmed_analysis_input_text),
        )

    compact_input = {
        "source": source,
        "message": trimmed_analysis_input_text,
        "text_analysis": {
            "summary": text_result.get("summary", ""),
            "detected_categories": text_result.get("detected_categories", []),
            "detected_signals": text_result.get("detected_signals", []),
            "impersonated_entities": text_result.get("impersonated_entities", []),
        },
        "image_analysis": {
            "summary": image_result.get("summary", ""),
            "ocr_ready": image_result.get("ocr_ready", False),
            "extracted_text": image_result.get("extracted_text", [])[:8],
            "detected_branding": image_result.get("detected_branding", []),
            "suspicious_ui_signals": image_result.get("suspicious_ui_signals", []),
        },
        "link_analysis": {
            "summary": link_result.get("summary", ""),
            "findings": link_result.get("findings", []),
        },
        "rule_based_result": {
            "risk_level": rule_response.get("risk_level"),
            "risk_score": rule_response.get("risk_score"),
            "summary": rule_response.get("summary"),
            "warning_points": rule_response.get("warning_points", []),
            "advice": rule_response.get("advice", []),
        },
    }

    payload = {
        "model": settings.ollama_model,
        "stream": False,
        "format": "json",
        "think": settings.ollama_think,
        "options": _ollama_options(),
        "messages": [
            {"role": "system", "content": AGGREGATOR_SYSTEM_PROMPT},
            {
                "role": "user",
                "content": (
                    "Gabungkan semua data analisis berikut menjadi keputusan akhir. "
                    "Pertahankan kehati-hatian untuk kasus URL + permintaan data sensitif.\n\n"
                    f"DATA:\n{json.dumps(compact_input, ensure_ascii=False)}"
                ),
            },
        ],
    }

    logger.info(
        "Calling Ollama aggregator | model=%s | think=%s | message_chars=%d",
        settings.ollama_model,
        settings.ollama_think,
        len(trimmed_analysis_input_text),
    )

    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            response = await client.post(f"{settings.ollama_base_url}/api/chat", json=payload)
            response.raise_for_status()
            data = response.json()

        try:
            parsed = extract_json_from_ollama_payload(data)
        except ValueError as parse_error:
            logger.warning(
                "Ollama aggregator returned unstructured output, applying fallback parser | error=%s",
                parse_error,
            )
            parsed = _fallback_aggregator_patch_from_payload(data, rule_response)
        record_ollama_success()

        duration_ms = int((time.perf_counter() - start) * 1000)
        logger.info(
            "Ollama aggregator parsed | model=%s | duration_ms=%d | risk_level=%s | risk_score=%s",
            settings.ollama_model,
            duration_ms,
            parsed.get("risk_level"),
            parsed.get("risk_score"),
        )

        return {
            "risk_level": parsed.get("risk_level", ""),
            "risk_score": parsed.get("risk_score", rule_response.get("risk_score", 0)),
            "summary": parsed.get("summary", ""),
            "warning_points": parsed.get("warning_points", []),
            "advice": parsed.get("advice", []),
        }
    except ValueError as exc:
        record_ollama_failure(exc.__class__.__name__)
        raise
    except Exception as exc:
        record_ollama_failure(exc.__class__.__name__)
        raise
