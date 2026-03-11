from __future__ import annotations

from pathlib import Path
from typing import Any, Dict

from app.agents.ocr_agent import OCRAgent


ocr_agent = OCRAgent()


def analyze_image(image_name: str | None, image_path: str | Path | None = None) -> Dict[str, Any]:
    if not image_name:
        return {
            "summary": "Tidak ada gambar yang dianalisis.",
            "has_image": False,
            "ocr_ready": False,
            "ocr_engine": "none",
            "extracted_text": [],
            "detected_branding": [],
            "suspicious_ui_signals": [],
            "notes": [],
        }

    ocr_result = ocr_agent.analyze_uploaded_image(image_path)
    extracted_text = ocr_result.get("extracted_text", [])
    detected_branding = ocr_result.get("detected_branding", [])
    suspicious_ui_signals = ocr_result.get("suspicious_ui_signals", [])

    summary = ocr_result.get("summary", "Analisis gambar tersedia.")
    if suspicious_ui_signals:
        summary = "Gambar mengandung indikator visual yang mengarah ke phishing/penipuan."
    elif not ocr_result.get("ocr_ready", False) and not extracted_text:
        summary = "Gambar diterima, tetapi teks pada gambar belum dapat dibaca otomatis."

    return {
        "summary": summary,
        "has_image": True,
        "ocr_ready": bool(ocr_result.get("ocr_ready", False)),
        "ocr_engine": ocr_result.get("ocr_engine", "none"),
        "extracted_text": extracted_text,
        "detected_branding": detected_branding,
        "suspicious_ui_signals": suspicious_ui_signals,
        "notes": ocr_result.get("notes", []),
    }
