from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, Optional

from app.services.ocr_service import OCRService


class OCRAgent:
    def __init__(self, service: Optional[OCRService] = None) -> None:
        self.service = service or OCRService()

    def analyze_uploaded_image(self, image_path: str | Path | None) -> Dict[str, Any]:
        if not image_path:
            return {
                "summary": "Tidak ada gambar untuk OCR.",
                "ocr_ready": False,
                "ocr_engine": "none",
                "extracted_text": [],
                "detected_branding": [],
                "suspicious_ui_signals": [],
                "notes": [],
            }

        result = self.service.extract_text(image_path)

        summary = "Gambar diterima tetapi OCR belum aktif."
        if result.success and result.full_text:
            summary = "OCR berhasil mengekstrak teks dari gambar."

        return {
            "summary": summary,
            "ocr_ready": result.success,
            "ocr_engine": result.engine,
            "extracted_text": [line.text for block in result.blocks for line in block.lines],
            "detected_branding": result.detected_brands,
            "suspicious_ui_signals": result.suspicious_ui_signals,
            "notes": result.notes,
        }

    def analyze_text_as_mock_ocr(self, raw_text: str) -> Dict[str, Any]:
        result = self.service.enrich_signals(raw_text)

        summary = "Teks hasil screenshot menunjukkan beberapa indikator visual/brand yang perlu diperiksa."
        if not result.full_text:
            summary = "Tidak ada teks untuk dianalisis sebagai mock OCR."

        return {
            "summary": summary,
            "ocr_ready": False,
            "ocr_engine": result.engine,
            "extracted_text": [line.text for block in result.blocks for line in block.lines],
            "detected_branding": result.detected_brands,
            "suspicious_ui_signals": result.suspicious_ui_signals,
            "notes": result.notes,
        }
