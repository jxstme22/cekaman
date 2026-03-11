from __future__ import annotations

from pathlib import Path
import re
from typing import Dict, List, Tuple

from app.utils.image_types import OCRBlock, OCRLine, OCRResult


KNOWN_BRANDS = [
    "BCA",
    "BRI",
    "Mandiri",
    "BPJS",
    "Kominfo",
    "Shopee",
    "Tokopedia",
]

SUSPICIOUS_UI_PATTERNS = [
    (r"\botp\b", "Form meminta OTP"),
    (r"kode verifikasi", "Ada permintaan kode verifikasi"),
    (r"pin", "Ada permintaan PIN"),
    (r"password", "Ada permintaan password"),
    (r"cvv", "Ada permintaan CVV"),
    (r"login", "Halaman atau pesan meminta login"),
    (r"verifikasi akun", "Meminta verifikasi akun"),
    (r"transfer", "Mengarahkan ke transfer uang"),
    (r"hadiah", "Memakai iming-iming hadiah"),
]


class OCRService:
    """
    OCR service with prioritized engines:
    1) Tesseract (pytesseract)
    2) Apple Vision via ocrmac (fallback)
    """

    def _run_tesseract_ocr(self, image_path: str) -> List[Tuple[str, float, tuple]]:
        import pytesseract
        from PIL import Image

        available_langs = set(pytesseract.get_languages(config=""))
        lang = "eng"
        if "ind" in available_langs:
            lang = "ind+eng"

        image = Image.open(image_path)
        data: Dict[str, List] = pytesseract.image_to_data(
            image,
            lang=lang,
            output_type=pytesseract.Output.DICT,
            config="--psm 6",
        )

        line_entries: Dict[Tuple[int, int, int, int], Dict[str, List]] = {}
        total_rows = len(data.get("text", []))
        for idx in range(total_rows):
            text = str(data["text"][idx]).strip()
            if not text:
                continue
            try:
                confidence = float(data["conf"][idx])
            except (TypeError, ValueError):
                confidence = -1.0
            if confidence < 0:
                continue

            key = (
                int(data["page_num"][idx]),
                int(data["block_num"][idx]),
                int(data["par_num"][idx]),
                int(data["line_num"][idx]),
            )
            if key not in line_entries:
                line_entries[key] = {"words": [], "confidences": []}
            line_entries[key]["words"].append(text)
            line_entries[key]["confidences"].append(confidence)

        grouped: List[Tuple[str, float, tuple]] = []
        for entry in line_entries.values():
            line_text = " ".join(entry["words"]).strip()
            if not line_text:
                continue
            avg_conf = sum(entry["confidences"]) / max(len(entry["confidences"]), 1)
            grouped.append((line_text, avg_conf / 100.0, (0, 0, 0, 0)))

        return grouped

    def _run_ocrmac(self, image_path: str) -> List[Tuple[str, float, tuple]]:
        from ocrmac import ocrmac

        engine = ocrmac.OCR(
            image_path,
            framework="vision",
            recognition_level="accurate",
            language_preference=["id-ID", "en-US"],
            confidence_threshold=0.0,
            detail=True,
        )
        return engine.recognize()

    def _run_ocr(self, image_path: str) -> Tuple[str, List[Tuple[str, float, tuple]], List[str]]:
        errors: List[str] = []

        try:
            tesseract_results = self._run_tesseract_ocr(image_path)
            if tesseract_results:
                return "tesseract", tesseract_results, errors
        except Exception as exc:
            errors.append(f"tesseract: {exc.__class__.__name__}")

        try:
            ocrmac_results = self._run_ocrmac(image_path)
            if ocrmac_results:
                return "ocrmac-vision", ocrmac_results, errors
        except Exception as exc:
            errors.append(f"ocrmac: {exc.__class__.__name__}")

        return "none", [], errors

    def extract_text(self, image_path: str | Path) -> OCRResult:
        path = Path(image_path)
        if not path.exists():
            return OCRResult(
                success=False,
                engine="none",
                full_text="",
                notes=[f"File tidak ditemukan: {path}"],
            )

        engine_name, raw_results, errors = self._run_ocr(str(path))

        lines: List[OCRLine] = []
        for item in raw_results:
            if not item:
                continue
            text = str(item[0]).strip()
            if not text:
                continue
            confidence = 0.0
            if len(item) > 1:
                try:
                    confidence = float(item[1])
                except (TypeError, ValueError):
                    confidence = 0.0
            lines.append(OCRLine(text=text, confidence=confidence))

        full_text = "\n".join(line.text for line in lines).strip()
        if not full_text:
            notes = [
                f"File siap diproses: {path.name}",
                "OCR berjalan tetapi tidak menemukan teks yang terbaca.",
            ]
            if errors:
                notes.append(f"Catatan engine: {'; '.join(errors)}")
            return OCRResult(
                success=False,
                engine=engine_name,
                full_text="",
                notes=notes,
            )

        enriched = self.enrich_signals(full_text)

        notes = [
            f"File diproses: {path.name}",
            f"OCR berhasil mengekstrak {len(lines)} baris teks.",
            f"Engine OCR: {engine_name}",
        ]
        if errors:
            notes.append(f"Fallback/catatan engine: {'; '.join(errors)}")

        return OCRResult(
            success=True,
            engine=engine_name,
            full_text=full_text,
            blocks=[OCRBlock(lines=lines)],
            detected_brands=enriched.detected_brands,
            suspicious_ui_signals=enriched.suspicious_ui_signals,
            notes=notes,
        )

    def enrich_signals(self, raw_text: str) -> OCRResult:
        lowered = (raw_text or "").lower()
        brands: List[str] = []
        ui_signals: List[str] = []

        for brand in KNOWN_BRANDS:
            if brand.lower() in lowered:
                brands.append(brand)

        for pattern, label in SUSPICIOUS_UI_PATTERNS:
            if re.search(pattern, lowered, flags=re.IGNORECASE):
                ui_signals.append(label)

        blocks = [OCRBlock(lines=[OCRLine(text=line.strip(), confidence=0.0)]) for line in raw_text.splitlines() if line.strip()]

        return OCRResult(
            success=bool(raw_text.strip()),
            engine="text-only-enrichment",
            full_text=raw_text.strip(),
            blocks=blocks,
            detected_brands=sorted(set(brands)),
            suspicious_ui_signals=sorted(set(ui_signals)),
            notes=["Hasil ini berasal dari enrichment teks, bukan OCR gambar langsung."],
        )
