from app.services.ocr_service import OCRService



def test_enrich_signals_detects_brand_and_sensitive_request():
    service = OCRService()
    result = service.enrich_signals(
        "BCA mobile verifikasi akun sekarang. Masukkan OTP dan password untuk melanjutkan."
    )

    assert result.success is True
    assert "BCA" in result.detected_brands
    assert any("OTP" in signal or "otp" in signal.lower() for signal in result.suspicious_ui_signals)
    assert any("password" in signal.lower() for signal in result.suspicious_ui_signals)



def test_extract_text_returns_placeholder_for_missing_file():
    service = OCRService()
    result = service.extract_text("/tmp/file-yang-tidak-ada.png")

    assert result.success is False
    assert result.engine == "none"
    assert any("tidak ditemukan" in note.lower() for note in result.notes)


def test_extract_text_parses_ocr_output_and_enriches_signals(tmp_path):
    service = OCRService()
    image_file = tmp_path / "fake.png"
    image_file.write_bytes(b"not-really-an-image")

    service._run_ocr = lambda _path: ("tesseract", [("BCA verifikasi akun, masukkan OTP", 0.93, (0.0, 0.0, 1.0, 1.0))], [])
    result = service.extract_text(str(image_file))

    assert result.success is True
    assert result.engine == "tesseract"
    assert "BCA" in result.detected_brands
    assert any("OTP" in signal or "otp" in signal.lower() for signal in result.suspicious_ui_signals)
    assert "BCA verifikasi akun, masukkan OTP" in result.full_text
