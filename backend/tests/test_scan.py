from fastapi.testclient import TestClient

import app.main as main_module
from app.main import app


client = TestClient(app)


def test_scan_endpoint_flags_obvious_bank_phishing_without_ollama():
    payload = {
        "message": "BCA: akun Anda dibatasi. Verifikasi sekarang di http://bca-verifikasi-login.com dan masukkan OTP Anda.",
        "source": "sms",
    }
    response = client.post("/scan", data=payload)
    assert response.status_code == 200

    body = response.json()
    assert body["risk_level"] in {"MENCURIGAKAN", "PENIPUAN"}
    assert body["risk_score"] >= 40
    assert "Bank/OTP phishing" in body["scam_category"]


def test_scan_flags_url_plus_numeric_code_as_mencurigakan():
    payload = {
        "message": "Klik http://promo-verif.site dan masukkan kode 123456 untuk aktivasi akun.",
        "source": "sms",
    }
    response = client.post("/scan", data=payload)
    assert response.status_code == 200

    body = response.json()
    assert body["risk_level"] in {"MENCURIGAKAN", "PENIPUAN"}
    assert body["risk_score"] >= 40
    assert "Contains URL" in body["text_analysis"]["detected_signals"]
    assert "Requests sensitive credentials" in body["text_analysis"]["detected_signals"]


def test_scan_flags_domain_without_scheme_plus_code_as_mencurigakan():
    payload = {
        "message": "Akun dibatasi. Buka promo-verif.site lalu masukkan kode 123456 untuk validasi.",
        "source": "sms",
    }
    response = client.post("/scan", data=payload)
    assert response.status_code == 200

    body = response.json()
    assert body["risk_level"] in {"MENCURIGAKAN", "PENIPUAN"}
    assert body["risk_score"] >= 40
    assert "Contains URL" in body["text_analysis"]["detected_signals"]
    assert "Requests sensitive credentials" in body["text_analysis"]["detected_signals"]


def test_scan_image_only_is_not_marked_aman_when_ocr_not_ready():
    files = {
        "image": ("phishing-screenshot.png", b"fake-image-content", "image/png"),
    }
    response = client.post("/scan", data={"message": "", "source": "sms"}, files=files)
    assert response.status_code == 200

    body = response.json()
    assert body["risk_level"] in {"MENCURIGAKAN", "PENIPUAN"}
    assert body["risk_score"] >= 40
    assert any("Gambar belum bisa dipindai penuh" in w["title"] for w in body["warning_points"])


def test_scan_uses_ocr_text_for_risk_classification(monkeypatch):
    def fake_image_analysis(_image_name, image_path=None):
        return {
            "summary": "OCR berhasil",
            "has_image": True,
            "ocr_ready": True,
            "ocr_engine": "tesseract",
            "extracted_text": ["BCA verifikasi akun sekarang", "Masukkan OTP Anda"],
            "detected_branding": ["BCA"],
            "suspicious_ui_signals": ["Form meminta OTP", "Meminta verifikasi akun"],
            "notes": [],
        }

    monkeypatch.setattr(main_module, "analyze_image", fake_image_analysis)

    files = {
        "image": ("phishing-screenshot.png", b"fake-image-content", "image/png"),
    }
    response = client.post("/scan", data={"message": "", "source": "sms"}, files=files)
    assert response.status_code == 200

    body = response.json()
    assert body["risk_level"] in {"MENCURIGAKAN", "PENIPUAN"}
    assert body["risk_score"] >= 40
    assert "Bank/OTP phishing" in body["scam_category"]


def test_scan_runs_ollama_aggregator_even_when_text_analysis_is_heuristic(monkeypatch):
    original_enable_ollama = main_module.settings.enable_ollama
    called = {"value": False}

    async def fake_analyze_text(_analysis_input_text):
        return {
            "summary": "Heuristic fallback",
            "detected_categories": [],
            "detected_signals": [],
            "suspicious_phrases": [],
            "impersonated_entities": [],
            "urls": [],
            "analysis_method": "heuristic",
        }

    async def fake_aggregate_scan_with_ollama(**kwargs):
        called["value"] = True
        assert kwargs["text_result"]["analysis_method"] == "heuristic"
        return {
            "risk_level": "PENIPUAN",
            "risk_score": 90,
            "summary": "Aggregator menilai ini sangat berisiko.",
            "warning_points": [{"title": "Sinyal gabungan", "detail": "Terdapat pola scam konsisten."}],
            "advice": [{"label": "Hentikan interaksi", "detail": "Jangan lanjutkan komunikasi dengan pengirim."}],
        }

    try:
        object.__setattr__(main_module.settings, "enable_ollama", True)
        monkeypatch.setattr(main_module, "analyze_text", fake_analyze_text)
        monkeypatch.setattr(main_module, "aggregate_scan_with_ollama", fake_aggregate_scan_with_ollama)

        response = client.post("/scan", data={"message": "tes", "source": "sms"})
        assert response.status_code == 200

        body = response.json()
        assert called["value"] is True
        assert body["aggregation_method"] == "ollama+rules"
        assert body["risk_level"] == "AMAN"
        assert body["risk_score"] < 40
    finally:
        object.__setattr__(main_module.settings, "enable_ollama", original_enable_ollama)


def test_scan_does_not_flag_educational_warning_message_as_scam():
    original_enable_ollama = main_module.settings.enable_ollama
    try:
        object.__setattr__(main_module.settings, "enable_ollama", False)
        payload = {
            "message": "Waspada pinjol ilegal dan investasi ilegal. Jangan berikan OTP atau PIN ke siapa pun. Ini pesan edukasi keamanan digital.",
            "source": "sms",
        }
        response = client.post("/scan", data=payload)
        assert response.status_code == 200

        body = response.json()
        assert body["risk_level"] == "AMAN"
        assert body["risk_score"] < 40
        assert "Requests sensitive credentials" not in body["text_analysis"]["detected_signals"]
        assert "Investment scam" not in body["scam_category"]
    finally:
        object.__setattr__(main_module.settings, "enable_ollama", original_enable_ollama)


def test_scan_detects_job_scam_category():
    original_enable_ollama = main_module.settings.enable_ollama
    try:
        object.__setattr__(main_module.settings, "enable_ollama", False)
        payload = {
            "message": "Lowongan kerja part time dari rumah. Bayar biaya admin rekrutmen Rp150.000 untuk aktivasi.",
            "source": "sms",
        }
        response = client.post("/scan", data=payload)
        assert response.status_code == 200

        body = response.json()
        assert "Job scam" in body["scam_category"]
    finally:
        object.__setattr__(main_module.settings, "enable_ollama", original_enable_ollama)


def test_scan_detects_delivery_package_scam_category():
    original_enable_ollama = main_module.settings.enable_ollama
    try:
        object.__setattr__(main_module.settings, "enable_ollama", False)
        payload = {
            "message": "Paket Anda tertahan bea cukai. Konfirmasi alamat di http://kurir-validasi.site dan masukkan kode OTP 123456.",
            "source": "sms",
        }
        response = client.post("/scan", data=payload)
        assert response.status_code == 200

        body = response.json()
        assert "Delivery/package scam" in body["scam_category"]
        assert body["risk_level"] in {"MENCURIGAKAN", "PENIPUAN"}
    finally:
        object.__setattr__(main_module.settings, "enable_ollama", original_enable_ollama)
