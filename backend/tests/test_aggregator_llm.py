from app.aggregator import apply_llm_aggregation


def test_llm_aggregation_does_not_lower_rule_score():
    base_response = {
        "risk_level": "MENCURIGAKAN",
        "risk_score": 62,
        "aggregation_method": "rules",
        "summary": "Rule summary",
        "warning_points": [{"title": "Sinyal risiko", "detail": "Contains URL"}],
        "advice": [{"label": "Verifikasi", "detail": "Gunakan kanal resmi"}],
    }
    llm_patch = {
        "risk_level": "AMAN",
        "risk_score": 12,
        "summary": "LLM bilang aman",
    }

    merged = apply_llm_aggregation(base_response, llm_patch)

    assert merged["aggregation_method"] == "ollama+rules"
    assert merged["risk_score"] >= 62
    assert merged["risk_level"] in {"MENCURIGAKAN", "PENIPUAN"}


def test_llm_aggregation_can_raise_score_and_override_explanation_fields():
    base_response = {
        "risk_level": "MENCURIGAKAN",
        "risk_score": 45,
        "aggregation_method": "rules",
        "summary": "Rule summary",
        "warning_points": [{"title": "Sinyal risiko", "detail": "Contains URL"}],
        "advice": [{"label": "Verifikasi", "detail": "Gunakan kanal resmi"}],
    }
    llm_patch = {
        "risk_level": "PENIPUAN",
        "risk_score": 88,
        "summary": "LLM menilai ini sangat berisiko.",
        "warning_points": [{"title": "Permintaan OTP", "detail": "Pelaku meminta kredensial sensitif."}],
        "advice": [{"label": "Blokir kontak", "detail": "Hentikan interaksi dan laporkan akun."}],
    }

    merged = apply_llm_aggregation(base_response, llm_patch)

    assert merged["aggregation_method"] == "ollama+rules"
    assert merged["risk_score"] >= 88
    assert merged["risk_level"] == "PENIPUAN"
    assert merged["summary"] == "LLM menilai ini sangat berisiko."
    assert merged["warning_points"][0]["title"] == "Permintaan OTP"
    assert merged["advice"][0]["label"] == "Blokir kontak"


def test_llm_aggregation_does_not_escalate_when_rule_evidence_is_weak():
    base_response = {
        "risk_level": "AMAN",
        "risk_score": 15,
        "aggregation_method": "rules",
        "scam_category": [],
        "summary": "Konten edukasi keamanan.",
        "warning_points": [],
        "advice": [],
        "text_analysis": {
            "detected_signals": [],
        },
        "link_analysis": {
            "findings": [],
        },
    }
    llm_patch = {
        "risk_level": "PENIPUAN",
        "risk_score": 88,
        "summary": "LLM terlalu agresif.",
    }

    merged = apply_llm_aggregation(base_response, llm_patch)

    assert merged["aggregation_method"] == "ollama+rules"
    assert merged["risk_level"] == "AMAN"
    assert merged["risk_score"] < 40
