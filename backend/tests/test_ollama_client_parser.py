from app.clients.ollama_client import (
    _fallback_aggregator_patch_from_payload,
    extract_json_from_ollama_payload,
    extract_json_object,
)


def test_extract_json_object_handles_reasoning_tags():
    raw = "<think>reasoning...</think>\n{\"summary\":\"ok\",\"detected_categories\":[]}"
    parsed = extract_json_object(raw)
    assert parsed["summary"] == "ok"


def test_extract_json_object_handles_fenced_json():
    raw = "```json\n{\"risk_level\":\"MENCURIGAKAN\",\"risk_score\":51}\n```"
    parsed = extract_json_object(raw)
    assert parsed["risk_level"] == "MENCURIGAKAN"
    assert parsed["risk_score"] == 51


def test_extract_json_object_handles_prefix_suffix_text():
    raw = "Berikut hasil:\n{\"summary\":\"x\",\"detected_signals\":[\"Contains URL\"]}\nTerima kasih."
    parsed = extract_json_object(raw)
    assert parsed["summary"] == "x"
    assert "Contains URL" in parsed["detected_signals"]


def test_extract_json_object_accepts_dict_input():
    parsed = extract_json_object({"summary": "direct"})
    assert parsed["summary"] == "direct"


def test_extract_json_from_ollama_payload_reads_message_content():
    payload = {
        "message": {"role": "assistant", "content": "{\"summary\":\"ok\",\"detected_categories\":[]}"},
        "done": True,
    }
    parsed = extract_json_from_ollama_payload(payload)
    assert parsed["summary"] == "ok"


def test_extract_json_from_ollama_payload_reads_response_field():
    payload = {"response": "{\"risk_level\":\"MENCURIGAKAN\",\"risk_score\":60}"}
    parsed = extract_json_from_ollama_payload(payload)
    assert parsed["risk_level"] == "MENCURIGAKAN"
    assert parsed["risk_score"] == 60


def test_extract_json_from_ollama_payload_reads_tool_call_arguments():
    payload = {
        "message": {
            "role": "assistant",
            "content": "",
            "tool_calls": [
                {
                    "function": {
                        "name": "emit_result",
                        "arguments": "{\"summary\":\"from_tool\",\"detected_signals\":[\"Contains URL\"]}",
                    }
                }
            ],
        }
    }
    parsed = extract_json_from_ollama_payload(payload)
    assert parsed["summary"] == "from_tool"
    assert "Contains URL" in parsed["detected_signals"]


def test_extract_json_from_ollama_payload_reads_thinking_channel():
    payload = {
        "message": {
            "role": "assistant",
            "content": "",
            "thinking": "{\"summary\":\"from_thinking\",\"detected_categories\":[\"Fake prize/lottery\"]}",
        }
    }
    parsed = extract_json_from_ollama_payload(payload)
    assert parsed["summary"] == "from_thinking"
    assert "Fake prize/lottery" in parsed["detected_categories"]


def test_fallback_aggregator_patch_from_payload_parses_textual_level_and_score():
    payload = {
        "message": {
            "role": "assistant",
            "content": "Kesimpulan: PENIPUAN. risk_score: 91. Ini sangat berbahaya.",
        }
    }
    rule_response = {"risk_level": "MENCURIGAKAN", "risk_score": 55}
    parsed = _fallback_aggregator_patch_from_payload(payload, rule_response)
    assert parsed["risk_level"] == "PENIPUAN"
    assert parsed["risk_score"] == 91
    assert "berbahaya" in parsed["summary"]


def test_fallback_aggregator_patch_from_payload_uses_rule_defaults_when_level_missing():
    payload = {"message": {"role": "assistant", "content": "Analisis selesai tanpa skor eksplisit."}}
    rule_response = {"risk_level": "MENCURIGAKAN", "risk_score": 51}
    parsed = _fallback_aggregator_patch_from_payload(payload, rule_response)
    assert parsed["risk_level"] == "MENCURIGAKAN"
    assert parsed["risk_score"] == 51


def test_fallback_aggregator_patch_prefers_explicit_risk_fields_from_malformed_json_text():
    payload = {
        "message": {
            "role": "assistant",
            "content": (
                '{\n  "risk_level": "AMAN",\n  "risk_score": 5,\n'
                '  "summary": "Tidak ada tautan berbahaya atau indikasi penipuan kuat."\n'
            ),
        }
    }
    rule_response = {"risk_level": "MENCURIGAKAN", "risk_score": 51}
    parsed = _fallback_aggregator_patch_from_payload(payload, rule_response)
    assert parsed["risk_level"] == "AMAN"
    assert parsed["risk_score"] == 5
