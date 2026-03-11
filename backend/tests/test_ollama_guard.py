from __future__ import annotations

from app.clients import ollama_guard
from app.config import settings


def _set_setting(name: str, value):
    object.__setattr__(settings, name, value)


def test_ollama_guard_opens_cooldown_after_failure_and_recovers():
    original_threshold = settings.ollama_failure_threshold
    original_cooldown = settings.ollama_cooldown_seconds

    try:
        _set_setting("ollama_failure_threshold", 1)
        _set_setting("ollama_cooldown_seconds", 120.0)
        ollama_guard.record_ollama_success()

        allowed_before, remaining_before = ollama_guard.should_attempt_ollama()
        assert allowed_before is True
        assert remaining_before == 0.0

        ollama_guard.record_ollama_failure("ReadTimeout")

        allowed_after, remaining_after = ollama_guard.should_attempt_ollama()
        assert allowed_after is False
        assert remaining_after > 0

        ollama_guard.record_ollama_success()
        allowed_recovered, remaining_recovered = ollama_guard.should_attempt_ollama()
        assert allowed_recovered is True
        assert remaining_recovered == 0.0
    finally:
        _set_setting("ollama_failure_threshold", original_threshold)
        _set_setting("ollama_cooldown_seconds", original_cooldown)
        ollama_guard.record_ollama_success()
