from __future__ import annotations

import logging
import threading
import time
from typing import Tuple

from app.config import settings


logger = logging.getLogger("cekaman.ollama_guard")
_state_lock = threading.Lock()
_consecutive_failures = 0
_cooldown_until_monotonic = 0.0


def should_attempt_ollama() -> Tuple[bool, float]:
    now = time.monotonic()
    with _state_lock:
        if now < _cooldown_until_monotonic:
            return False, _cooldown_until_monotonic - now
    return True, 0.0


def record_ollama_success() -> None:
    global _consecutive_failures, _cooldown_until_monotonic
    with _state_lock:
        _consecutive_failures = 0
        _cooldown_until_monotonic = 0.0


def record_ollama_failure(error_label: str) -> None:
    global _consecutive_failures, _cooldown_until_monotonic
    now = time.monotonic()
    with _state_lock:
        _consecutive_failures += 1
        if _consecutive_failures >= max(1, settings.ollama_failure_threshold):
            _cooldown_until_monotonic = now + max(1.0, settings.ollama_cooldown_seconds)
            logger.warning(
                "Ollama circuit opened | failures=%d | cooldown_seconds=%s | last_error=%s",
                _consecutive_failures,
                settings.ollama_cooldown_seconds,
                error_label,
            )
