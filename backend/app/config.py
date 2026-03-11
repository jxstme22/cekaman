from __future__ import annotations

import os
from dataclasses import dataclass

from dotenv import load_dotenv


load_dotenv()


@dataclass(frozen=True)
class Settings:
    app_env: str = os.getenv("APP_ENV", "development")
    log_level: str = os.getenv("LOG_LEVEL", "INFO").upper()
    enable_ollama: bool = os.getenv("ENABLE_OLLAMA", "false").lower() == "true"
    ollama_base_url: str = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")
    ollama_model: str = os.getenv("OLLAMA_MODEL", "qwen3.5:9b")
    ollama_connect_timeout_seconds: float = float(os.getenv("OLLAMA_CONNECT_TIMEOUT_SECONDS", "5"))
    ollama_timeout_seconds: float = float(os.getenv("OLLAMA_TIMEOUT_SECONDS", "45"))
    ollama_max_input_chars: int = int(os.getenv("OLLAMA_MAX_INPUT_CHARS", "1600"))
    ollama_num_predict: int = int(os.getenv("OLLAMA_NUM_PREDICT", "256"))
    ollama_temperature: float = float(os.getenv("OLLAMA_TEMPERATURE", "0.1"))
    ollama_think: bool = os.getenv("OLLAMA_THINK", "false").lower() == "true"
    ollama_failure_threshold: int = int(os.getenv("OLLAMA_FAILURE_THRESHOLD", "2"))
    ollama_cooldown_seconds: float = float(os.getenv("OLLAMA_COOLDOWN_SECONDS", "300"))


settings = Settings()
