from __future__ import annotations

from dataclasses import dataclass, field
from typing import List


@dataclass
class OCRLine:
    text: str
    confidence: float = 0.0


@dataclass
class OCRBlock:
    lines: List[OCRLine] = field(default_factory=list)


@dataclass
class OCRResult:
    success: bool
    engine: str
    full_text: str
    blocks: List[OCRBlock] = field(default_factory=list)
    detected_brands: List[str] = field(default_factory=list)
    suspicious_ui_signals: List[str] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
