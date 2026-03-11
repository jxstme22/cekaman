from __future__ import annotations

from typing import List, Optional
from pydantic import BaseModel, Field


class ScanRequest(BaseModel):
    message: Optional[str] = Field(default=None, description="User-submitted suspicious text")
    image_name: Optional[str] = Field(default=None, description="Optional uploaded image filename")
    source: Optional[str] = Field(default="website", description="website, sms, telegram, email")


class WarningPoint(BaseModel):
    title: str
    detail: str


class AdviceItem(BaseModel):
    label: str
    detail: str


class TextAnalysis(BaseModel):
    summary: str
    analysis_method: str = "heuristic"
    detected_signals: List[str] = []
    suspicious_phrases: List[str] = []
    impersonated_entities: List[str] = []


class ImageAnalysis(BaseModel):
    summary: str
    has_image: bool = False
    ocr_ready: bool = False
    ocr_engine: str = "none"
    extracted_text: List[str] = []
    detected_branding: List[str] = []
    suspicious_ui_signals: List[str] = []
    notes: List[str] = []


class LinkFinding(BaseModel):
    url: str
    domain: str
    suspicious: bool
    reasons: List[str] = []


class LinkAnalysis(BaseModel):
    summary: str
    findings: List[LinkFinding] = []


class WhoisAnalysis(BaseModel):
    summary: str
    notes: List[str] = []


class ScanResponse(BaseModel):
    risk_level: str
    risk_score: int
    aggregation_method: str = "rules"
    scam_category: List[str]
    summary: str
    warning_points: List[WarningPoint]
    advice: List[AdviceItem]
    text_analysis: TextAnalysis
    image_analysis: ImageAnalysis
    link_analysis: LinkAnalysis
    whois_analysis: WhoisAnalysis
