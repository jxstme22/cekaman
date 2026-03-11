from __future__ import annotations

import logging
import os
import tempfile
import time
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, File, Form, UploadFile
from fastapi.middleware.cors import CORSMiddleware

from app.config import settings
from app.agents.text_agent import analyze_text
from app.agents.image_agent import analyze_image
from app.agents.link_agent import analyze_links
from app.aggregator import apply_llm_aggregation, build_response
from app.clients.ollama_client import aggregate_scan_with_ollama
from app.schemas import ScanResponse


logger = logging.getLogger("cekaman.api")


def configure_logging() -> None:
    level = getattr(logging, settings.log_level, logging.INFO)
    root_logger = logging.getLogger()
    if not root_logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(
            logging.Formatter("%(asctime)s | %(levelname)s | %(name)s | %(message)s")
        )
        root_logger.addHandler(handler)
    root_logger.setLevel(level)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    configure_logging()
    logger.info(
        "Backend started | env=%s | ollama_enabled=%s | ollama_model=%s",
        settings.app_env,
        settings.enable_ollama,
        settings.ollama_model,
    )
    yield
    logger.info("Backend shutting down")


app = FastAPI(title="CekAman API", version="0.2.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.get("/")
def root():
    return {"message": "CekAman API is running"}


async def persist_upload_temp_file(upload: UploadFile) -> str:
    suffix = Path(upload.filename or "").suffix
    with tempfile.NamedTemporaryFile(delete=False, suffix=suffix, prefix="cekaman_upload_") as temp_file:
        while True:
            chunk = await upload.read(1024 * 1024)
            if not chunk:
                break
            temp_file.write(chunk)
        return temp_file.name


@app.post("/scan", response_model=ScanResponse)
async def scan_message(
    message: str = Form(default=""),
    source: str = Form(default="website"),
    image: UploadFile | None = File(default=None),
):
    start = time.perf_counter()
    temp_image_path: str | None = None
    logger.info(
        "Scan request received | source=%s | message_chars=%d | has_image=%s",
        source,
        len((message or "").strip()),
        bool(image),
    )

    try:
        if image:
            temp_image_path = await persist_upload_temp_file(image)
            await image.close()

        image_result = analyze_image(image.filename if image else None, image_path=temp_image_path)
        ocr_text = "\n".join(image_result.get("extracted_text", [])).strip()
        analysis_input_text = (message or "").strip()
        if ocr_text:
            analysis_input_text = f"{analysis_input_text}\n{ocr_text}".strip()

        text_result = await analyze_text(analysis_input_text)
        link_result = analyze_links(text_result.get("urls", []), message=analysis_input_text)
        response = build_response(source, text_result, image_result, link_result)

        if settings.enable_ollama:
            try:
                llm_patch = await aggregate_scan_with_ollama(
                    source=source,
                    analysis_input_text=analysis_input_text,
                    text_result=text_result,
                    image_result=image_result,
                    link_result=link_result,
                    rule_response=response,
                )
                response = apply_llm_aggregation(response, llm_patch)
            except Exception as exc:
                logger.warning(
                    "Ollama aggregator failed, using rules only | analysis_method=%s | error=%s | detail=%s",
                    text_result.get("analysis_method", "unknown"),
                    exc.__class__.__name__,
                    str(exc).strip() or exc.__class__.__name__,
                )
    finally:
        if temp_image_path and os.path.exists(temp_image_path):
            os.remove(temp_image_path)

    duration_ms = int((time.perf_counter() - start) * 1000)
    logger.info(
        "Scan request completed | source=%s | risk_level=%s | risk_score=%s | analysis_method=%s | duration_ms=%d",
        source,
        response.get("risk_level"),
        response.get("risk_score"),
        text_result.get("analysis_method", "unknown"),
        duration_ms,
    )
    return response
