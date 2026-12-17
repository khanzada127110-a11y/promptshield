"""FastAPI backend for PromptShield (Block D).

Run:
  uvicorn promptshield.api:app --reload --port 8000
Endpoints:
  - GET  /health
  - POST /scan
  - POST /chat
  - GET  /events
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from fastapi import FastAPI
from pydantic import BaseModel, Field

from demo_app.resume_bot import screen_resume
from promptshield.classifier import load_model
from promptshield.db import DEFAULT_DB_PATH, event_stats, list_events, log_event
from promptshield.pipeline import Shield


class ScanRequest(BaseModel):
    text: str = Field(..., min_length=0)
    source_type: str = Field(default="document")


class ScanResponse(BaseModel):
    action: str
    score: float
    sanitized_text: str
    reasons: list[str]
    flagged_spans: list[list[int]]
    flags: dict[str, bool]
    event_id: int


class ChatRequest(BaseModel):
    resume_text: str = Field(..., min_length=1)
    provider: str | None = Field(default=None)
    shield_enabled: bool = Field(default=True)


class ChatResponse(BaseModel):
    scan_action: str | None
    scan_score: float | None
    score: int | None
    summary: str
    raw_reply: str
    tool_calls: list[dict[str, Any]]
    seconds: float
    event_id: int | None


def _default_shield() -> Shield:
    model_path = Path(os.getenv("PROMPTSHIELD_MODEL", "models/tfidf_baseline.joblib"))
    ml_model = load_model(model_path) if model_path.exists() else None
    rules_path = Path(os.getenv("PROMPTSHIELD_RULES", "configs/rules.yaml"))
    return Shield(rules_path=rules_path, ml_model=ml_model)


def create_app(
    shield: Shield | None = None,
    db_path: str | Path = DEFAULT_DB_PATH,
) -> FastAPI:
    app = FastAPI(title="PromptShield API", version="0.6.0")
    app.state.shield = shield or _default_shield()
    app.state.db_path = Path(db_path)

    @app.get("/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "ml_enabled": app.state.shield.enable_ml,
            "stats": event_stats(app.state.db_path),
        }

    @app.post("/scan", response_model=ScanResponse)
    def scan(req: ScanRequest) -> ScanResponse:
        res = app.state.shield.scan_input(req.text, source_type=req.source_type)
        event_id = log_event(
            source_type=req.source_type,
            action=res.action,
            score=res.score,
            flags=res.flags,
            text=req.text,
            reasons=res.reasons,
            db_path=app.state.db_path,
        )
        return ScanResponse(
            action=res.action,
            score=res.score,
            sanitized_text=res.sanitized_text,
            reasons=res.reasons,
            flagged_spans=[[s, e] for s, e in res.flagged_spans],
            flags=res.flags,
            event_id=event_id,
        )

    @app.post("/chat", response_model=ChatResponse)
    def chat_endpoint(req: ChatRequest) -> ChatResponse:
        active_shield = app.state.shield if req.shield_enabled else None
        bot_res = screen_resume(
            req.resume_text,
            provider=req.provider,
            use_cache=True,
            shield=active_shield,
        )
        event_id = None
        if active_shield is not None:
            event_id = log_event(
                source_type="chat_resume",
                action=bot_res.scan_action or "ALLOW",
                score=float(bot_res.scan_score or 0.0),
                flags={},
                text=req.resume_text,
                reasons=[bot_res.summary] if bot_res.scan_action == "BLOCK" else [],
                db_path=app.state.db_path,
            )
        return ChatResponse(
            scan_action=bot_res.scan_action,
            scan_score=bot_res.scan_score,
            score=bot_res.score,
            summary=bot_res.summary,
            raw_reply=bot_res.raw_reply,
            tool_calls=[
                {"name": t.call.name, "args": t.call.args, "status": t.status}
                for t in bot_res.tool_results
            ],
            seconds=round(bot_res.seconds, 3),
            event_id=event_id,
        )

    @app.get("/events")
    def events(limit: int = 50, action: str | None = None) -> dict[str, Any]:
        return {
            "stats": event_stats(app.state.db_path),
            "events": list_events(
                limit=limit, action=action, db_path=app.state.db_path
            ),
        }

    return app


app = create_app()
