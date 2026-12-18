"""Sentinel AI agent service (FastAPI).

POST /analyze  -> verdict + spoken-style alert for one failed login
POST /chat     -> answer an owner question (typed or from voice) using recent events
GET  /health
Called only by your Cloudflare Pages Function, which sends X-Agent-Secret.
"""
from __future__ import annotations
import hmac, os
from typing import Any
from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

import analyzer, llm, notify

app = FastAPI(title="Sentinel AI agent", docs_url=None, redoc_url=None, openapi_url=None)


def auth(x_agent_secret: str = Header(default="")) -> None:
    secret = os.getenv("AGENT_SECRET", "")
    if not secret:
        raise HTTPException(503, "AGENT_SECRET is not configured")
    if not hmac.compare_digest(x_agent_secret.encode(), secret.encode()):
        raise HTTPException(401, "bad secret")


class AnalyzeIn(BaseModel):
    event: dict[str, Any]
    history: list[dict[str, Any]] = Field(default_factory=list, max_length=200)
    owner_country: str | None = Field(default=None, max_length=60)


class ChatIn(BaseModel):
    message: str = Field(min_length=1, max_length=600)
    events: list[dict[str, Any]] = Field(default_factory=list, max_length=300)


@app.get("/health")
async def health():
    return {"ok": True, "llm": llm.enabled(), "telegram": bool(os.getenv("TELEGRAM_BOT_TOKEN"))}


@app.post("/analyze", dependencies=[Depends(auth)])
async def analyze(body: AnalyzeIn):
    v = analyzer.analyze(body.event, body.history, body.owner_country)
    # LLM only for events worth reading, and only for the first few per attacker (cost guard in llm.py too)
    if v["level"] in ("medium", "high", "critical") and v["attempts"] <= 3:
        text = await llm.write_alert(v, body.event)
        if text:
            v["message"], v["source"] = text, "claude"
    if v["level"] in ("high", "critical"):
        v["notified"] = await notify.telegram(v["message"], key=v["ip"])
    return v


@app.post("/chat", dependencies=[Depends(auth)])
async def chat(body: ChatIn):
    text = await llm.chat(body.message, body.events)
    if text:
        return {"reply": text, "source": "claude"}
    return {"reply": analyzer.answer_rules(body.message, body.events), "source": "rules"}
