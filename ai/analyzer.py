"""Advisory AI analysis with consent gates and prompt-injection defenses."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any

from ai.evidence_formatter import (
    finding_evidence, format_dict, incident_evidence, persistence_evidence,
    process_evidence,
)
from ai.prompts import SYSTEM_PROMPT, build_user_prompt
from ai.provider_manager import ProviderManager

log = logging.getLogger(__name__)


@dataclass
class AIResult:
    ok: bool
    text: str = ""
    error: str = ""
    provider: str = ""
    model: str = ""
    duration: float = 0.0
    history_id: str = ""


class AIAnalyzer:
    def __init__(self, config, repositories) -> None:
        self.config = config
        self.repos = repositories
        self.providers = ProviderManager(config)

    def status(self) -> dict:
        return self.providers.status()

    def available(self) -> tuple[bool, str]:
        if not self.config.get("ai.enabled", False):
            return False, "AI analysis is disabled in Settings"
        selected = str(self.config.get("ai.provider", "ollama")).lower()
        if selected == "remote":
            if not self.config.get("ai.remote.enabled", False):
                return False, "Remote AI is not enabled"
            if not self.config.get("ai.remote.consent", False):
                return False, "Remote AI requires explicit consent"
            provider = self.providers.remote()
            ok, message = provider.is_available()
            return ok, message
        provider = self.providers.local()
        return provider.is_available()

    def analyze_evidence(self, kind: str, payload: dict[str, Any],
                         question: str = "") -> AIResult:
        ok, reason = self.available()
        if not ok:
            return AIResult(ok=False, error=reason)
        max_chars = int(self.config.get("ai.max_evidence_chars", 12000))
        if kind == "finding":
            evidence = finding_evidence(payload)
        elif kind == "process":
            evidence = process_evidence(payload)
        elif kind == "persistence":
            evidence = persistence_evidence(payload)
        elif kind == "incident":
            evidence = incident_evidence(payload)
        else:
            evidence = format_dict(payload, max_chars)
        evidence = evidence[:max_chars]
        provider = self.providers.active()
        prompt = build_user_prompt(kind, evidence, question)
        response = provider.chat(SYSTEM_PROMPT, prompt)
        if response.error:
            log.warning("AI analysis failed: %s", response.error)
            return AIResult(ok=False, error=response.error, provider=response.provider,
                            model=response.model, duration=response.duration)
        history_id = ""
        if self.config.get("ai.store_history", True):
            try:
                history_id = self.repos.ai.add(
                    response.provider, response.model,
                    prompt_summary=f"{kind} analysis ({len(evidence)} chars)",
                    response=response.text,
                    context={"kind": kind, "payload_keys": sorted(payload.keys())})
            except Exception:
                log.exception("Could not store AI history")
        return AIResult(ok=True, text=response.text, provider=response.provider,
                        model=response.model, duration=response.duration,
                        history_id=history_id)

    def test_provider(self) -> dict:
        ok, message = self.available()
        if ok:
            result = self.analyze_evidence("summary", {
                "test": "SENTINEL provider connectivity test",
                "instruction": "Reply with one short sentence confirming connectivity."})
            return {"ok": result.ok, "message": result.error or result.text[:300],
                    "provider": result.provider, "model": result.model}
        return {"ok": False, "message": message}
