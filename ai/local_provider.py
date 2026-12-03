"""Local AI provider using the Ollama HTTP API (no cloud dependency)."""

from __future__ import annotations

import json
import logging
import urllib.error
import urllib.request
from dataclasses import dataclass

log = logging.getLogger(__name__)


@dataclass
class ProviderResponse:
    text: str = ""
    model: str = ""
    provider: str = "ollama"
    error: str = ""
    duration: float = 0.0


class LocalProvider:
    name = "ollama"

    def __init__(self, base_url: str, model: str, timeout: int = 120) -> None:
        self.base_url = (base_url or "http://127.0.0.1:11434").rstrip("/")
        self.model = model or "llama3.1"
        self.timeout = max(10, int(timeout))

    def _request(self, path: str, payload: dict | None = None, method: str = "GET") -> dict:
        data = None
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
        request = urllib.request.Request(
            self.base_url + path, data=data, method=method,
            headers={"Content-Type": "application/json", "Accept": "application/json"})
        with urllib.request.urlopen(request, timeout=self.timeout) as response:
            raw = response.read().decode("utf-8", errors="replace")
        return json.loads(raw) if raw else {}

    def is_available(self) -> tuple[bool, str]:
        try:
            self._request("/api/tags")
            return True, "Ollama is reachable"
        except urllib.error.URLError as exc:
            return False, f"Ollama not reachable at {self.base_url}: {exc.reason}"
        except Exception as exc:
            return False, f"Ollama check failed: {exc}"

    def list_models(self) -> list[str]:
        try:
            data = self._request("/api/tags")
            return [m.get("name", "") for m in data.get("models", []) if m.get("name")]
        except Exception:
            return []

    def chat(self, system_prompt: str, user_prompt: str) -> ProviderResponse:
        import time
        started = time.monotonic()
        payload = {
            "model": self.model,
            "stream": False,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "options": {"temperature": 0.2},
        }
        try:
            data = self._request("/api/chat", payload, method="POST")
            text = str((data.get("message") or {}).get("content") or "").strip()
            if not text:
                return ProviderResponse(error="Local model returned an empty response",
                                        provider=self.name, model=self.model,
                                        duration=time.monotonic() - started)
            return ProviderResponse(text=text, model=self.model, provider=self.name,
                                    duration=round(time.monotonic() - started, 2))
        except urllib.error.HTTPError as exc:
            detail = ""
            try:
                detail = exc.read().decode("utf-8", errors="replace")[:400]
            except Exception:
                pass
            return ProviderResponse(error=f"Ollama HTTP {exc.code}: {detail}",
                                    provider=self.name, model=self.model,
                                    duration=time.monotonic() - started)
        except urllib.error.URLError as exc:
            return ProviderResponse(error=f"Ollama connection failed: {exc.reason}",
                                    provider=self.name, model=self.model,
                                    duration=time.monotonic() - started)
        except Exception as exc:
            return ProviderResponse(error=f"Ollama request failed: {exc}",
                                    provider=self.name, model=self.model,
                                    duration=time.monotonic() - started)
