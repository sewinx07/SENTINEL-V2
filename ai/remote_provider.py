"""Optional OpenAI-compatible remote AI provider.

Remote AI stays disabled until the user enables it AND records explicit consent.
Only the evidence summary is transmitted; files are never uploaded.  The API key
is read from configuration or the SENTINEL_AI_API_KEY environment variable and is
never written to logs.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from dataclasses import dataclass

from ai.local_provider import ProviderResponse


class RemoteProvider:
    name = "remote"

    def __init__(self, base_url: str, model: str, api_key: str = "",
                 timeout: int = 90) -> None:
        self.base_url = (base_url or "").rstrip("/")
        self.model = model or ""
        self.api_key = api_key or os.environ.get("SENTINEL_AI_API_KEY", "")
        self.timeout = max(10, int(timeout))

    def configured(self) -> bool:
        return bool(self.base_url and self.model and self.api_key)

    def is_available(self) -> tuple[bool, str]:
        if not self.base_url:
            return False, "Remote base URL is not configured"
        if not self.model:
            return False, "Remote model is not configured"
        if not self.api_key:
            return False, "Remote API key is not configured"
        return True, "Remote provider configuration present (connectivity not tested)"

    def chat(self, system_prompt: str, user_prompt: str) -> ProviderResponse:
        import time
        started = time.monotonic()
        if not self.configured():
            return ProviderResponse(error="Remote provider is not fully configured",
                                    provider=self.name, model=self.model)
        url = self.base_url
        if not url.endswith("/chat/completions"):
            url = url + "/chat/completions"
        payload = {
            "model": self.model,
            "temperature": 0.2,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        request = urllib.request.Request(
            url, data=json.dumps(payload).encode("utf-8"), method="POST",
            headers={"Content-Type": "application/json",
                     "Authorization": f"Bearer {self.api_key}"})
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                raw = response.read().decode("utf-8", errors="replace")
            data = json.loads(raw)
            choices = data.get("choices") or []
            text = ""
            if choices:
                text = str((choices[0].get("message") or {}).get("content") or "").strip()
            if not text:
                return ProviderResponse(error="Remote model returned an empty response",
                                        provider=self.name, model=self.model,
                                        duration=round(time.monotonic() - started, 2))
            return ProviderResponse(text=text, model=self.model, provider=self.name,
                                    duration=round(time.monotonic() - started, 2))
        except urllib.error.HTTPError as exc:
            detail = ""
            try:
                detail = exc.read().decode("utf-8", errors="replace")[:400]
            except Exception:
                pass
            return ProviderResponse(error=f"Remote HTTP {exc.code}: {detail}",
                                    provider=self.name, model=self.model,
                                    duration=round(time.monotonic() - started, 2))
        except urllib.error.URLError as exc:
            return ProviderResponse(error=f"Remote connection failed: {exc.reason}",
                                    provider=self.name, model=self.model,
                                    duration=round(time.monotonic() - started, 2))
        except Exception as exc:
            return ProviderResponse(error=f"Remote request failed: {exc}",
                                    provider=self.name, model=self.model,
                                    duration=round(time.monotonic() - started, 2))
