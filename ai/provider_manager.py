"""Provider selection for the advisory AI analyst."""

from __future__ import annotations

from ai.local_provider import LocalProvider
from ai.remote_provider import RemoteProvider


class ProviderManager:
    def __init__(self, config) -> None:
        self.config = config

    def local(self) -> LocalProvider:
        return LocalProvider(
            self.config.get("ai.local.base_url", "http://127.0.0.1:11434"),
            self.config.get("ai.local.model", "llama3.1"),
            int(self.config.get("ai.local.timeout_seconds", 120)))

    def remote(self) -> RemoteProvider:
        return RemoteProvider(
            self.config.get("ai.remote.base_url", ""),
            self.config.get("ai.remote.model", ""),
            self.config.get("ai.remote.api_key", ""),
            int(self.config.get("ai.remote.timeout_seconds", 90)))

    def active(self):
        provider = str(self.config.get("ai.provider", "ollama")).lower()
        if provider == "remote":
            return self.remote()
        return self.local()

    def status(self) -> dict:
        local = self.local()
        remote = self.remote()
        local_ok, local_msg = local.is_available()
        remote_ok, remote_msg = remote.is_available()
        return {
            "enabled": bool(self.config.get("ai.enabled", False)),
            "selected": self.config.get("ai.provider", "ollama"),
            "local": {"available": local_ok, "message": local_msg,
                      "models": local.list_models() if local_ok else [],
                      "configured_model": local.model},
            "remote": {"available": remote_ok, "message": remote_msg,
                       "configured_model": remote.model,
                       "consent": bool(self.config.get("ai.remote.consent", False)),
                       "enabled": bool(self.config.get("ai.remote.enabled", False))},
        }
