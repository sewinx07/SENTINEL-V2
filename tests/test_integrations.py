from __future__ import annotations

from ai.analyzer import AIAnalyzer
from integrations.threat_intelligence import ThreatIntelClient


def test_ai_is_disabled_by_default(sandbox) -> None:
    analyzer = AIAnalyzer(sandbox.config, sandbox.repos)
    ok, reason = analyzer.available()
    assert ok is False
    assert "disabled" in reason.lower()


def test_remote_ai_requires_enable_and_consent(sandbox) -> None:
    sandbox.config.update({
        "ai.enabled": True,
        "ai.provider": "remote",
        "ai.remote.enabled": True,
        "ai.remote.consent": False,
        "ai.remote.base_url": "https://example.invalid/v1",
        "ai.remote.model": "synthetic-model",
        "ai.remote.api_key": "not-a-real-key",
    })
    analyzer = AIAnalyzer(sandbox.config, sandbox.repos)
    ok, reason = analyzer.available()
    assert ok is False
    assert "consent" in reason.lower()


def test_threat_intel_is_gated_without_network_access(sandbox) -> None:
    client = ThreatIntelClient(sandbox.config, sandbox.repos)
    digest = "a" * 64

    disabled = client.lookup_hash(digest)
    assert disabled.available is False
    assert "disabled" in disabled.error.lower()

    sandbox.config.set("threat_intel.enabled", True)
    unconsented = client.lookup_hash(digest)
    assert unconsented.available is False
    assert "consent" in unconsented.error.lower()

    status = client.status()
    assert status["enabled"] is True
    assert status["consent"] is False
    assert "files are never uploaded" in status["note"].lower()
