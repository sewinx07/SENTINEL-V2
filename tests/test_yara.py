from __future__ import annotations

import pytest

from engine.yara_analyzer import YARA_AVAILABLE, YaraEngine


def test_synthetic_rule_file_is_documented(sandbox) -> None:
    rule = sandbox.root / "yara_rules" / "synthetic_test.yar"
    text = rule.read_text(encoding="utf-8")
    assert "rule Sentinel_Synthetic_Canary" in text
    assert "harmless" in text.lower()
    assert "SENTINEL_SYNTHETIC_YARA_CANARY" in text


@pytest.mark.skipif(not YARA_AVAILABLE, reason="optional yara-python is not installed")
def test_yara_loads_and_matches_the_canary(sandbox, tmp_path) -> None:
    engine = YaraEngine(sandbox.root / "yara_rules")
    status = engine.load()
    assert status.available is True
    assert status.rules_loaded >= 1
    assert not status.errors

    sample = tmp_path / "canary.txt"
    sample.write_text(
        "Harmless test file.\nSENTINEL_SYNTHETIC_YARA_CANARY\n", encoding="utf-8")
    matches = engine.scan_file(sample)

    assert matches
    assert any(match.rule == "Sentinel_Synthetic_Canary" for match in matches)
    assert any("sentinel_test" in match.tags for match in matches)
