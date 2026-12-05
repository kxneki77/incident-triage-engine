"""The committed examples are real outputs: offline ones byte for byte, the webhook sample verifiable."""

from __future__ import annotations

import runpy

import pytest

from eval.examples import EXAMPLES_DIR, WEBHOOK_DIR, offline_example, webhook_body, webhook_request
from samples.generate import SCENARIOS

REGENERATE = "the engine's output changed; regenerate with `uv run python -m eval.examples` and review the diff"


@pytest.mark.parametrize("name", [scenario.name for scenario in SCENARIOS])
def test_offline_example_is_byte_identical_to_the_engine_output(name: str) -> None:
    """Determinism proof: today's offline report equals the committed file, byte for byte."""
    committed = (EXAMPLES_DIR / f"{name}.offline.json").read_text(encoding="utf-8")
    assert committed == offline_example(name), REGENERATE


def test_webhook_sample_matches_the_engine_and_verifies(capsys: pytest.CaptureFixture[str]) -> None:
    body = (WEBHOOK_DIR / "body.json").read_bytes()
    assert body == webhook_body(), REGENERATE
    assert (WEBHOOK_DIR / "request.http").read_text(encoding="utf-8") == webhook_request(body)
    runpy.run_path(str(WEBHOOK_DIR / "verify.py"), run_name="__main__")
    assert capsys.readouterr().out == "signature valid: True; tampered body accepted: False; replay accepted: False\n"
