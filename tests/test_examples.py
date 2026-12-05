"""The committed examples are real outputs: offline ones byte for byte, the webhook sample verifiable."""

from __future__ import annotations

import runpy

import pytest

from eval.examples import EXAMPLES_DIR, WEBHOOK_DIR, offline_example, webhook_body, webhook_request
from eval.run_eval import citation_is_verbatim, root_text
from samples.generate import SCENARIOS
from tests.conftest import RUNBOOK_DIR
from triage.runbooks import load_index
from triage.schema import IncidentReport

REGENERATE = "the engine's output changed; regenerate with `uv run python -m eval.examples` and review the diff"


@pytest.mark.parametrize("name", [scenario.name for scenario in SCENARIOS])
def test_offline_example_is_byte_identical_to_the_engine_output(name: str) -> None:
    """Determinism proof: today's offline report equals the committed file, byte for byte."""
    committed = (EXAMPLES_DIR / f"{name}.offline.json").read_text(encoding="utf-8")
    assert committed == offline_example(name), REGENERATE


def test_gemini_example_is_a_grounded_llm_report_that_fixes_the_offline_miss() -> None:
    report = IncidentReport.model_validate_json((EXAMPLES_DIR / "db-pool-exhaustion.gemini.json").read_bytes())
    assert report.mode == "llm" and report.fallback_reason is None and report.llm_usage is not None
    assert "HikariPool" in root_text(report)
    assert {item.step_id.split("#")[0] for item in report.remediation_checklist} == {"db-connection-pool"}
    assert report.inputs.runbooks_sha256 == load_index(RUNBOOK_DIR).sha256, "runbooks changed: rerun the Gemini example"
    assert report.grounding.all_steps_cited
    assert all(citation_is_verbatim(item) for item in report.remediation_checklist)


def test_webhook_sample_matches_the_engine_and_verifies(capsys: pytest.CaptureFixture[str]) -> None:
    body = (WEBHOOK_DIR / "body.json").read_bytes()
    assert body == webhook_body(), REGENERATE
    assert (WEBHOOK_DIR / "request.http").read_text(encoding="utf-8") == webhook_request(body)
    runpy.run_path(str(WEBHOOK_DIR / "verify.py"), run_name="__main__")
    assert capsys.readouterr().out == "signature valid: True; tampered body accepted: False; replay accepted: False\n"
