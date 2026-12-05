"""The evaluation harness runs offline (as in CI) and scores honestly, the known offline miss included."""

from __future__ import annotations

import re
from dataclasses import replace
from pathlib import Path

import pytest

from eval.run_eval import (
    NO_RUNBOOK_CASE,
    CaseResult,
    cases,
    citation_is_verbatim,
    evaluate,
    git_commit,
    main,
    summary,
)
from tests.conftest import RUNBOOK_DIR
from triage.engine import triage


@pytest.fixture(scope="module")
def offline() -> dict[str, CaseResult]:
    return {case.name: evaluate(case, "offline", None) for case in cases()}


def test_offline_eval_passes_its_gate_and_writes_results(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out = tmp_path / "results.md"
    assert main(["--offline", "--out", str(out)]) == 0
    text = out.read_text(encoding="utf-8")
    assert "| Case | Mode |" in text and "## 10,000-line logs (offline)" in text
    assert "Model: none (offline only)" in text
    assert "citations verbatim 20/20, schema valid 5/5" in capsys.readouterr().out


def test_every_offline_guarantee_holds(offline: dict[str, CaseResult]) -> None:
    for result in offline.values():
        assert result.guarantees_hold and result.schema_ok
        assert result.stacks_kept == result.stacks
        assert result.tokens is None


def test_offline_accuracy_is_reported_honestly(offline: dict[str, CaseResult]) -> None:
    """Offline misses only db-pool-exhaustion (it picks the gateway symptom); the rest are right."""
    misses = {name for name, result in offline.items() if not (result.root_ok and result.runbook_ok)}
    assert misses == {"db-pool-exhaustion"}
    assert offline[NO_RUNBOOK_CASE].status == "escalate" and offline[NO_RUNBOOK_CASE].citations == 0


def test_a_moved_command_fails_the_citation_check(tmp_path: Path) -> None:
    report = triage((RUNBOOK_DIR.parent / "samples" / "oom-memory-leak.log").read_text(encoding="utf-8"), RUNBOOK_DIR)
    item = report.remediation_checklist[0]
    assert citation_is_verbatim(item)
    shifted = item.model_copy(update={"citation": item.citation.model_copy(update={"line_start": 1, "line_end": 2})})
    assert not citation_is_verbatim(shifted)
    assert not citation_is_verbatim(item, root=tmp_path)


def test_git_commit_is_read_without_a_subprocess(tmp_path: Path) -> None:
    assert re.fullmatch(r"[0-9a-f]{7}|unknown", git_commit())
    git = tmp_path / ".git"
    git.mkdir()
    (git / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (git / "packed-refs").write_text("# pack-refs\n" + "a" * 40 + " refs/heads/main\n", encoding="utf-8")
    assert git_commit(tmp_path) == "aaaaaaa"
    (git / "HEAD").write_text("b" * 40 + "\n", encoding="utf-8")
    assert git_commit(tmp_path) == "bbbbbbb"
    assert git_commit(tmp_path / "missing") == "unknown"


def test_summary_says_how_many_gemini_cases_fell_back(offline: dict[str, CaseResult]) -> None:
    """A fallback is decided offline, so the Gemini line must not pass its counts off as Gemini's."""
    first, second = list(offline.values())[:2]
    line = summary([replace(first, mode="gemini"), replace(second, mode="gemini (fell back to offline)")])
    assert line.startswith("- **gemini**: ") and line.endswith("(1 of 2 fell back to the offline decision)\n")
    assert "fell back" not in summary(list(offline.values()))
