"""The evaluation harness runs offline (as in CI) and scores honestly, the known offline miss included."""

from __future__ import annotations

import re
import subprocess
from dataclasses import replace
from pathlib import Path

import pytest

from eval.run_eval import (
    GEMINI_HEADING,
    NO_RUNBOOK_CASE,
    RESULTS_FILE,
    CaseResult,
    _tree_is_dirty,
    cases,
    citation_is_verbatim,
    evaluate,
    gemini_section,
    git_commit,
    main,
    recorded_gemini_section,
    results_table,
    strip_stack_traces,
    summary,
    to_logfmt,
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
    assert text.endswith(f"{GEMINI_HEADING}\n\nNo live run is recorded in this file.\n")
    assert "root cause 7/7, runbook 7/7, citations verbatim 35/35, schema valid 7/7" in capsys.readouterr().out


def test_an_offline_run_keeps_the_recorded_gemini_section(tmp_path: Path) -> None:
    out = tmp_path / "results.md"
    out.write_text(RESULTS_FILE.read_text(encoding="utf-8"), encoding="utf-8")
    recorded = recorded_gemini_section(RESULTS_FILE)
    assert "commit `ebc10c0`" in recorded and "| db-pool-exhaustion | gemini |" in recorded
    assert main(["--offline", "--out", str(out)]) == 0
    assert out.read_text(encoding="utf-8").endswith(recorded)


def _without_latency(row: str) -> str:
    cells = row.split("|")
    return "|".join(cells[:10] + cells[11:]) if len(cells) > 11 else row


def test_committed_offline_table_matches_a_fresh_run(offline: dict[str, CaseResult]) -> None:
    """Every offline cell but latency in eval/results.md is what the engine produces now."""
    committed = RESULTS_FILE.read_text(encoding="utf-8")
    fresh = results_table(list(offline.values())) + "\n" + summary(list(offline.values()))
    for line in fresh.splitlines():
        assert _without_latency(line) in {_without_latency(row) for row in committed.splitlines()}, line


def test_a_live_run_writes_a_dated_gemini_section(offline: dict[str, CaseResult]) -> None:
    gemini = [replace(result, mode="gemini", tokens=(1, 2)) for result in offline.values()]
    section = gemini_section(gemini, "gemini-3.8-flash", 90.0)
    assert section.startswith(f"{GEMINI_HEADING}\n\nRecorded on ") and "thinking level LOW" in section
    assert "| db-pool-exhaustion | gemini |" in section and "1 / 2" in section


def test_every_offline_guarantee_holds(offline: dict[str, CaseResult]) -> None:
    for result in offline.values():
        assert result.guarantees_hold and result.schema_ok
        assert result.stacks_kept == result.stacks
        assert result.tokens is None


def test_offline_accuracy_is_reported_honestly(offline: dict[str, CaseResult]) -> None:
    """Offline gets every case right, db-pool-exhaustion included (the 504 symptom is not the root)."""
    misses = {name for name, result in offline.items() if not (result.root_ok and result.runbook_ok)}
    assert misses == set()
    assert offline[NO_RUNBOOK_CASE].status == "escalate" and offline[NO_RUNBOOK_CASE].citations == 0


def test_a_moved_command_fails_the_citation_check(tmp_path: Path) -> None:
    report = triage((RUNBOOK_DIR.parent / "samples" / "oom-memory-leak.log").read_text(encoding="utf-8"), RUNBOOK_DIR)
    item = report.remediation_checklist[0]
    assert citation_is_verbatim(item)
    shifted = item.model_copy(update={"citation": item.citation.model_copy(update={"line_start": 1, "line_end": 2})})
    assert not citation_is_verbatim(shifted)
    assert not citation_is_verbatim(item, root=tmp_path)


def test_git_commit_is_read_without_a_subprocess(tmp_path: Path) -> None:
    assert re.fullmatch(r"[0-9a-f]{7}(?:-dirty)?|unknown", git_commit())
    git = tmp_path / ".git"
    git.mkdir()
    (git / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (git / "packed-refs").write_text("# pack-refs\n" + "a" * 40 + " refs/heads/main\n", encoding="utf-8")
    assert git_commit(tmp_path) == "aaaaaaa"
    (git / "HEAD").write_text("b" * 40 + "\n", encoding="utf-8")
    assert git_commit(tmp_path) == "bbbbbbb"
    assert git_commit(tmp_path / "missing") == "unknown"


def test_a_tree_with_changes_is_marked_dirty(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    git = tmp_path / ".git"
    git.mkdir()
    (git / "HEAD").write_text("c" * 40 + "\n", encoding="utf-8")
    monkeypatch.setattr("eval.run_eval._tree_is_dirty", lambda root: True)
    assert git_commit(tmp_path) == "ccccccc-dirty"


def test_the_dirty_check_reads_git_status(tmp_path: Path) -> None:
    assert not _tree_is_dirty(tmp_path)  # not a repository: git fails, no claim is made
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)  # noqa: S603, S607
    assert not _tree_is_dirty(tmp_path)
    (tmp_path / "new.txt").write_text("x", encoding="utf-8")
    assert _tree_is_dirty(tmp_path)


def test_summary_says_how_many_gemini_cases_fell_back(offline: dict[str, CaseResult]) -> None:
    """A fallback is decided offline, so the Gemini line must not pass its counts off as Gemini's."""
    first, second = list(offline.values())[:2]
    line = summary([replace(first, mode="gemini"), replace(second, mode="gemini (fell back to offline)")])
    assert line.startswith("- **gemini**: ") and line.endswith("(1 of 2 fell back to the offline decision)\n")
    assert "fell back" not in summary(list(offline.values()))


def test_robustness_variants_are_built_deterministically_from_the_db_pool_sample() -> None:
    by_name = {case.name: case for case in cases()}
    sample = by_name["db-pool-exhaustion"].log_text
    stripped, logfmt = by_name["db-pool-exhaustion-no-stack-traces"], by_name["db-pool-exhaustion-logfmt"]
    assert stripped.log_text == strip_stack_traces(sample) and logfmt.log_text == to_logfmt(sample)
    assert "\tat com." not in stripped.log_text and "java.sql" not in stripped.log_text.split("\n", 80)[-1][:9]
    assert all(line.startswith("ts=") for line in logfmt.log_text.splitlines())
    assert all(len(case.log_text.splitlines()) < 300 for case in (stripped, logfmt))
    assert stripped.expected_runbook == logfmt.expected_runbook == "db-connection-pool"


def test_without_stack_traces_the_offline_root_still_moves_past_the_504(offline: dict[str, CaseResult]) -> None:
    for name in ("db-pool-exhaustion-no-stack-traces", "db-pool-exhaustion-logfmt"):
        assert offline[name].root_ok and offline[name].runbook_ok, name
