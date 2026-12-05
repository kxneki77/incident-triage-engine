"""The `triage` command: JSON report on stdout, a one-line verdict on stderr, clear exit codes."""

from __future__ import annotations

import io
import json
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from tests.conftest import RUNBOOK_DIR, SAMPLES_DIR
from triage.cli import main
from triage.engine import ReasonerError, ReasonerResult, TriageCase, triage
from triage.schema import IncidentReport

SAMPLE = SAMPLES_DIR / "tls-cert-expired.log"


def _run(capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, str, str]:
    code = main(list(argv))
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_prints_the_same_report_as_the_engine(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, err = _run(capsys, "--logs", str(SAMPLE))
    report = IncidentReport.model_validate_json(out)
    assert code == 0
    assert report == triage(SAMPLE.read_text(encoding="utf-8"), RUNBOOK_DIR)
    assert err.startswith(f"{report.report_id} SEV1 action_required: checkout-web")
    assert "(6 cited steps, offline)" in err


def test_reads_stdin_and_applies_context(capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO(SAMPLE.read_text(encoding="utf-8")))
    code, out, _ = _run(
        capsys, "--logs", "-", "--env", "staging", "--service", "checkout-web", "--change-note", "cert rotation"
    )
    report = IncidentReport.model_validate_json(out)
    assert code == 0 and report.incident.severity == "SEV3"
    assert report.inputs.context.affected_service == "checkout-web"


def test_writes_the_report_to_a_file(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    target = tmp_path / "report.json"
    code, out, _ = _run(capsys, "--logs", str(SAMPLE), "--out", str(target))
    assert code == 0 and out == ""
    assert json.loads(target.read_text(encoding="utf-8"))["schema_version"] == "1.0"


@pytest.mark.parametrize(
    "argv",
    [
        ["--logs", "missing.log"],
        ["--logs", str(SAMPLE), "--since", "yesterday"],
        ["--logs", str(SAMPLE), "--service", "x" * 81],
    ],
    ids=["missing-file", "bad-window", "service-too-long"],
)
def test_bad_input_exits_2(capsys: pytest.CaptureFixture[str], argv: list[str]) -> None:
    code, out, err = _run(capsys, *argv)
    assert code == 2 and out == "" and err.startswith("triage: error:")


class _Failing:
    def decide(self, case: TriageCase) -> ReasonerResult:
        raise ReasonerError("Gemini API error 503 UNAVAILABLE (2 attempts); offline decision used")


def test_gemini_fallback_is_reported(capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("triage.cli.gemini_reasoner", lambda settings: _Failing())
    code, out, err = _run(capsys, "--logs", str(SAMPLE))
    assert code == 0 and IncidentReport.model_validate_json(out).mode == "offline"
    assert "triage: Gemini fallback: Gemini API error 503 UNAVAILABLE" in err


def test_offline_flag_never_builds_a_reasoner(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("triage.cli.gemini_reasoner", lambda settings: pytest.fail("reasoner built"))
    assert _run(capsys, "--logs", str(SAMPLE), "--offline")[0] == 0


@pytest.mark.parametrize(
    ("answer", "code", "message"),
    [
        (200, 0, "triage: webhook delivered"),
        (urllib.error.URLError("down"), 1, "triage: webhook delivery failed (URLError)"),
    ],
)
def test_webhook_flag_posts_the_signed_report(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch, answer: int | OSError, code: int, message: str
) -> None:
    monkeypatch.setenv("WEBHOOK_URL", "https://hooks.example.test/triage")
    monkeypatch.setenv("WEBHOOK_SECRET", "s3cret")
    sent: list[urllib.request.Request] = []

    def transport(request: urllib.request.Request) -> int:
        sent.append(request)
        if isinstance(answer, OSError):
            raise answer
        return answer

    monkeypatch.setattr("triage.webhook._post", transport)
    result, out, err = _run(capsys, "--logs", str(SAMPLE), "--webhook")
    assert result == code and message in err
    assert len(sent) == 1 and sent[0].data == IncidentReport.model_validate_json(out).model_dump_json().encode()


def test_logs_flag_is_required(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exit_info:
        main([])
    assert exit_info.value.code == 2 and "--logs" in capsys.readouterr().err
