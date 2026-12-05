"""Shared fixtures: the committed runbooks, the sample scenarios and their 10,000-line versions."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from samples.generate import SCENARIOS, STRESS_LINES, Scenario, generate  # noqa: E402
from triage.config import Settings  # noqa: E402

RUNBOOK_DIR = ROOT / "runbooks"
SAMPLES_DIR = ROOT / "samples"


@pytest.fixture(params=SCENARIOS, ids=lambda scenario: scenario.name)
def scenario(request: pytest.FixtureRequest) -> Scenario:
    """Each sample incident in turn."""
    value: Scenario = request.param
    return value


@pytest.fixture(scope="session")
def stress_logs() -> dict[str, str]:
    """The 10,000-line version of every scenario, generated once from the fixed seed."""
    return {item.name: generate(item, total_lines=STRESS_LINES) for item in SCENARIOS}


@pytest.fixture(autouse=True)
def _no_real_secrets(monkeypatch: pytest.MonkeyPatch) -> None:
    """No test sees the developer's `.env` or exported keys, so no test can reach Gemini or a webhook."""
    monkeypatch.setattr("triage.config._read_dotenv", lambda path: {})
    for name in ("GEMINI_API_KEY", "GEMINI_MODEL", "WEBHOOK_URL", "WEBHOOK_SECRET", "RUNBOOK_DIR", "SAMPLES_DIR"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.delenv("RATE_LIMIT_PER_MINUTE", raising=False)
    monkeypatch.delenv("GEMINI_TIMEOUT_S", raising=False)


@pytest.fixture
def settings() -> Settings:
    """Offline settings over the committed runbooks and samples."""
    return Settings(
        gemini_api_key=None,
        gemini_model="gemini-test",
        runbook_dir=RUNBOOK_DIR,
        samples_dir=SAMPLES_DIR,
        webhook_url=None,
        webhook_secret=None,
        rate_limit_per_minute=30,
    )
