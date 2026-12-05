"""Shared fixtures: the committed runbooks, the sample scenarios and their 10,000-line versions."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from samples.generate import SCENARIOS, STRESS_LINES, Scenario, generate  # noqa: E402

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
