"""The published JSON Schema is generated from the models and must never drift from them."""

from __future__ import annotations

import json

import pytest
from pydantic import ValidationError

from tests.conftest import ROOT
from triage.schema import IncidentReport, TriageDecision, export_json_schema

SCHEMA_FILE = ROOT / "schema" / "incident_report.v1.json"


def test_committed_schema_matches_models() -> None:
    assert SCHEMA_FILE.read_text(encoding="utf-8") == export_json_schema()


def test_schema_forbids_unknown_fields() -> None:
    schema = json.loads(SCHEMA_FILE.read_text(encoding="utf-8"))
    assert schema["additionalProperties"] is False
    assert all(
        definition.get("additionalProperties") is False
        for definition in schema["$defs"].values()
        if definition.get("type") == "object"
    )


def test_decision_rejects_extra_fields_like_commands() -> None:
    with pytest.raises(ValidationError):
        TriageDecision.model_validate(
            {
                "root_cause_cluster_id": "C-1",
                "summary": "s",
                "reasoning_trail": [],
                "selected_steps": [],
                "confidence": 0.5,
                "command": "rm -rf /",
            }
        )


def test_report_requires_schema_version_1() -> None:
    assert IncidentReport.model_fields["schema_version"].default == "1.0"
