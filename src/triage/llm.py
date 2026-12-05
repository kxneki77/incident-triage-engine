"""Gemini reasoner: structured prompting in which the model may only answer with IDs.

1. The system prompt is a versioned file: `prompts/triage_v1.md`.
2. The user turn carries only redacted signal clusters, the candidate runbook steps (quarantined
   steps are never candidates) and the operator context. Each is fenced as untrusted data with
   `security.fence`. The correlation the engine computed goes in as trusted facts: cluster IDs and
   fixed reason strings only.
3. The response schema is `TriageDecision`'s JSON schema with `enum` lists that hold exactly the
   cluster IDs and step IDs shown, so the model cannot name anything else. `grounding.ground`
   still checks every ID afterwards (defence in depth).
4. The reply is validated with `TriageDecision.model_validate_json` and retried once. After that,
   `ReasonerError` carries a safe message (no key, no raw model text) and the engine falls back
   to the offline decision.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Protocol

from google import genai
from google.genai import errors, types
from pydantic import ValidationError

from triage.config import Settings
from triage.engine import ReasonerError, ReasonerResult, TriageCase
from triage.noise import Cluster
from triage.retrieval import ScoredStep
from triage.schema import LlmUsage, TriageDecision
from triage.security import fence

PROMPT_VERSION = "triage_v1"
PROMPT_FILE = Path(__file__).parent / "prompts" / f"{PROMPT_VERSION}.md"
ATTEMPTS = 2  # the first call plus one retry
TIMEOUT_MS = 30_000
_SAMPLE_CHARS = 300
_STACK_LINES = 5
_LOG_LINES = 5


class _Models(Protocol):
    def generate_content(
        self, *, model: str, contents: str, config: types.GenerateContentConfig
    ) -> types.GenerateContentResponse: ...


class GeminiClient(Protocol):
    """The part of `google.genai.Client` the reasoner uses; tests pass a fake with the same shape."""

    @property
    def models(self) -> _Models: ...


def decision_schema(cluster_ids: Sequence[str], step_ids: Sequence[str]) -> dict[str, Any]:
    """`TriageDecision`'s JSON schema, with enums of exactly the IDs shown so no other ID can be returned."""
    schema = TriageDecision.model_json_schema()
    properties = schema["properties"]
    selected_step = schema.pop("$defs")["SelectedStep"]
    properties["root_cause_cluster_id"]["enum"] = list(cluster_ids)
    properties["selected_steps"]["items"] = selected_step
    if step_ids:
        selected_step["properties"]["step_id"]["enum"] = list(step_ids)
    else:
        properties["selected_steps"]["maxItems"] = 0
    return schema


def _cluster_view(cluster: Cluster) -> dict[str, Any]:
    """What the model sees of one signal cluster (already redacted by the engine)."""
    return {
        "cluster_id": cluster.cluster_id,
        "service": cluster.service,
        "level": cluster.level,
        "count": cluster.count,
        "first_seen": cluster.first.ts_text,
        "last_seen": cluster.last.ts_text,
        "log_lines": [record.line_start for record in cluster.records[:_LOG_LINES]],
        "template": cluster.template,
        "sample": cluster.first.message[:_SAMPLE_CHARS],
        "stack_trace": cluster.stack[:_STACK_LINES],
    }


def _step_view(item: ScoredStep) -> dict[str, Any]:
    """What the model sees of one candidate runbook step."""
    step = item.step
    return {
        "step_id": step.step_id,
        "runbook": step.runbook,
        "runbook_title": step.title,
        "section": step.section,
        "action": step.action,
        "command": step.command,
        "destructive": step.destructive,
        "retrieval_score": round(item.score, 2),
        "matched_terms": list(item.matched_terms),
    }


def _json_lines(rows: Sequence[dict[str, Any]]) -> str:
    """One compact JSON object per line: escaped, so data cannot break the surrounding structure."""
    return "\n".join(json.dumps(row) for row in rows)


def build_prompt(case: TriageCase) -> str:
    """The user turn: trusted correlation facts, then fenced clusters, steps and operator context."""
    correlation = case.correlation
    facts = {
        "incident_chain_in_log_order": [cluster.cluster_id for cluster in correlation.chain],
        "links": [
            {"source": link.source, "target": link.target, "reasons": list(link.reasons)} for link in correlation.links
        ],
        "unlinked_clusters": [cluster.cluster_id for cluster in correlation.unlinked],
        "earliest_cluster_in_chain": correlation.root.cluster_id if correlation.root else None,
    }
    return "\n\n".join(
        [
            "## Correlation computed by the engine (trusted: IDs and fixed reason strings)",
            json.dumps(facts),
            "## Signal clusters (redacted log data)",
            fence("signal_clusters", _json_lines([_cluster_view(cluster) for cluster in case.signal])),
            "## Candidate runbook steps (runbook text)",
            fence("candidate_steps", _json_lines([_step_view(item) for item in case.candidates])),
            "## Operator context",
            fence("operator_context", case.context.model_dump_json()),
            "Return the decision JSON now.",
        ]
    )


def _usage(model: str, responses: Sequence[types.GenerateContentResponse]) -> LlmUsage:
    """Token use summed over every attempt; thinking tokens are billed as output, so they count as output."""
    prompt_tokens = output_tokens = 0
    for response in responses:
        meta = response.usage_metadata
        if meta is not None:
            prompt_tokens += meta.prompt_token_count or 0
            output_tokens += (meta.candidates_token_count or 0) + (meta.thoughts_token_count or 0)
    return LlmUsage(model=model, prompt_tokens=prompt_tokens, output_tokens=output_tokens)


class GeminiReasoner:
    """An `engine.Reasoner` backed by Gemini structured output; raises `ReasonerError` on any failure."""

    def __init__(self, client: GeminiClient, model: str) -> None:
        self._client = client
        self.model = model
        self.system_prompt = PROMPT_FILE.read_text(encoding="utf-8")

    def config(self, case: TriageCase) -> types.GenerateContentConfig:
        """Request settings: the versioned system prompt and a schema that admits only the IDs shown."""
        return types.GenerateContentConfig(
            system_instruction=self.system_prompt,
            # Gemini 3.6 and later ignore `temperature` (deprecated). It is kept for older models.
            # The report stays reproducible because the model can only pick IDs and grounding
            # copies everything else from the runbooks, not because sampling is deterministic.
            temperature=0,
            seed=0,
            response_mime_type="application/json",
            response_json_schema=decision_schema(
                [cluster.cluster_id for cluster in case.signal], [item.step.step_id for item in case.candidates]
            ),
        )

    def decide(self, case: TriageCase) -> ReasonerResult:
        """Ask Gemini for a decision; validate it, retry once, then raise `ReasonerError`."""
        contents = build_prompt(case)
        config = self.config(case)
        responses: list[types.GenerateContentResponse] = []
        failure = "no attempt made"
        for _ in range(ATTEMPTS):
            try:
                response = self._client.models.generate_content(model=self.model, contents=contents, config=config)
            except errors.APIError as error:
                failure = f"Gemini API error {error.code} {error.status or ''}".strip()
                continue
            except Exception as error:  # network, timeout or SDK fault: report the type only, never the text
                failure = f"Gemini call failed ({type(error).__name__})"
                continue
            responses.append(response)
            try:
                decision = TriageDecision.model_validate_json(response.text or "")
            except ValidationError:
                failure = "Gemini returned an invalid decision"
                continue
            return ReasonerResult(decision, _usage(self.model, responses))
        raise ReasonerError(f"{failure} ({ATTEMPTS} attempts); offline decision used")


def gemini_reasoner(settings: Settings) -> GeminiReasoner | None:
    """The Gemini reasoner when a key is configured; `None` means the engine runs offline."""
    if not settings.gemini_api_key:
        return None
    client = genai.Client(api_key=settings.gemini_api_key, http_options=types.HttpOptions(timeout=TIMEOUT_MS))
    return GeminiReasoner(client, settings.gemini_model)
