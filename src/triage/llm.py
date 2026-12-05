"""Gemini reasoner: structured prompting in which the model may only answer with IDs.

1. The system prompt is a versioned file: `prompts/triage_v1.md`.
2. The user turn carries only redacted signal clusters, the candidate runbook steps (quarantined
   steps are never candidates) and the operator context. Each is fenced as untrusted data with
   `security.fence`. The correlation the engine computed goes in as trusted facts: cluster IDs and
   fixed reason strings only.
3. The response schema is `TriageDecision`'s JSON schema with `enum` lists that hold exactly the
   cluster IDs and step IDs shown, so the model cannot name anything else. `grounding.ground`
   still checks every ID afterwards (defence in depth).
4. The reply is validated with `TriageDecision.model_validate_json`; an invalid reply is retried
   once. A `503 UNAVAILABLE` (the service is briefly overloaded; it answers in about 2 s) is
   retried once after `UNAVAILABLE_BACKOFF_S`, only if at least `RETRY_MIN_BUDGET_S` of the
   `GEMINI_TIMEOUT_S` budget is left, and the retry may use only what is left. A timeout, a `429`
   or any other error is not retried (it would double the wait or burn quota). Either way
   `ReasonerError` carries a safe message (no key, no raw model text) and the engine falls back
   to the offline decision.
5. Thinking runs at `THINKING_LEVEL` (LOW): the model only picks IDs, so the deeper levels add
   latency without changing the decision.
"""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Callable, Sequence
from http import HTTPStatus
from pathlib import Path
from typing import Any, Protocol

from google import genai
from google.genai import errors, types
from pydantic import ValidationError

from triage.config import DEFAULT_GEMINI_TIMEOUT_S, Settings
from triage.engine import ReasonerError, ReasonerResult, TriageCase
from triage.noise import Cluster
from triage.retrieval import ScoredStep
from triage.schema import LlmUsage, TriageDecision
from triage.security import fence

PROMPT_VERSION = "triage_v1"
PROMPT_FILE = Path(__file__).parent / "prompts" / f"{PROMPT_VERSION}.md"
ATTEMPTS = 2  # the first call plus one retry, used only when the reply is not a valid decision
# Lowest level gemini-3.8-flash accepts (low, medium, high; MINIMAL returns an error). Its default
# is MEDIUM. Source: https://ai.google.dev/gemini-api/docs/whats-new-gemini-3.8 (checked 5 Dec 2026).
THINKING_LEVEL = types.ThinkingLevel.LOW
UNAVAILABLE_BACKOFF_S = 2.0  # wait before retrying a 503 UNAVAILABLE once
RETRY_MIN_BUDGET_S = 10.0  # retry a 503 only if this much of the timeout budget is left after the backoff
MAX_CONCURRENT_CALLS = 4  # Gemini calls in flight per process; a fifth triage falls back offline at once
_CALL_SLOTS = threading.BoundedSemaphore(MAX_CONCURRENT_CALLS)
BUSY_REASON = f"Gemini busy ({MAX_CONCURRENT_CALLS} calls already in flight); offline decision used"
_SAMPLE_CHARS = 300
_STACK_LINES = 5
_LOG_LINES = 5


class _Models(Protocol):
    """The `models` service of `google.genai.Client`, reduced to the one call the reasoner makes."""

    def generate_content(
        self, *, model: str, contents: str, config: types.GenerateContentConfig
    ) -> types.GenerateContentResponse:
        """Send one request and return the model's response."""
        ...


class GeminiClient(Protocol):
    """The part of `google.genai.Client` the reasoner uses; tests pass a fake with the same shape."""

    @property
    def models(self) -> _Models:
        """The models service, whose `generate_content` makes one request."""
        ...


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
        "earliest_cluster_in_chain": correlation.earliest.cluster_id if correlation.earliest else None,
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

    def __init__(
        self,
        client: GeminiClient,
        model: str,
        timeout_s: float = DEFAULT_GEMINI_TIMEOUT_S,
        *,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
        slots: threading.BoundedSemaphore = _CALL_SLOTS,
    ) -> None:
        self._client = client
        self._slots = slots
        self._clock = clock
        self._sleep = sleep
        self.model = model
        self.timeout_s = timeout_s
        self.system_prompt = PROMPT_FILE.read_text(encoding="utf-8")

    def config(self, case: TriageCase) -> types.GenerateContentConfig:
        """Request settings: the versioned system prompt and a schema that admits only the IDs shown."""
        return types.GenerateContentConfig(
            system_instruction=self.system_prompt,
            # No `temperature` or `seed`: Gemini 3.6 and later ignore them (deprecated). The report stays
            # reproducible because the model can only pick IDs and grounding copies everything else
            # from the runbooks, not because sampling is deterministic.
            thinking_config=types.ThinkingConfig(thinking_level=THINKING_LEVEL),
            response_mime_type="application/json",
            response_json_schema=decision_schema(
                [cluster.cluster_id for cluster in case.signal], [item.step.step_id for item in case.candidates]
            ),
        )

    def decide(self, case: TriageCase) -> ReasonerResult:
        """Ask Gemini for a decision; retry once if it is invalid, else raise `ReasonerError`.

        At most `MAX_CONCURRENT_CALLS` decisions run at once per process. A request that finds every
        slot taken does not queue behind calls that may take 90 s: it falls back offline at once.
        """
        if not self._slots.acquire(blocking=False):
            raise ReasonerError(BUSY_REASON)
        try:
            return self._decide(case)
        finally:
            self._slots.release()

    def _decide(self, case: TriageCase) -> ReasonerResult:
        """One decision: up to `ATTEMPTS` calls, the second only when the first reply is invalid."""
        contents = build_prompt(case)
        config = self.config(case)
        responses: list[types.GenerateContentResponse] = []
        for _ in range(ATTEMPTS):
            responses.append(self._call(contents, config))
            try:
                decision = TriageDecision.model_validate_json(responses[-1].text or "")
            except ValidationError:
                continue
            return ReasonerResult(decision, _usage(self.model, responses))
        raise ReasonerError(f"Gemini returned an invalid decision ({ATTEMPTS} attempts); offline decision used")

    def _call(self, contents: str, config: types.GenerateContentConfig) -> types.GenerateContentResponse:
        """One request, within the `timeout_s` budget. Only a 503 UNAVAILABLE is retried, once, if the budget allows."""
        deadline = self._clock() + self.timeout_s
        outcome = self._send(contents, config)
        left_s = deadline - self._clock() - UNAVAILABLE_BACKOFF_S
        retried = _is_unavailable(outcome) and left_s >= RETRY_MIN_BUDGET_S
        if retried:
            self._sleep(UNAVAILABLE_BACKOFF_S)
            budget = config.model_copy(update={"http_options": types.HttpOptions(timeout=round(left_s * 1000))})
            outcome = self._send(contents, budget)
        if isinstance(outcome, Exception):
            raise ReasonerError(f"{_failure(outcome)}{' (retried once)' if retried else ''}; offline decision used")
        return outcome

    def _send(self, contents: str, config: types.GenerateContentConfig) -> types.GenerateContentResponse | Exception:
        """Send one request; return the error instead of raising it, so `_call` can decide on a retry."""
        try:
            return self._client.models.generate_content(model=self.model, contents=contents, config=config)
        except Exception as error:  # network, timeout, API or SDK fault: `_call` reports the type or code only
            return error


def _is_unavailable(outcome: object) -> bool:
    """True for a `503 UNAVAILABLE` from the API, the one failure worth a retry."""
    return isinstance(outcome, errors.APIError) and outcome.code == HTTPStatus.SERVICE_UNAVAILABLE


def _failure(error: Exception) -> str:
    """A safe description of a failed call: the API's code and status, or only the exception type, never its text."""
    if isinstance(error, errors.APIError):
        return f"Gemini API error {error.code} {error.status or ''}".strip()
    return f"Gemini call failed ({type(error).__name__})"


def gemini_reasoner(settings: Settings) -> GeminiReasoner | None:
    """The Gemini reasoner when a key is configured; `None` means the engine runs offline."""
    if not settings.gemini_api_key:
        return None
    timeout_ms = round(settings.gemini_timeout_s * 1000)
    client = genai.Client(api_key=settings.gemini_api_key, http_options=types.HttpOptions(timeout=timeout_ms))
    return GeminiReasoner(client, settings.gemini_model, settings.gemini_timeout_s)
