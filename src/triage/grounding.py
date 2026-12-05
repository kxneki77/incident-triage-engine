"""Grounding guard: the AI chooses IDs, code copies the runbook text. Nothing else gets through.

1. ID check: a step ID the AI was not shown is rejected (`unknown_step_id`), a repeat is
   rejected (`duplicate_step`), an unknown root cluster falls back to the offline root
   (`unknown_cluster_id`).
2. Verbatim copy: each checklist item's `action` and `command` are copied from the parsed
   runbook step, with a citation (file, section, line range, SHA-256). The AI never writes them.
3. Free-text command guard: in the summary, reasoning trail and every rationale, any backtick
   span or shell-like command that is not part of a cited command is replaced with a marker
   and recorded as `ungrounded_command`.
"""

from __future__ import annotations

import re
from collections.abc import Collection, Sequence
from dataclasses import dataclass

from triage.retrieval import ScoredStep
from triage.schema import ChecklistItem, Citation, Rejection, Retrieval, TriageDecision

REMOVED_MARKER = "[removed: command not in a cited runbook step]"
_BACKTICK = re.compile(r"`([^`\n]+)`")
_COMMAND_WORD = re.compile(
    r"(?<![\w./-])(?:kubectl|psql|mysql|curl|wget|rm|sudo|systemctl|docker|helm|openssl|cmctl|ssh|scp|"
    r"chmod|chown|pkill|killall|dd|mkfs|iptables|terraform|gcloud|aws|bash|sh|eval|nc)\b(?=\s+\S)"
)
_SPAN_END = re.compile(r"\n|;|&&|\|\||`|\.(?:\s|$)")
_TOKEN = re.compile(r"\S+")
_PROSE_WORD = re.compile(r"[A-Za-z][a-z]*")
_TRIM = "\"'`(),;."


@dataclass(frozen=True)
class GroundedOutput:
    """The decision after grounding: a verified root, cleaned text and a cited checklist."""

    root_cluster_id: str
    summary: str
    reasoning_trail: list[str]
    checklist: list[ChecklistItem]
    rejected: list[Rejection]


def _norm(tokens: Sequence[str]) -> list[str]:
    """Strip quotes and punctuation around each token so prose quoting does not break a match."""
    return [cleaned for token in tokens if (cleaned := token.strip(_TRIM))]


def _cited_prefix(tokens: Sequence[str], allowed: Sequence[list[str]]) -> int:
    """Length of the longest prefix of `tokens` that appears contiguously in an allowed command."""
    best = 0
    for command in allowed:
        for start in range(len(command)):
            length = 0
            while length < len(tokens) and start + length < len(command) and command[start + length] == tokens[length]:
                length += 1
            best = max(best, length)
    return best


def _guard(text: str, allowed: Sequence[list[str]], removed: list[str]) -> str:
    """Replace every command-like span in `text` that is not part of a cited command."""

    def check_backtick(match: re.Match[str]) -> str:
        tokens = _norm(match.group(1).split())
        if tokens and _cited_prefix(tokens, allowed) == len(tokens):
            return match.group(0)
        removed.append(match.group(1).strip())
        return REMOVED_MARKER

    text = _BACKTICK.sub(check_backtick, text)
    output: list[str] = []
    position = 0
    while match := _COMMAND_WORD.search(text, position):
        end_match = _SPAN_END.search(text, match.start())
        end = end_match.start() if end_match else len(text)
        spans = list(_TOKEN.finditer(text, match.start(), end))
        tokens = [span.group(0).strip(_TRIM) for span in spans]
        cited = _cited_prefix(tokens, allowed)
        if cited == len(tokens):
            output.append(text[position:end])
            position = end
        elif cited >= 2 and _PROSE_WORD.fullmatch(tokens[cited]):
            stop = spans[cited - 1].end()
            output.append(text[position:stop])
            position = stop
        else:
            output.append(text[position : match.start()] + REMOVED_MARKER)
            removed.append(text[match.start() : end].strip())
            position = end
    output.append(text[position:])
    return "".join(output)


def guard_free_text(text: str, allowed_commands: Sequence[str]) -> tuple[str, list[str]]:
    """Return `text` with ungrounded commands replaced by a marker, and the spans removed."""
    allowed = [_norm(command.split()) for command in allowed_commands]
    removed: list[str] = []
    return _guard(text, allowed, removed), removed


def to_checklist_item(scored: ScoredStep, rationale: str) -> ChecklistItem:
    """Build a checklist item whose action and command are copied verbatim from the runbook step."""
    step = scored.step
    return ChecklistItem(
        order=0,
        step_id=step.step_id,
        action=step.action,
        command=step.command,
        citation=Citation(
            file=step.file,
            section=step.section,
            line_start=step.line_start,
            line_end=step.line_end,
            sha256=step.sha256,
        ),
        destructive=step.destructive,
        requires_approval=False,
        rationale=rationale,
        retrieval=Retrieval(score=scored.score, matched_terms=list(scored.matched_terms)),
    )


def ground(
    decision: TriageDecision,
    candidates: Sequence[ScoredStep],
    cluster_ids: Collection[str],
    fallback_root_id: str,
) -> GroundedOutput:
    """Check every ID against what was shown, copy steps verbatim and strip ungrounded commands."""
    rejected: list[Rejection] = []
    root = decision.root_cause_cluster_id
    if root not in cluster_ids:
        rejected.append(
            Rejection(kind="unknown_cluster_id", value=root[:120], reason="not a cluster shown; offline root kept")
        )
        root = fallback_root_id

    shown = {item.step.step_id: item for item in candidates}
    chosen: list[tuple[ScoredStep, str]] = []
    seen: set[str] = set()
    for selected in decision.selected_steps:
        if selected.step_id not in shown:
            rejected.append(
                Rejection(kind="unknown_step_id", value=selected.step_id[:120], reason="not a candidate step shown")
            )
        elif selected.step_id in seen:
            rejected.append(Rejection(kind="duplicate_step", value=selected.step_id, reason="step already selected"))
        else:
            seen.add(selected.step_id)
            chosen.append((shown[selected.step_id], selected.reason))

    allowed = [_norm(item.step.command.split()) for item, _ in chosen if item.step.command]
    removed: list[str] = []
    summary = _guard(decision.summary, allowed, removed)
    trail = [_guard(line, allowed, removed) for line in decision.reasoning_trail]
    checklist = [to_checklist_item(item, _guard(reason, allowed, removed)) for item, reason in chosen]
    rejected.extend(
        Rejection(kind="ungrounded_command", value=span[:200], reason="command not in a cited runbook step")
        for span in removed
    )
    return GroundedOutput(root, summary, trail, checklist, rejected)
