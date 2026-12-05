"""Grounding guard: the AI chooses IDs, code copies the runbook text. Nothing else gets through.

1. ID check: a step ID the AI was not shown is rejected (`unknown_step_id`), a repeat is
   rejected (`duplicate_step`), an unknown root cluster falls back to the offline root
   (`unknown_cluster_id`).
2. Verbatim copy: each checklist item's `action` and `command` are copied from the parsed
   runbook step, with a citation (file, section, line range, SHA-256). The AI never writes them.
3. Free-text command guard (defence in depth; the checklist is verbatim by construction): in the
   summary, reasoning trail and every rationale, three kinds of span are replaced with a marker and
   recorded as `ungrounded_command` unless they are a substring of a cited command: any backtick
   span; any command that starts with a known ops tool, by name or path (`_COMMAND_WORD`: kubectl,
   /usr/bin/kubectl, redis-cli, `Terraform Destroy`, `kill -9 1`, `shutdown -r now`, SQL such as
   `DROP TABLE` or `DELETE FROM`, ..., subcommands in any case); and any `-x` / `--flag` token
   together with the word before it. A shared prefix never whitelists a different command.
"""

from __future__ import annotations

import re
from collections.abc import Collection, Sequence
from dataclasses import dataclass

from triage.retrieval import ScoredStep
from triage.schema import ChecklistItem, Citation, Rejection, Retrieval, TriageDecision

REMOVED_MARKER = "[removed: command not in a cited runbook step]"
_BACKTICK = re.compile(r"`([^`\n]+)`")
# Tool names that are not English words match in any case ("Kubectl delete pod"). Names that are
# also prose ("the nginx ingress", "MySQL primary", "the service", "Python worker") match, in any
# case, only in the shape of a command line: a flag, a lowercase subcommand or a script file next.
_ANY_CASE_TOOLS = (
    r"kubectl|kubectx|psql|pg_ctl|pg_ctlcluster|pg_dump|pg_restore|pg_resetwal|mysqladmin|mongosh|redis-cli|"
    r"etcdctl|curl|wget|sudo|systemctl|journalctl|openssl|cmctl|scp|rsync|chmod|chown|pkill|killall|"
    r"mkfs(?:\.\w+)?|iptables|ip6tables|nft|ufw|ansible-playbook|gcloud|gsutil|apachectl|npm|npx|yarn|pip3?|"
    r"crontab|kafka-topics(?:\.sh)?|nodetool"
)
# Subcommands match in any case too ("Terraform Destroy", "Helm Uninstall").
_SHAPED_TOOLS = (
    r"(?i:mysql|mongo|nginx|ansible|ssh|terraform|helm|docker|podman|git|python3?|node)\s+--?[A-Za-z]"
    r"|(?i:(?:docker|podman)\s+(?:run|exec|restart|stop|start|rm|rmi|kill|pull|push|compose|system|volume|prune)\b)"
    r"|(?i:helm\s+(?:install|upgrade|rollback|uninstall|delete|repo|template)\b)"
    r"|(?i:terraform\s+(?:apply|destroy|import|taint|untaint|state)\b)"
    r"|(?i:git\s+(?:push|pull|reset|checkout|revert|commit|clean|rebase|clone|fetch|merge|stash|apply|rm|tag)\b)"
    r"|(?i:service\s+[\w.@-]+\s+(?:start|stop|restart|reload|force-reload|status)\b)"
    r"|(?i:python3?)\s+[\w./-]+\.py\b|(?i:node)\s+[\w./-]+\.[cm]?js\b"
    # Process and host control, in the shape of a command: `kill -9 1`, `shutdown -r now`, `RM -rf /x`.
    r"|(?i:kill\s+(?:-\w+|\d+)\b)|(?i:(?:shutdown|reboot|halt|poweroff)\b(?=\s+(?:-|now\b|\+\d)))"
    r"|(?i:rm\s+(?:-\w|/))|(?i:dd\s+(?:if|of)=)"
    # SQL that changes data or schema.
    r"|(?i:(?:drop|alter)\s+(?:table|database|schema|index|view|user|role|column)\b|truncate\s+table\b"
    r"|delete\s+from\b|update\s+[\w.\"]{1,128}\s+set\b)|TRUNCATE\s+[\w.\"]"
    # Cloud CLIs whose name is also prose ("AWS outage"): a service and a verb next.
    r"|(?i:aws\s+(?:s3|s3api|ec2|iam|rds|ecs|eks|lambda|dynamodb|sqs|sns|ssm|kms|sts|logs|route53|elbv2"
    r"|cloudformation|secretsmanager)\s+(?:rb|rm|mb|cp|mv|sync|ls|[a-z]+-[\w-]+)\b)"
)
_LOWERCASE_TOOLS = r"rm|dd|sh|bash|zsh|eval|nc|aws|az"
# A tool may be called by path: `/usr/bin/kubectl`, `./kubectl`, `~/bin/helm`.
_TOOL_PATH = r"(?:~?/)?(?:[\w.-]{1,64}/){0,16}"
_COMMAND_WORD = re.compile(
    rf"(?<![\w./-]){_TOOL_PATH}"
    rf"(?:(?i:{_ANY_CASE_TOOLS})\b(?=\s+\S)|{_SHAPED_TOOLS}|(?:{_LOWERCASE_TOOLS})\b(?=\s+\S))"
)
# Words that end a command and start prose ("restart it once approved", "... and then ...").
_PROSE_CONNECTORS = frozenset(
    {"to", "and", "then", "once", "after", "before", "if", "when", "until", "so", "for", "on", "in", "with"}
    | {"again", "first", "now", "immediately", "as", "which", "that", "or", "but", "because", "since", "while"}
    | {"unless"}
)
_COMMAND_SEPARATORS = frozenset({"|", "||", "&&", ";"})
_FLAG = re.compile(r"(?<![\w./-])--?[A-Za-z][\w-]*(?:=[^\s`]*)?")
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


def _cited_prefix(tokens: Sequence[str], allowed: Sequence[list[str]]) -> tuple[int, bool]:
    """The longest prefix of `tokens` found contiguously in an allowed command, and whether it ends where
    that command (or one stage of its pipeline) ends."""
    best, complete = 0, False
    for command in allowed:
        for start in range(len(command)):
            length = 0
            while length < len(tokens) and start + length < len(command) and command[start + length] == tokens[length]:
                length += 1
            stop = start + length
            ends = length > 0 and (stop == len(command) or command[stop] in _COMMAND_SEPARATORS)
            if length > best or (length == best and ends and not complete):
                best, complete = length, ends
    return best, complete


def _ends_before_prose(tokens: Sequence[str], cited: int, complete: bool) -> bool:
    """True when the cited prefix is followed by prose, not by more arguments of a different command.

    A shared prefix never whitelists a different command: `kubectl rollout undo` does not pass because
    `kubectl rollout restart` is cited. Prose may follow a whole cited command ("... -n shop to release
    connections"), or any cited part when the next word is a connector ("... restart once approved").
    """
    if cited < 2 or not _PROSE_WORD.fullmatch(tokens[cited]):
        return False
    return complete or tokens[cited].lower() in _PROSE_CONNECTORS


def _guard(text: str, allowed: Sequence[list[str]], removed: list[str]) -> str:
    """Replace every command-like span in `text` that is not part of a cited command."""

    def check_backtick(match: re.Match[str]) -> str:
        tokens = _norm(match.group(1).split())
        if tokens and _cited_prefix(tokens, allowed)[0] == len(tokens):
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
        cited, complete = _cited_prefix(tokens, allowed)
        if cited == len(tokens):
            output.append(text[position:end])
            position = end
        elif _ends_before_prose(tokens, cited, complete):
            stop = spans[cited - 1].end()
            output.append(text[position:stop])
            position = stop
        else:
            output.append(text[position : match.start()] + REMOVED_MARKER)
            removed.append(text[match.start() : end].strip())
            position = end
    output.append(text[position:])
    return _guard_flags("".join(output), allowed, removed)


def _guard_flags(text: str, allowed: Sequence[list[str]], removed: list[str]) -> str:
    """Remove each `-x` / `--flag` that no cited command contains, with the word before it and the rest of the clause.

    This catches commands of tools no list names (`frobnicate --purge-all`).
    """
    allowed_tokens = {token for command in allowed for token in command}
    output: list[str] = []
    position = 0
    while match := _FLAG.search(text, position):
        if match.group(0).strip(_TRIM) in allowed_tokens:
            output.append(text[position : match.end()])
            position = match.end()
            continue
        before = text[position : match.start()]
        head = before.rstrip()
        start = match.start()
        if head and len(head) < len(before) and not head.endswith(REMOVED_MARKER):
            start = position + max(head.rfind(" "), head.rfind("\n"), head.rfind("\t")) + 1  # the word before
        end_match = _SPAN_END.search(text, match.end())
        end = end_match.start() if end_match else len(text)
        output.append(text[position:start] + REMOVED_MARKER)
        removed.append(text[start:end].strip())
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
