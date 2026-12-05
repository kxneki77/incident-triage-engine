"""Evaluation harness: triage every sample incident, plus one with no matching runbook, and score each report.

    uv run python -m eval.run_eval                         # offline, and Gemini too when a key is set
    uv run python -m eval.run_eval --offline               # offline only (CI)
    uv run python -m eval.run_eval --offline --out eval/results.md   # rewrite the offline sections only
    uv run python -m eval.run_eval --gemini-timeout-s 120 --out eval/results.md --reports DIR   # live run

`eval/results.md` has an offline section, rewritten by every `--out` run and checked against a fresh
run by `tests/test_eval.py`, and a Gemini section that only a live run rewrites: an offline-only run
keeps the recorded Gemini section as it is, with its own date and commit.

Measured per case and mode:
- root cause: the root cluster's text holds one of the scenario's `expected_root_terms`
- runbook: every cited step comes from `expected_runbook`; the no-runbook case must escalate and cite nothing
- citations: each action and command sits verbatim at the cited lines of the cited file, and the
  file's SHA-256 matches the citation
- schema: the report JSON round-trips through the strict `IncidentReport` model unchanged, and the
  committed `schema/incident_report.v1.json` matches the models
- noise removed, planted stack traces kept whole, latency and Gemini tokens

Exit code 1 when a hard guarantee (schema or citations) fails in any mode. Root-cause accuracy is
measured here and held at 5/5 offline by `tests/test_eval.py`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import time
from collections.abc import Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path

from samples.generate import SCENARIOS, STRESS_LINES, generate
from triage.config import REPO_ROOT, Settings, load_settings
from triage.engine import Reasoner, triage
from triage.llm import THINKING_LEVEL, GeminiReasoner, gemini_reasoner
from triage.runbooks import load_index
from triage.schema import ChecklistItem, IncidentReport, export_json_schema

RUNBOOK_DIR = REPO_ROOT / "runbooks"
SAMPLES_DIR = REPO_ROOT / "samples"
SCHEMA_FILE = REPO_ROOT / "schema" / "incident_report.v1.json"
RESULTS_FILE = REPO_ROOT / "eval" / "results.md"
NO_RUNBOOK_CASE = "disk-full-no-runbook"
OFFLINE_HEADING = "## Offline (rewritten by every run, checked by the tests)"
STRESS_HEADING = "## 10,000-line logs (offline)"
GEMINI_HEADING = "## Gemini (recorded live run)"
NO_GEMINI_RUN = f"{GEMINI_HEADING}\n\nNo live run is recorded in this file.\n"
# A storage incident that none of the five runbooks covers: the engine must escalate, not invent a fix.
DISK_FULL_LOG = """\
2026-12-05T02:00:00.000Z INFO  [storage-node] compaction finished in 120ms
2026-12-05T02:00:00.400Z INFO  [api-gateway] GET /api/catalog/12 200 14ms
2026-12-05T02:00:01.000Z ERROR [storage-node] write failed: No space left on device /var/lib/data/segment-0001
2026-12-05T02:00:02.100Z INFO  [kubelet] Liveness probe succeeded for pod storage-node-0
2026-12-05T02:00:05.000Z ERROR [storage-node] write failed: No space left on device /var/lib/data/segment-0002
2026-12-05T02:00:06.300Z INFO  [api-gateway] GET /api/cart/7 200 9ms
2026-12-05T02:00:07.000Z INFO  [storage-node] health check ok
"""


@dataclass(frozen=True)
class EvalCase:
    """One log to triage and what a correct report must contain."""

    name: str
    log_text: str
    expected_root_terms: tuple[str, ...]
    expected_runbook: str | None  # None: no runbook applies, so the report must escalate
    stacks: tuple[tuple[str, ...], ...]  # stack traces planted in the log


@dataclass(frozen=True)
class CaseResult:
    """The scores of one case in one mode."""

    case: str
    mode: str
    status: str
    root_ok: bool
    runbook_ok: bool
    citations_ok: int
    citations: int
    schema_ok: bool
    noise_removed_pct: float
    stacks_kept: int
    stacks: int
    latency_ms: float
    tokens: tuple[int, int] | None

    @property
    def guarantees_hold(self) -> bool:
        """The hard guarantees: a valid schema and every citation verbatim."""
        return self.schema_ok and self.citations_ok == self.citations


_PLAIN_LINE = re.compile(r"^(?P<ts>\S+)\s+(?P<level>[A-Z]+)\s+\[(?P<service>[^\]]+)\]\s+(?P<msg>.*)$")


def strip_stack_traces(log_text: str) -> str:
    """Only the lines that start a record (a timestamp or a JSON object): every stack trace removed."""
    return "".join(line for line in log_text.splitlines(keepends=True) if line[:1].isdigit() or line[:1] == "{")


def _logfmt_value(value: object) -> str:
    text = str(value)
    if text and not any(char in text for char in ' "=\\'):
        return text
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def to_logfmt(log_text: str) -> str:
    """The same records as logfmt (`ts=... level=... service=... msg="..."`); stack-trace lines are dropped."""
    lines = []
    for line in strip_stack_traces(log_text).splitlines():
        if line.startswith("{"):
            fields: dict[str, object] = json.loads(line)
        elif match := _PLAIN_LINE.match(line):
            fields = {**match.groupdict(), "level": match["level"].lower()}
        else:
            continue
        lines.append(" ".join(f"{key}={_logfmt_value(value)}" for key, value in fields.items()))
    return "\n".join(lines) + "\n"


def cases() -> list[EvalCase]:
    """The four committed sample incidents, two robustness variants of one, then the log no runbook covers.

    The variants are built deterministically from `samples/db-pool-exhaustion.log`: its stack traces
    stripped, and its records rewritten as logfmt. Without a stack trace the offline root must still
    move past the gateway 504 that is logged first, to the pool error it names.
    """
    samples = [
        EvalCase(
            name=scenario.name,
            log_text=(SAMPLES_DIR / f"{scenario.name}.log").read_text(encoding="utf-8"),
            expected_root_terms=scenario.expected_root_terms,
            expected_runbook=scenario.expected_runbook,
            stacks=tuple(event.stack for event in scenario.events if event.stack),
        )
        for scenario in SCENARIOS
    ]
    db_pool = next(case for case in samples if case.name == "db-pool-exhaustion")
    variants = [
        replace(db_pool, name=f"{db_pool.name}-{suffix}", log_text=transform(db_pool.log_text), stacks=())
        for suffix, transform in (("no-stack-traces", strip_stack_traces), ("logfmt", to_logfmt))
    ]
    return [*samples, *variants, EvalCase(NO_RUNBOOK_CASE, DISK_FULL_LOG, ("No space left on device",), None, ())]


def root_text(report: IncidentReport) -> str:
    """The root cluster's template, sample line and stack trace, or '' without a root."""
    if report.root_cause is None:
        return ""
    root_id = report.root_cause.cluster_id
    root = next(cluster for cluster in report.signal_clusters if cluster.cluster_id == root_id)
    return "\n".join([root.template, root.sample, *root.stack_trace])


def citation_is_verbatim(item: ChecklistItem, root: Path = REPO_ROOT) -> bool:
    """True when the cited file's hash matches and the action and command sit at the cited lines."""
    path = root / item.citation.file
    if not path.is_file():
        return False
    raw = path.read_bytes()
    lines = raw.decode("utf-8").splitlines()[item.citation.line_start - 1 : item.citation.line_end]
    prose = " ".join(line.strip() for line in lines)
    command_lines = item.command.splitlines() if item.command else []
    return (
        hashlib.sha256(raw).hexdigest() == item.citation.sha256
        and item.action in prose
        and all(any(part in line for line in lines) for part in command_lines)
    )


def schema_is_committed() -> bool:
    """True when the committed JSON Schema file equals the one the models generate."""
    committed = json.loads(SCHEMA_FILE.read_text(encoding="utf-8"))
    return bool(committed == json.loads(export_json_schema()))


def runbook_matches(case: EvalCase, report: IncidentReport) -> bool:
    """True when the checklist cites exactly the expected runbook, or nothing when the case expects escalation."""
    runbooks = {item.step_id.split("#")[0] for item in report.remediation_checklist}
    if case.expected_runbook is None:
        return report.incident.status == "escalate" and not runbooks
    return report.incident.status == "action_required" and runbooks == {case.expected_runbook}


def count_stacks_kept(case: EvalCase, report: IncidentReport) -> int:
    """How many of the case's stack traces appear whole in the report's signal clusters."""
    kept_stacks = [[line.strip() for line in cluster.stack_trace] for cluster in report.signal_clusters]
    return sum([line.strip() for line in stack] in kept_stacks for stack in case.stacks)


def score(case: EvalCase, mode: str, report: IncidentReport, latency_ms: float, schema_file_ok: bool) -> CaseResult:
    """Score one report against its case."""
    text = root_text(report)
    usage = report.llm_usage
    return CaseResult(
        case=case.name,
        mode=mode if report.mode == "llm" or mode == "offline" else f"{mode} (fell back to offline)",
        status=report.incident.status,
        root_ok=any(term in text for term in case.expected_root_terms),
        runbook_ok=runbook_matches(case, report),
        citations_ok=sum(citation_is_verbatim(item) for item in report.remediation_checklist),
        citations=len(report.remediation_checklist),
        schema_ok=schema_file_ok and IncidentReport.model_validate_json(report.model_dump_json()) == report,
        noise_removed_pct=round(report.noise_stats.noise_ratio * 100, 1),
        stacks_kept=count_stacks_kept(case, report),
        stacks=len(case.stacks),
        latency_ms=latency_ms,
        tokens=(usage.prompt_tokens, usage.output_tokens) if usage else None,
    )


def evaluate(
    case: EvalCase, mode: str, reasoner: Reasoner | None, schema_file_ok: bool = True, reports: Path | None = None
) -> CaseResult:
    """Triage one case with the given reasoner (None: offline), score it, and keep the report if asked."""
    started = time.perf_counter()
    report = triage(case.log_text, RUNBOOK_DIR, reasoner=reasoner)
    latency_ms = (time.perf_counter() - started) * 1000
    if reports is not None:
        reports.mkdir(parents=True, exist_ok=True)
        (reports / f"{case.name}.{mode}.json").write_text(report.model_dump_json(indent=2) + "\n", encoding="utf-8")
    return score(case, mode, report, latency_ms, schema_file_ok)


def build_reasoner(settings: Settings, timeout_s: float | None) -> GeminiReasoner | None:
    """The app's Gemini reasoner; `timeout_s` overrides the configured HTTP deadline per attempt."""
    return gemini_reasoner(settings if timeout_s is None else replace(settings, gemini_timeout_s=timeout_s))


def stress_latency() -> list[tuple[str, float, float]]:
    """Offline latency on the 10,000-line version of each scenario: (name, ms, noise removed %)."""
    rows = []
    for scenario in SCENARIOS:
        text = generate(scenario, total_lines=STRESS_LINES)
        started = time.perf_counter()
        report = triage(text, RUNBOOK_DIR)
        rows.append((scenario.name, (time.perf_counter() - started) * 1000, report.noise_stats.noise_ratio * 100))
    return rows


def _mark(ok: bool) -> str:
    return "yes" if ok else "**no**"


def _fraction(done: int, total: int) -> str:
    return f"{done}/{total}" if total else "n/a"


def results_table(results: Sequence[CaseResult]) -> str:
    """The results as a markdown table."""
    header = (
        "| Case | Mode | Status | Root cause | Runbook | Citations verbatim | Schema valid "
        "| Noise removed | Stack traces kept | Latency | Tokens in / out |\n"
        "|---|---|---|---|---|---|---|---|---|---|---|\n"
    )
    rows = [
        f"| {r.case} | {r.mode} | {r.status} | {_mark(r.root_ok)} | {_mark(r.runbook_ok)} "
        f"| {_fraction(r.citations_ok, r.citations)} | {_mark(r.schema_ok)} | {r.noise_removed_pct:.1f}% "
        f"| {_fraction(r.stacks_kept, r.stacks)} | {r.latency_ms:,.0f} ms "
        f"| {f'{r.tokens[0]:,} / {r.tokens[1]:,}' if r.tokens else '-'} |"
        for r in results
    ]
    return header + "\n".join(rows) + "\n"


def summary(results: Sequence[CaseResult]) -> str:
    """One line per mode: accuracy and guarantee counts."""
    lines = []
    for mode in dict.fromkeys(result.mode.split(" ")[0] for result in results):
        group = [result for result in results if result.mode.startswith(mode)]
        lines.append(
            f"- **{mode}**: root cause {sum(r.root_ok for r in group)}/{len(group)}, "
            f"runbook {sum(r.runbook_ok for r in group)}/{len(group)}, "
            f"citations verbatim {sum(r.citations_ok for r in group)}/{sum(r.citations for r in group)}, "
            f"schema valid {sum(r.schema_ok for r in group)}/{len(group)}" + _fallback_note(group)
        )
    return "\n".join(lines) + "\n"


def _fallback_note(group: Sequence[CaseResult]) -> str:
    """How many cases of a Gemini group were decided offline, so the counts above are not read as Gemini's."""
    fell_back = sum(result.mode.endswith("(fell back to offline)") for result in group)
    return f" ({fell_back} of {len(group)} fell back to the offline decision)" if fell_back else ""


def git_commit(root: Path = REPO_ROOT) -> str:
    """The checked-out commit (short hash), with `-dirty` when the working tree has changes.

    The hash is read from `.git` without git; only the dirty check runs `git status`, and when git
    cannot run, the hash is given alone.
    """
    commit = _head_commit(root)
    return f"{commit}-dirty" if commit != "unknown" and _tree_is_dirty(root) else commit


def _tree_is_dirty(root: Path) -> bool:
    """True when `git status --porcelain` lists any change, untracked files included."""
    git = shutil.which("git")
    if git is None:
        return False
    try:
        status = subprocess.run(  # noqa: S603 - fixed arguments, no shell
            [git, "status", "--porcelain"], cwd=root, capture_output=True, text=True, timeout=30, check=True
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return bool(status.stdout.strip())


def _head_commit(root: Path) -> str:
    """The checked-out commit (short hash), read from `.git` without running a subprocess."""
    git = root / ".git"
    try:
        head = (git / "HEAD").read_text(encoding="utf-8").strip()
        if not head.startswith("ref: "):
            return head[:7]
        ref = head.removeprefix("ref: ")
        if (git / ref).is_file():
            return (git / ref).read_text(encoding="utf-8").strip()[:7]
        packed = (git / "packed-refs").read_text(encoding="utf-8").splitlines()
        return next(line.split()[0][:7] for line in packed if line.endswith(f" {ref}"))
    except (OSError, StopIteration):
        return "unknown"


def gemini_section(results: Sequence[CaseResult], model: str, timeout_s: float) -> str:
    """The Gemini section of `eval/results.md`, written only by a live run."""
    return (
        f"{GEMINI_HEADING}\n\n"
        f"Recorded on {datetime.now(UTC):%Y-%m-%d %H:%M} UTC at commit `{git_commit()}`, model `{model}` at "
        f"thinking level {THINKING_LEVEL.name}, HTTP timeout {timeout_s:g} s per attempt. An offline-only run "
        "keeps this section as it is; only a live run replaces it.\n\n"
        f"{results_table(results)}\n"
        f"{summary(results)}"
    )


def recorded_gemini_section(path: Path) -> str:
    """The Gemini section of an existing results file, kept unchanged by an offline-only run."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return NO_GEMINI_RUN
    if GEMINI_HEADING not in text:
        return NO_GEMINI_RUN
    section = text[text.index(GEMINI_HEADING) :]
    following = section.find("\n## ", len(GEMINI_HEADING))
    return (section if following == -1 else section[: following + 1]).rstrip() + "\n"


def results_markdown(offline: Sequence[CaseResult], stress: Sequence[tuple[str, float, float]], gemini: str) -> str:
    """The committed `eval/results.md`: the offline sections, then the given Gemini section."""
    stress_rows = "\n".join(f"| {name} | {ms:,.0f} ms | {noise:.1f}% |" for name, ms, noise in stress)
    return (
        "# Evaluation results\n\n"
        "Written by `eval/run_eval.py`. Do not edit by hand.\n\n"
        "- `uv run python -m eval.run_eval --offline --out eval/results.md` rewrites the offline sections and "
        "keeps the recorded Gemini section.\n"
        "- A live run with a key (`uv run python -m eval.run_eval --gemini-timeout-s 120 --out eval/results.md`) "
        "replaces the Gemini section too.\n"
        "- Cases: the 4 committed sample incidents (`samples/*.log`, 250 lines each), two robustness variants of "
        "db-pool-exhaustion built from its sample (stack traces stripped; rewritten as logfmt) and one log no "
        "runbook covers\n"
        "- Latency: wall time of `engine.triage` on one machine, runbook index already cached; "
        "Gemini latency includes the network call\n\n"
        f"{OFFLINE_HEADING}\n\n"
        f"- Date (UTC): {datetime.now(UTC):%Y-%m-%d %H:%M}\n"
        f"- Commit: `{git_commit()}`\n\n"
        f"{results_table(offline)}\n"
        f"{summary(offline)}\n"
        f"{STRESS_HEADING}\n\n"
        "| Scenario | Latency | Noise removed |\n|---|---|---|\n"
        f"{stress_rows}\n\n"
        f"{gemini}"
    )


def main(argv: Sequence[str] | None = None) -> int:
    """Run the evaluation, print the table, optionally write the results file; 1 if a guarantee fails."""
    parser = argparse.ArgumentParser(prog="run_eval", description="Score the triage engine on every case.")
    parser.add_argument("--offline", action="store_true", help="skip Gemini even when a key is configured")
    parser.add_argument("--out", type=Path, help="write the results markdown to this file")
    parser.add_argument("--reports", type=Path, help="also save every report as <case>.<mode>.json in this folder")
    parser.add_argument(
        "--gemini-timeout-s", type=float, help="Gemini HTTP deadline per attempt (default: GEMINI_TIMEOUT_S or 90 s)"
    )
    args = parser.parse_args(argv)
    settings = load_settings()
    reasoner = None if args.offline else build_reasoner(settings, args.gemini_timeout_s)
    load_index(RUNBOOK_DIR)  # parse the runbooks once, so the first case is not charged for it
    schema_file_ok = schema_is_committed()
    offline = [evaluate(case, "offline", None, schema_file_ok, args.reports) for case in cases()]
    gemini = []
    if reasoner is not None:
        gemini = [evaluate(case, "gemini", reasoner, schema_file_ok, args.reports) for case in cases()]
    results = [*offline, *gemini]
    print(results_table(results))
    print(summary(results))
    if args.out:
        timeout_s = args.gemini_timeout_s or settings.gemini_timeout_s
        section = (
            gemini_section(gemini, settings.gemini_model, timeout_s) if gemini else recorded_gemini_section(args.out)
        )
        args.out.write_text(results_markdown(offline, stress_latency(), section), encoding="utf-8")
        print(f"wrote {args.out}")
    return 0 if all(result.guarantees_hold for result in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
