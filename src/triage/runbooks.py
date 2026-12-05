"""Parse the runbook repository into citable remediation steps: the RAG corpus.

Each numbered list item under a heading becomes one `RunbookStep` with the exact line range
it occupies, its fenced command copied verbatim, the SHA-256 of the whole file and a
destructive flag. Every runbook line is scanned for prompt injection: a step that contains
a hit is quarantined (never a candidate, never shown to the AI) and reported as a flag.
The index is built once per directory state and cached.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from functools import cached_property, lru_cache
from pathlib import Path

from triage.schema import InjectionFlag
from triage.security import InjectionHit, scan_for_injection

_HEADING = re.compile(r"^#{1,6}\s+(?P<text>.+?)\s*#*\s*$")
_ITEM = re.compile(r"^\s*\d+[.)]\s+(?P<text>.*)$")
_FENCE = re.compile(r"^(?P<indent>\s*)(?:```|~~~)")
_DESTRUCTIVE = re.compile(
    r"rollout\s+(?:undo|restart)|pg_terminate_backend|\bset\s+resources\b|\brm\s+-rf\b"
    r"|\bscale\b.*--replicas[= ]0\b|\b(?:delete|drop|truncate|kill|patch|apply|renew|reboot)\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class RunbookStep:
    """One remediation step, with everything needed to cite it word for word."""

    step_id: str
    runbook: str
    file: str
    title: str
    owner: str | None
    symptoms: tuple[str, ...]
    section: str
    line_start: int
    line_end: int
    action: str
    command: str | None
    sha256: str
    destructive: bool


@dataclass(frozen=True)
class Runbook:
    """A parsed runbook file: its front matter, usable steps and quarantined steps."""

    name: str
    file: str
    title: str
    owner: str | None
    symptoms: tuple[str, ...]
    sha256: str
    steps: tuple[RunbookStep, ...]
    quarantined: tuple[RunbookStep, ...]


@dataclass(frozen=True)
class RunbookIndex:
    """Every runbook in a directory, plus the injection flags found while parsing them."""

    directory: str
    runbooks: tuple[Runbook, ...]
    injection_flags: tuple[InjectionFlag, ...]
    sha256: str

    @cached_property
    def steps(self) -> tuple[RunbookStep, ...]:
        """All usable (non-quarantined) steps, in file then document order (built once per index)."""
        return tuple(step for runbook in self.runbooks for step in runbook.steps)

    @cached_property
    def _steps_by_id(self) -> dict[str, RunbookStep]:
        """Usable steps by ID, built once per index, so each lookup is O(1)."""
        return {step.step_id: step for step in self.steps}

    @cached_property
    def _runbooks_by_name(self) -> dict[str, Runbook]:
        """Runbooks by file stem, built once per index."""
        return {runbook.name: runbook for runbook in self.runbooks}

    @property
    def files(self) -> list[str]:
        """The runbook files in the index, as cited (`<dir>/<name>.md`)."""
        return [runbook.file for runbook in self.runbooks]

    def get(self, step_id: str) -> RunbookStep | None:
        """Return the usable step with this ID, or None (unknown or quarantined)."""
        return self._steps_by_id.get(step_id)

    def runbook(self, name: str) -> Runbook | None:
        """Return the runbook with this file stem, or None."""
        return self._runbooks_by_name.get(name)


@dataclass
class _Draft:
    """A step while it is being read, line by line."""

    section: str
    number: int
    line_start: int
    line_end: int
    action: list[str]
    command: list[str] | None = None
    in_fence: bool = False
    fence_indent: int = 0

    def add_fenced_line(self, line: str, number: int) -> None:
        """Add a line inside the step's code fence; the closing fence ends the command."""
        self.line_end = number
        if _FENCE.match(line):
            self.in_fence = False
        elif self.command is not None:
            self.command.append(_dedent(line, self.fence_indent))

    def add_line(self, line: str, number: int) -> None:
        """Add a non-blank line after the step's first: an opening fence, or more action text."""
        fence = _FENCE.match(line)
        if fence:
            self.in_fence = True
            self.fence_indent = len(fence.group("indent"))
            self.command = self.command if self.command is not None else []
        elif self.command is None:
            self.action.append(line.strip())
        self.line_end = number


def slugify(text: str) -> str:
    """Lowercase `text` and join its words with hyphens, for stable step IDs."""
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


def is_destructive(command: str | None) -> bool:
    """True when a command changes state (restart, rollback, delete, patch, terminate, ...)."""
    return bool(command and _DESTRUCTIVE.search(command))


def parse_front_matter(lines: list[str]) -> tuple[dict[str, str], int]:
    """Return the `---` front-matter keys and the 0-based index of the first body line."""
    if not lines or lines[0].strip() != "---":
        return {}, 0
    meta: dict[str, str] = {}
    for index in range(1, len(lines)):
        if lines[index].strip() == "---":
            return meta, index + 1
        key, separator, value = lines[index].partition(":")
        if separator:
            meta[key.strip().lower()] = value.strip()
    return {}, 0


def _symptoms(raw: str | None) -> tuple[str, ...]:
    """Split a `[a, b, c]` front-matter list into its items."""
    if not raw:
        return ()
    return tuple(item.strip() for item in raw.strip("[]").split(",") if item.strip())


def _dedent(line: str, indent: int) -> str:
    """Remove the code fence's own indentation from a command line, nothing more."""
    return line[indent:] if not line[:indent].strip() else line.lstrip()


def _read_steps(lines: list[str], body_start: int, title: str) -> list[_Draft]:
    """Collect numbered list items as steps; a step runs until the next item or heading."""
    drafts: list[_Draft] = []
    counts: dict[str, int] = {}
    section = title
    draft: _Draft | None = None
    previous_blank = False
    for number, line in enumerate(lines[body_start:], start=body_start + 1):
        if draft is not None and draft.in_fence:
            draft.add_fenced_line(line, number)
            continue
        heading = _HEADING.match(line)
        item = _ITEM.match(line)
        prose_after_gap = previous_blank and line.strip() and not line[0].isspace()
        if heading or item or prose_after_gap:
            draft = None
        if heading:
            section = heading.group("text")
        elif item:
            slug = slugify(section)
            counts[slug] = counts.get(slug, 0) + 1
            draft = _Draft(section, counts[slug], number, number, [item.group("text").strip()])
            drafts.append(draft)
        elif draft is not None and line.strip():
            draft.add_line(line, number)
        previous_blank = not line.strip()
    return drafts


def parse_runbook(path: Path, display_dir: str) -> tuple[Runbook, list[InjectionFlag]]:
    """Parse one markdown runbook into steps and flag any line that tries to instruct the AI."""
    raw = path.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    lines = raw.decode("utf-8").splitlines()
    file = f"{display_dir}/{path.name}"
    meta, body_start = parse_front_matter(lines)
    title = meta.get("title") or path.stem
    owner = meta.get("owner") or None
    symptoms = _symptoms(meta.get("symptoms"))

    hits: dict[int, list[InjectionHit]] = {}
    for number, line in enumerate(lines, start=1):
        found = scan_for_injection(line)
        if found:
            hits[number] = found
    flags = [
        InjectionFlag(source="runbook", location=f"{file}:{number}", pattern=hit.pattern, excerpt=hit.excerpt[:200])
        for number, found in hits.items()
        for hit in found
    ]
    front_matter_hit = any(number <= body_start for number in hits)

    usable: list[RunbookStep] = []
    quarantined: list[RunbookStep] = []
    for draft in _read_steps(lines, body_start, title):
        command = "\n".join(draft.command).strip("\n") if draft.command else None
        step = RunbookStep(
            step_id=f"{path.stem}#{slugify(draft.section)}-{draft.number}",
            runbook=path.stem,
            file=file,
            title=title,
            owner=owner,
            symptoms=symptoms,
            section=draft.section,
            line_start=draft.line_start,
            line_end=draft.line_end,
            action=" ".join(draft.action),
            command=command or None,
            sha256=sha,
            destructive=is_destructive(command),
        )
        tainted = front_matter_hit or any(draft.line_start <= number <= draft.line_end for number in hits)
        (quarantined if tainted else usable).append(step)
    runbook = Runbook(path.stem, file, title, owner, symptoms, sha, tuple(usable), tuple(quarantined))
    return runbook, flags


@lru_cache(maxsize=8)
def _build_index(directory: str, fingerprint: tuple[tuple[str, int, int], ...]) -> RunbookIndex:
    """Parse every runbook once; `fingerprint` (names, mtimes, sizes) keys the cache."""
    root = Path(directory)
    runbooks: list[Runbook] = []
    flags: list[InjectionFlag] = []
    for name, _, _ in fingerprint:
        runbook, found = parse_runbook(root / name, root.name)
        runbooks.append(runbook)
        flags.extend(found)
    combined = hashlib.sha256("\n".join(f"{rb.file}:{rb.sha256}" for rb in runbooks).encode()).hexdigest()
    return RunbookIndex(directory, tuple(runbooks), tuple(flags), combined)


def load_index(runbook_dir: Path) -> RunbookIndex:
    """Return the cached index for `runbook_dir`, rebuilt only when a file changes."""
    directory = runbook_dir.resolve()
    if not directory.is_dir():
        raise FileNotFoundError(f"runbook directory not found: {runbook_dir}")
    fingerprint = tuple(
        (path.name, path.stat().st_mtime_ns, path.stat().st_size) for path in sorted(directory.glob("*.md"))
    )
    return _build_index(str(directory), fingerprint)
