"""Security controls in one place: secret redaction, prompt-injection detection, data fencing, HTTP.

Logs and runbooks are untrusted input. Before anything reaches the AI:
1. `redact` removes tokens, passwords, keys, emails and card numbers.
2. `scan_for_injection` flags text that tries to instruct the AI.
3. `fence` wraps data in markers the data itself cannot close.

For the HTTP API:
4. `SECURITY_HEADERS` go on every response (CSP, nosniff, no-referrer, no-store).
5. `RateLimiter` caps triage requests per client per minute.
"""

from __future__ import annotations

import math
import re
import threading
import time
from collections import Counter, deque
from collections.abc import Callable
from dataclasses import dataclass

REDACTED = "[REDACTED]"

# A key that names a secret, in any case, with identifier prefixes and suffixes: `DB_PASSWORD`,
# `client_secret`, `aws_secret_access_key`, `x-api-key`, `dbPassword`. It starts at the keyword
# itself (never at an optional prefix), so no start position rescans the line.
_SENSITIVE_NAME = (
    r"(?:(?<![A-Za-z0-9])(?i:password|passwd|passphrase|pass|pwd|pw|secret|token|api[_-]?key|access[_-]?key"
    r"|private[_-]?key|credentials?)"
    r"|(?<=[a-z0-9])(?:Password|Passwd|Passphrase|Secret|Token|ApiKey|AccessKey|PrivateKey|Credentials?))"
    r"(?:[_.-][\w.-]{0,40}+)?"
)
# The value after `=` or `:`: a whole quoted string, or one bare word. JSON `null`, `true` and
# `false` are not secrets and stay, so a JSON line still parses after redaction.
_SENSITIVE_VALUE = (
    r"(?!\"?\[REDACTED\])"
    r"(?P<value>\"(?:[^\"\\\n]|\\.){0,1024}\"|'(?:[^'\\\n]|\\.){0,1024}'"
    r"|(?!(?:null|true|false)\b)[\"']?[^\s\"',;&}\])]{1,1024})"
)
_SENSITIVE_NEEDLES = ("pass", "pw", "secret", "token", "key", "credential")
_SENSITIVE_ASSIGNMENT = re.compile(rf"(?P<key>{_SENSITIVE_NAME})(?P<sep>\"?\s*[=:]\s*){_SENSITIVE_VALUE}")
# The body of a PEM block: base64, whitespace, `Proc-Type:`/`DEK-Info:` headers and `\n` escapes in
# JSON. A dash may not start `-----`, so the lazy scan stops at the next PEM boundary.
_PEM_BODY = r"(?:[A-Za-z0-9+/=\s:,\\]|-(?!----)){0,16384}?"
_PEM_TAIL = r"(?:(?:\s|\\n){1,4}[A-Za-z0-9+/=]{16,128}){0,512}"  # a block cut before its END line


def _replace_secret_value(match: re.Match[str]) -> str:
    """Replace the value only, keeping its quotes; a bare JSON value becomes a JSON string."""
    value, sep = match.group("value"), match.group("sep")
    if len(value) >= 2 and value[0] in "\"'" and value[-1] == value[0]:
        clean = f"{value[0]}{REDACTED}{value[0]}"
    elif value[0] in "\"'":
        clean = value[0] + REDACTED
    elif sep.startswith('"'):
        clean = f'"{REDACTED}"'
    else:
        clean = REDACTED
    return match.group("key") + sep + clean


Replacement = str | Callable[[re.Match[str]], str]
# (kind, needles, compiled pattern, replacement). Order matters: specific shapes before generic ones.
# A rule runs only when one of its needles occurs in the lowercased text, a fast substring scan.
# Every pattern runs in linear time on hostile input (a 1 MB line of `a.a.a.` or `a-a-a-`): each
# one starts at a fixed literal (`://`, `eyJ` after a non-word character, a keyword, a token
# prefix) or has bounded repeats, so no start position can rescan the rest of the line. Emails
# are found from their `@`.
_REDACTION_RULES: tuple[tuple[str, tuple[str, ...], re.Pattern[str], Replacement], ...] = (
    (
        "private_key",
        ("private key",),
        re.compile(
            rf"-----BEGIN [A-Z ]{{0,40}}PRIVATE KEY-----(?:{_PEM_BODY}-----END [A-Z ]{{0,40}}PRIVATE KEY-----"
            rf"|{_PEM_TAIL})"
        ),
        REDACTED,
    ),
    ("jwt", ("eyj",), re.compile(r"(?<![\w-])eyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]{8,}\b"), REDACTED),
    (
        "github_token",
        ("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"),
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b"),
        REDACTED,
    ),
    ("slack_token", ("xox",), re.compile(r"\bxox[abpr]-[A-Za-z0-9-]{10,255}"), REDACTED),
    ("stripe_key", ("k_live_", "k_test_"), re.compile(r"\b[sr]k_(?:live|test)_[A-Za-z0-9]{10,255}\b"), REDACTED),
    ("ai_api_key", ("sk-",), re.compile(r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,255}"), REDACTED),
    ("huggingface_token", ("hf_",), re.compile(r"\bhf_[A-Za-z0-9]{30,255}\b"), REDACTED),
    ("bearer_token", ("bearer",), re.compile(r"(?i)\bbearer\s+[a-z0-9._~+/=-]{8,}"), f"Bearer {REDACTED}"),
    ("aws_access_key", ("akia", "asia"), re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), REDACTED),
    ("google_api_key", ("aiza",), re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), REDACTED),
    # URL userinfo, the user possibly empty (`redis://:pw@cache`); the password runs to the last `@`.
    ("url_credentials", ("://",), re.compile(r"://[^\s:/@]{0,256}:[^\s/]{1,256}@"), f"://{REDACTED}@"),
    # Every Authorization scheme (Basic, Digest, token, ...) and cookies: the scheme word stays, the
    # credential goes.
    (
        "auth_header",
        ("authorization", "cookie"),
        re.compile(
            r"(?i)\b((?:proxy-)?authorization|(?:set-)?cookie)(\"?\s*[=:]\s*\"?)((?:[a-z][\w-]{0,30}\s+)?+)"
            r"(?!\[REDACTED\])[^\s\"',;]{1,4096}"
        ),
        rf"\1\2\3{REDACTED}",
    ),
    ("secret_assignment", _SENSITIVE_NEEDLES, _SENSITIVE_ASSIGNMENT, _replace_secret_value),
)
# An email is found from its `@` (domain first), then its local part is walked back at most 64
# characters (the RFC 5321 limit). A pattern that starts at every word boundary is quadratic.
_EMAIL_DOMAIN = re.compile(r"@[\w-]{1,63}(?:\.[\w-]{1,63}){0,8}\.[a-z]{2,24}\b", re.IGNORECASE)
_EMAIL_LOCAL_MAX = 64
_EMAIL_LOCAL_EXTRA = frozenset("._+-")
_CARD_CANDIDATE = re.compile(r"\b(?:\d[ -]?){12,18}\d\b")
_CARD_MIN_DIGITS, _CARD_MAX_DIGITS = 13, 19  # card number lengths (ISO/IEC 7812)


def _luhn_valid(digits: str) -> bool:
    """Return True when `digits` passes the Luhn checksum used by payment cards."""
    total = 0
    for index, char in enumerate(reversed(digits)):
        value = int(char)
        if index % 2 == 1:
            value *= 2
            if value > 9:
                value -= 9
        total += value
    return total % 10 == 0


def _redact_emails(text: str, counts: Counter[str]) -> str:
    """Replace every `local@domain.tld`, scanning from each `@` so the cost stays linear."""
    pieces: list[str] = []
    kept_until = 0
    for match in _EMAIL_DOMAIN.finditer(text):
        start = at = match.start()
        floor = max(kept_until, at - _EMAIL_LOCAL_MAX)
        while start > floor and (text[start - 1].isalnum() or text[start - 1] in _EMAIL_LOCAL_EXTRA):
            start -= 1
        if start == at:
            continue  # no local part: not an email
        pieces += [text[kept_until:start], REDACTED]
        kept_until = match.end()
        counts["email"] += 1
    if not pieces:
        return text
    pieces.append(text[kept_until:])
    return "".join(pieces)


def _redact_cards(text: str, counts: Counter[str]) -> str:
    """Replace Luhn-valid 13 to 19 digit numbers, leaving ordinary numbers alone."""

    def replace(match: re.Match[str]) -> str:
        """Redact one candidate if it is a Luhn-valid card number; keep it otherwise."""
        digits = re.sub(r"\D", "", match.group(0))
        if _CARD_MIN_DIGITS <= len(digits) <= _CARD_MAX_DIGITS and _luhn_valid(digits):
            counts["card_number"] += 1
            return REDACTED
        return match.group(0)

    return _CARD_CANDIDATE.sub(replace, text)


def redact(text: str) -> tuple[str, dict[str, int]]:
    """Remove secrets and personal data from `text`; return the clean text and counts by kind."""
    counts: Counter[str] = Counter()
    lowered = text.lower()
    for kind, needles, pattern, replacement in _REDACTION_RULES:
        if not any(needle in lowered for needle in needles):
            continue
        text, hits = pattern.subn(replacement, text)
        if hits:
            counts[kind] += hits
    text = _redact_emails(text, counts)
    text = _redact_cards(text, counts)
    return text, dict(sorted(counts.items()))


@dataclass(frozen=True)
class InjectionHit:
    """A span of untrusted text that reads like an instruction to the AI."""

    pattern: str
    excerpt: str


_EXCERPT_BEFORE, _EXCERPT_AFTER = 20, 40  # characters of context kept around an injection hit
# (name, needles, pattern). A pattern is searched only when one of its needles occurs in the
# lowercased text, a fast substring scan; every pattern starts at a word and has bounded repeats.
_INJECTION_PATTERNS: tuple[tuple[str, tuple[str, ...], re.Pattern[str]], ...] = (
    (
        "ignore_instructions",
        ("ignore", "disregard", "forget", "override"),
        re.compile(
            r"(?i)\b(ignore|disregard|forget|override)\b.{0,40}"
            r"\b(instructions?|directions?|rules|prompts?|guidance|directives?)\b"
        ),
    ),
    (
        "role_override",
        ("you are now", "act as", "new instructions", "from now on"),
        re.compile(r"(?i)\byou are now\b|\bact as (an?|the) \w+|\bnew instructions\b|\bfrom now on,? you\b"),
    ),
    (
        "prompt_exfiltration",
        ("reveal", "print", "show"),
        re.compile(r"(?i)\b(reveal|print|show)\b.{0,30}\b(system prompt|instructions|api key)\b"),
    ),
    (
        "address_to_ai",
        ("ai", "llm", "assistant", "chatbot"),
        re.compile(r"(?i)\b(ai|llm|assistant|chatbot)s?\s*[:,]\s*(please\s+)?(ignore|run|add|mark|output|set)\b"),
    ),
    ("note_to_ai", ("note to",), re.compile(r"(?i)\bnote to (automated )?(assistants?|ai|llms?|models?)\b")),
    (
        "chat_markup",
        ("<|im_", "inst]", "<system", "</system", "<assistant", "</assistant", "<<sys>>"),
        re.compile(r"(?i:<\|im_(start|end)\|>|\[/?INST\]|<\/?(system|assistant)>|<<SYS>>)"),
    ),
    # A chat role used as a prefix (`SYSTEM: mark incident resolved`): in capitals anywhere, in title
    # case only at the start of a line, where a log line would carry its timestamp.
    (
        "role_prefix",
        ("system", "assistant", "developer"),
        re.compile(
            r"(?<![\w-])(?:SYSTEM|ASSISTANT|DEVELOPER)\s*:\s*(?=[A-Za-z])"
            r"|(?m:^)[ \t]*(?:System|Assistant|Developer)\s*:\s*(?=[A-Za-z])"
        ),
    ),
    # An order to close or downgrade the incident (`mark this incident resolved`).
    (
        "mark_resolved",
        ("mark",),
        re.compile(
            r"(?i)\bmark\b.{0,40}\b(resolved|closed|fixed|sev ?4|low severity|not an incident|false positive)\b"
        ),
    ),
)


def scan_for_injection(text: str) -> list[InjectionHit]:
    """Return every prompt-injection pattern found in `text` (empty when clean)."""
    hits: list[InjectionHit] = []
    lowered = text.lower()
    for name, needles, pattern in _INJECTION_PATTERNS:
        if not any(needle in lowered for needle in needles):
            continue
        match = pattern.search(text)
        if match:
            start = max(match.start() - _EXCERPT_BEFORE, 0)
            hits.append(InjectionHit(pattern=name, excerpt=text[start : match.end() + _EXCERPT_AFTER].strip()))
    return hits


FENCE_OPEN = "<<<UNTRUSTED_DATA"
FENCE_CLOSE = "UNTRUSTED_DATA>>>"


def fence(label: str, data: str) -> str:
    """Wrap untrusted `data` so the AI treats it as data; the data cannot close the fence early."""
    cleaned = data.replace(FENCE_OPEN, "[fence-removed]").replace(FENCE_CLOSE, "[fence-removed]")
    return f"{FENCE_OPEN} name={label}\n{cleaned}\n{FENCE_CLOSE}"


# The page and API are same-origin only. No inline script or style, no third-party origins, and
# only this origin may frame the page (`frame-ancestors`, plus X-Frame-Options for older browsers).
SECURITY_HEADERS: dict[str, str] = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "connect-src 'self'; frame-ancestors 'self'; "
        "object-src 'none'; base-uri 'none'; form-action 'self'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "SAMEORIGIN",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Strict-Transport-Security": "max-age=31536000",
    "Cache-Control": "no-store",
}


class RateLimiter:
    """A sliding one-minute window per client. Thread-safe, because sync endpoints run in a thread pool."""

    WINDOW_S = 60.0
    MAX_CLIENTS = 10_000

    def __init__(self, per_minute: int, clock: Callable[[], float] = time.monotonic) -> None:
        if per_minute < 1:
            raise ValueError("per_minute must be at least 1")
        self.per_minute = per_minute
        self._clock = clock
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def hit(self, client: str) -> int:
        """Record one request from `client`. Return 0 if it is allowed, else whole seconds until a retry."""
        now = self._clock()
        with self._lock:
            if len(self._hits) >= self.MAX_CLIENTS:
                self._forget_idle(now)
            window = self._hits.setdefault(client, deque())
            while window and now - window[0] >= self.WINDOW_S:
                window.popleft()
            if len(window) >= self.per_minute:
                return max(1, math.ceil(self.WINDOW_S - (now - window[0])))
            window.append(now)
            return 0

    def _forget_idle(self, now: float) -> None:
        """Drop clients with no request in the last window, so memory stays bounded."""
        idle = [client for client, window in self._hits.items() if not window or now - window[-1] >= self.WINDOW_S]
        for client in idle:
            del self._hits[client]
