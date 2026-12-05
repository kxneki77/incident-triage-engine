"""Shell commands: the one list of ops tools, and which commands are read-only.

Both safety checks read this module:
- `COMMAND_START` finds where a command starts in AI-written prose; `grounding` removes any such
  command that is not a substring of a cited runbook step.
- `is_destructive` decides whether a runbook command needs approval in production; `runbooks`
  sets each step's `destructive` flag with it. It denies by default: only a clearly read-only
  command (`READ_ONLY` below) is safe, and every other command is destructive.
"""

from __future__ import annotations

import posixpath
import re
import shlex
from collections.abc import Callable, Sequence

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
COMMAND_START = re.compile(
    rf"(?<![\w./-]){_TOOL_PATH}"
    rf"(?:(?i:{_ANY_CASE_TOOLS})\b(?=\s+\S)|{_SHAPED_TOOLS}|(?:{_LOWERCASE_TOOLS})\b(?=\s+\S))"
)
COMMAND_SEPARATORS = frozenset({"|", "||", "&&", ";", "&", "|&"})

# kubectl, helm, terraform and git flags that take a value before the subcommand (`kubectl -n x get`).
_VALUE_FLAGS = frozenset({"-n", "--namespace", "--context", "--cluster", "--kubeconfig", "--user", "-s", "--server"})
_KUBECTL_READ_ONLY = frozenset({"get", "describe", "logs", "top", "explain"})
_KUBECTL_ROLLOUT_READ_ONLY = frozenset({"status", "history"})
_CURL_WRITES = frozenset(
    {"-X", "--request", "-d", "--data", "--data-raw", "--data-binary", "--data-urlencode", "--json"}
    | {"-F", "--form", "-T", "--upload-file", "-o", "--output", "-O", "--remote-name"}
)
_CURL_WRITE_LETTERS = frozenset("XdFToO")  # the same flags inside a short cluster such as `-sX`
_JOURNALCTL_WRITES = ("--vacuum", "--rotate", "--flush", "--sync", "--relinquish", "--setup-keys")
_SQL_CLIENTS = frozenset({"psql", "mysql", "mariadb"})
_SQL_QUERY_FLAGS = frozenset({"-c", "--command", "-e", "--execute"})
_SQL_WRITE = re.compile(
    r"(?i)\b(?:insert|update|delete|drop|alter|truncate|create|grant|revoke|into|copy|vacuum|reindex|lock|call"
    r"|set|pg_terminate_backend|pg_cancel_backend|pg_reload_conf|pg_rotate_logfile|set_config|lo_import"
    r"|lo_export|dblink\w*|pg_sleep)\b"
)


def _positionals(args: Sequence[str]) -> list[str]:
    """The arguments that are not flags, skipping the value of a flag such as `-n prod`."""
    found: list[str] = []
    skip = False
    for arg in args:
        if skip:
            skip = False
        elif arg in _VALUE_FLAGS:
            skip = True
        elif not arg.startswith("-"):
            found.append(arg)
    return found


def _subcommand_in(allowed: frozenset[str]) -> Callable[[Sequence[str]], bool]:
    """A check that passes when the first positional argument is one of `allowed`."""
    return lambda args: bool(positionals := _positionals(args)) and positionals[0] in allowed


def _kubectl(args: Sequence[str]) -> bool:
    positionals = _positionals(args)
    if not positionals:
        return False
    if positionals[0] == "rollout":
        return len(positionals) > 1 and positionals[1] in _KUBECTL_ROLLOUT_READ_ONLY
    return positionals[0] in _KUBECTL_READ_ONLY


def _curl(args: Sequence[str]) -> bool:
    for arg in args:
        name = arg.split("=", 1)[0]
        if name in _CURL_WRITES or name.startswith("--data"):
            return False
        if re.fullmatch(r"-[A-Za-z]{2,}", arg) and _CURL_WRITE_LETTERS & set(arg[1:]):
            return False
    return True


def _openssl(args: Sequence[str]) -> bool:
    positionals = _positionals(args)
    return "-noout" in args or ("x509" in positionals and "-text" in args) or positionals[:1] == ["s_client"]


def sql_is_read_only(query: str) -> bool:
    """True for one `SELECT` that writes nothing and calls no admin function (`pg_terminate_backend`)."""
    statement = query.strip().rstrip(";").strip()
    return (
        statement[:6].upper() == "SELECT"
        and (len(statement) == 6 or not statement[6].isalnum())
        and ";" not in statement
        and not _SQL_WRITE.search(statement)
    )


def _sql_client(args: Sequence[str]) -> bool:
    for index, arg in enumerate(args):
        name, _, value = arg.partition("=")
        if name in _SQL_QUERY_FLAGS:
            query = value or (args[index + 1] if index + 1 < len(args) else "")
            return sql_is_read_only(query)
    return False  # no query given: an interactive session can do anything


# Tool -> check on its arguments. A tool not listed here is never read-only.
READ_ONLY: dict[str, Callable[[Sequence[str]], bool]] = {
    **dict.fromkeys(
        ("grep", "egrep", "fgrep", "tail", "head", "cat", "less", "ls", "df", "du", "ps", "free", "wc"),
        lambda args: True,
    ),
    "kubectl": _kubectl,
    "helm": _subcommand_in(frozenset({"status", "list", "ls", "history"})),
    "terraform": _subcommand_in(frozenset({"plan"})),
    "git": _subcommand_in(frozenset({"log", "status", "diff"})),
    "journalctl": lambda args: not any(arg.startswith(_JOURNALCTL_WRITES) for arg in args),
    "curl": _curl,
    "openssl": _openssl,
    **dict.fromkeys(_SQL_CLIENTS, _sql_client),
}


_PLACEHOLDER = re.compile(r"<([A-Za-z][\w-]{0,64})>")  # `deployment/<deployment>` in a runbook, not a redirect


def _shell_words(command: str) -> list[str]:
    """Split `command` like a POSIX shell, with `|`, `;`, `&` and redirections as their own tokens."""
    lexer = shlex.shlex(_PLACEHOLDER.sub(r"_\1_", command), posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    return list(lexer)


def _stages(words: Sequence[str]) -> list[list[str]]:
    """Split shell words into the commands of a pipeline or list."""
    stages: list[list[str]] = [[]]
    for word in words:
        if word in COMMAND_SEPARATORS:
            stages.append([])
        else:
            stages[-1].append(word)
    return [stage for stage in stages if stage]


def _stage_is_read_only(stage: Sequence[str]) -> bool:
    """True when one simple command reads only; a redirect that writes a file makes it destructive."""
    words: list[str] = []
    index = 0
    while index < len(stage):
        word = stage[index]
        if word and set(word) <= set("<>&"):
            target = stage[index + 1] if index + 1 < len(stage) else ""
            if ">" in word and target != "/dev/null" and not target.isdigit():
                return False
            index += 2
            continue
        words.append(word)
        index += 1
    while words and re.fullmatch(r"[A-Za-z_]\w*=.*", words[0]):
        words.pop(0)  # `LANG=C grep ...`
    if not words:
        return True
    if words[0].upper() == "SELECT":
        return sql_is_read_only(" ".join(words))
    check = READ_ONLY.get(posixpath.basename(words[0]).lower())
    return check is not None and check(words[1:])


def is_destructive(command: str | None) -> bool:
    """True unless every command in `command` is clearly read-only (deny by default).

    `kubectl get pods | grep x` is safe; `kubectl drain`, `terraform destroy`, `redis-cli FLUSHALL`,
    `git reset --hard`, `curl ... | sh` and anything unknown are destructive.
    """
    if not command:
        return False
    if "$(" in command or "`" in command:
        return True  # command substitution runs a hidden command
    try:
        words = _shell_words(command)
    except ValueError:
        return True  # unbalanced quotes: cannot tell what runs
    return not all(_stage_is_read_only(stage) for stage in _stages(words))
