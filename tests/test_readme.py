"""The README cannot rot: every file, test and `module.function` it names must exist in the repo."""

from __future__ import annotations

import json
import re

from tests.conftest import ROOT

README = (ROOT / "README.md").read_text(encoding="utf-8")
MODULES = {path.stem for path in (ROOT / "src" / "triage").glob("*.py")} - {"__init__"}
_PATH = re.compile(r"(?<![\w./-])((?:src|tests|eval|examples|runbooks|samples|schema|docs|\.github)/[\w./*-]*[\w*])")
_TEST_REF = re.compile(r"(tests/test_\w+\.py)::(\w+)")
_CODE_REF = re.compile(r"(?<![\w./])(" + "|".join(sorted(MODULES)) + r")\.([A-Za-z_]\w*)")
_LINK = re.compile(r"\]\((?!https?://|#)([^)#\s]+)")


def _report_fields() -> set[str]:
    """`section.field` names of the published report schema, such as `grounding.rejected`."""
    schema = json.loads((ROOT / "schema" / "incident_report.v1.json").read_text(encoding="utf-8"))
    fields = set()
    for section, spec in schema["properties"].items():
        refs = [spec.get("$ref", "")] + [option.get("$ref", "") for option in spec.get("anyOf", [])]
        for ref in filter(None, refs):
            fields |= {f"{section}.{name}" for name in schema["$defs"][ref.rsplit("/", 1)[1]]["properties"]}
    return fields


def test_every_path_in_the_readme_exists() -> None:
    paths = set(_PATH.findall(README)) | set(_LINK.findall(README))
    assert len(paths) > 20
    missing = sorted(p for p in paths if not (any(ROOT.glob(p)) if "*" in p else (ROOT / p).exists()))
    assert missing == []


def test_every_test_the_readme_cites_exists() -> None:
    refs = set(_TEST_REF.findall(README))
    assert len(refs) > 20
    missing = sorted(f"{file}::{name}" for file, name in refs if f"def {name}(" not in (ROOT / file).read_text())
    assert missing == []


def test_every_module_function_the_readme_cites_exists() -> None:
    refs = set(_CODE_REF.findall(README))
    assert len(refs) > 30
    missing = []
    for module, name in sorted(refs - {tuple(field.split(".")) for field in _report_fields()}):
        source = (ROOT / "src" / "triage" / f"{module}.py").read_text(encoding="utf-8")
        if not re.search(rf"^(?:class |def |    def ){name}\b|^{name}\s*[:=]", source, re.MULTILINE):
            missing.append(f"{module}.{name}")
    assert missing == []


def test_readme_eval_tables_are_copied_verbatim_from_the_results_file() -> None:
    """Both tables: the offline one (rewritten each run) and the recorded Gemini one, with their commits."""
    results = (ROOT / "eval" / "results.md").read_text(encoding="utf-8")
    offline = results[results.index("| Case | Mode |") : results.index("## 10,000-line logs")].strip()
    gemini_part = results[results.index("## Gemini (recorded live run)") :]
    assert offline in README
    if "| Case | Mode |" in gemini_part:
        assert gemini_part[gemini_part.index("| Case | Mode |") :].strip() in README
    for commit in re.findall(r"commit `([0-9a-f]{7})`|- Commit: `([0-9a-f]{7})`", results):
        assert "".join(commit) in README
