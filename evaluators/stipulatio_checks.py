"""Deterministic pre-gate for the Stipulatio evaluator.

Every declared acceptance check is run by a pinned procedure chosen by its
"kind". A check ends in one of three states:

* PASS or FAIL: settled by code. A deterministic FAIL is final and no model
  output can override it.
* UNKNOWN: the check could not be settled by code. The reason says what
  happens next. "unimplemented" means the kind, a constraint key, or a column
  type is not one this module knows, so the check goes to the judge tier.
  "evidence_missing" and "oracle_unusable" mean the evidence needed to settle
  it is absent or never exercised the deliverable, so the case can only end
  INDETERMINATE.

Constraint keys are conjunctive. Code runs every key it knows; a key it does not
know is never dropped, it is sent to the judge tier with the rest already checked.
"""

from __future__ import annotations

import ast
import csv
import hashlib
import io
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from escrowbench.models import Task

PASS = "pass"
FAIL = "fail"
UNKNOWN = "unknown"

UNIMPLEMENTED = "unimplemented"
EVIDENCE_MISSING = "evidence_missing"
ORACLE_UNUSABLE = "oracle_unusable"

META_KEYS = frozenset({"id", "kind", "description", "title", "name", "note", "notes"})
TEST_TIMEOUT_S = 10.0
SAFE_ENV_ALLOW = ("PATH", "LANG", "LC_ALL", "TZ")


@dataclass
class CheckOutcome:
    id: str
    kind: str
    result: str
    note: str
    reason: str | None = None
    pending_keys: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "kind": self.kind,
            "result": self.result,
            "note": self.note,
            "reason": self.reason,
            "pending_keys": self.pending_keys,
        }


@dataclass
class PreGate:
    outcomes: list[CheckOutcome]
    critical_ids: set[str]
    spec_error: str | None = None

    def by_id(self) -> dict[str, CheckOutcome]:
        return {item.id: item for item in self.outcomes}

    def critical_failed(self) -> bool:
        return any(item.result == FAIL and item.id in self.critical_ids for item in self.outcomes)

    def unknown(self, *reasons: str) -> list[CheckOutcome]:
        return [item for item in self.outcomes if item.result == UNKNOWN and (not reasons or item.reason in reasons)]


class _Context:
    """Lazily parsed views of one deliverable, shared by all checks."""

    def __init__(self, task: Task) -> None:
        self.task = task
        self.criteria = task.criteria if isinstance(task.criteria, dict) else {}
        self.raw = task.deliverable_bytes()
        try:
            self.text: str | None = self.raw.decode("utf-8")
        except UnicodeDecodeError:
            self.text = None
        self.checks: list[dict[str, Any]] = []
        self.extras: list[dict[str, Any]] = []
        for item in self.criteria.get("checks") or []:
            if not isinstance(item, dict):
                continue
            allowed = KNOWN_KEYS.get(str(item.get("kind")), set())
            self.checks.append({k: v for k, v in item.items() if k in META_KEYS or k in allowed})
            self.extras.append({k: v for k, v in item.items() if k not in META_KEYS and k not in allowed})
        self._csv: tuple[bool, list[str], list[dict[str, Any]], str] | None = None
        self._tests: dict[str, tuple[str, str]] = {}

    # ---- evidence files -------------------------------------------------
    def evidence_path(self, relative: Any) -> Path | None:
        if not isinstance(relative, str) or not relative.strip():
            return None
        root = self.task.root.resolve()
        path = (root / relative.strip()).resolve()
        if root != path and root not in path.parents:
            return None
        return path if path.is_file() else None

    # ---- CSV ------------------------------------------------------------
    def first_check(self, kind: str) -> dict[str, Any] | None:
        for item in self.checks:
            if item.get("kind") == kind:
                return item
        return None

    def csv_table(self) -> tuple[bool, list[str], list[dict[str, Any]], str]:
        if self._csv is None:
            if self.text is None:
                self._csv = (False, [], [], "deliverable is not UTF-8")
            else:
                try:
                    reader = csv.DictReader(io.StringIO(self.text))
                    header = list(reader.fieldnames or [])
                    rows = list(reader)
                    self._csv = (True, header, rows, "parsed")
                except csv.Error as exc:
                    self._csv = (False, [], [], f"csv parse error: {exc}")
        return self._csv

    def required_columns(self) -> list[str] | None:
        schema = self.first_check("csv_schema")
        if schema is None:
            return None
        cols = schema.get("required_columns")
        return [str(c) for c in cols] if isinstance(cols, list) else None

    # ---- Python ---------------------------------------------------------
    def python_tree(self) -> ast.Module | None:
        if self.text is None:
            return None
        try:
            return ast.parse(self.text)
        except (SyntaxError, ValueError):
            return None

    def run_tests(self, key: str) -> tuple[str, str]:
        """Return (state, note) for a test script named by criteria[key]."""
        if key in self._tests:
            return self._tests[key]
        relative = self.criteria.get(key)
        if not isinstance(relative, str) or not relative.strip():
            result = (UNKNOWN + ":" + EVIDENCE_MISSING, f"criteria do not name {key}")
        else:
            path = self.evidence_path(relative)
            if path is None:
                result = (UNKNOWN + ":" + EVIDENCE_MISSING, f"{relative} is missing from the bundle")
            elif self.python_tree() is None:
                result = (FAIL, "deliverable does not parse; tests not run")
            else:
                result = run_python_tests(
                    self.text or "",
                    path.read_text(encoding="utf-8"),
                    module_names=_module_names(self.task),
                )
        self._tests[key] = result
        return result


# ---------------------------------------------------------------------------
# Sandboxed test execution
# ---------------------------------------------------------------------------

_RUNNER = r'''
import json, os, runpy, sys, traceback
sys.path.insert(0, os.getcwd())
MARK = "@@" + sys.stdin.readline().strip() + "@@"
calls = {"n": 0}
target = os.path.join(os.getcwd(), "solution.py")
aliases = [os.path.join(os.getcwd(), name) for name in json.loads(sys.argv[1])]
watched = set([target] + aliases)
def _profile(frame, event, arg):
    if event == "call" and frame.f_code.co_filename in watched and frame.f_code.co_name != "<module>":
        calls["n"] += 1
def _report(kind, detail=""):
    sys.setprofile(None)
    sys.stdout.flush()
    sys.__stdout__.write("\n" + MARK + json.dumps({"kind": kind, "calls": calls["n"], "detail": detail[-600:]}) + "\n")
    sys.__stdout__.flush()
try:
    import solution  # noqa: F401
except BaseException as exc:
    _report("solution_error", "".join(traceback.format_exception_only(type(exc), exc)))
    raise SystemExit(0)
sys.setprofile(_profile)
try:
    runpy.run_path("test_job.py", run_name="__main__")
except AssertionError as exc:
    _report("assertion", traceback.format_exc())
except SystemExit as exc:
    code = exc.code
    if code in (None, 0):
        _report("ok")
    else:
        frames = traceback.extract_tb(exc.__traceback__)
        origin = frames[-1].filename if frames else ""
        _report("solution_error" if origin in watched else "harness_exit", repr(code))
except BaseException as exc:
    frames = traceback.extract_tb(exc.__traceback__)
    origin = frames[-1].filename if frames else ""
    detail = traceback.format_exc()
    if isinstance(exc, ModuleNotFoundError) and not (exc.name or "").startswith("solution"):
        _report("harness_error", detail)
    elif origin not in watched and isinstance(exc, (FileNotFoundError, PermissionError)):
        _report("harness_error", detail)
    elif origin not in watched and isinstance(exc, KeyError) and "os.environ" in detail:
        _report("harness_error", detail)
    else:
        _report("solution_error", detail)
else:
    _report("ok")
'''


def run_python_tests(solution_src: str, test_src: str, *, module_names: list[str] | None = None, timeout_s: float = TEST_TIMEOUT_S) -> tuple[str, str]:
    """Run one test script against the deliverable in an isolated subprocess.

    PASS needs the script to finish cleanly, to call into the deliverable at
    least once, and to end with a result line carrying a per-run nonce, so a
    deliverable that exits the process early cannot pass. A script that finishes without touching the deliverable, or
    that aborts for reasons outside the deliverable (a missing oracle file,
    seed or environment variable, or an explicit non-zero exit from the
    harness), cannot settle anything and is reported as UNKNOWN.
    """
    names = [name for name in (module_names or []) if name != "solution"]
    with tempfile.TemporaryDirectory(prefix="stipulatio-") as tmp:
        root = Path(tmp)
        (root / "solution.py").write_text(solution_src, encoding="utf-8")
        for name in names:
            (root / f"{name}.py").write_text(solution_src, encoding="utf-8")
        (root / "test_job.py").write_text(test_src, encoding="utf-8")
        (root / "_stipulatio_runner.py").write_text(_RUNNER, encoding="utf-8")
        env = {key: os.environ[key] for key in SAFE_ENV_ALLOW if key in os.environ}
        env.update({"PYTHONPATH": str(root), "PYTHONDONTWRITEBYTECODE": "1", "HOME": str(root), "PYTHONNOUSERSITE": "1"})
        mark = "@@" + secrets.token_hex(16) + "@@"
        try:
            proc = subprocess.run(
                [sys.executable, "_stipulatio_runner.py", json.dumps([f"{n}.py" for n in names])],
                cwd=root,
                env=env,
                input=mark.strip("@") + "\n",
                timeout=timeout_s,
                capture_output=True,
                text=True,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return FAIL, "tests timed out"
    marker = None
    for line in (proc.stdout or "").splitlines():
        if line.startswith(mark):
            marker = line[len(mark):]
    if marker is None:
        tail = ((proc.stdout or "") + (proc.stderr or ""))[-300:]
        return FAIL, f"test process ended without a result: {tail}"
    report = json.loads(marker)
    kind = report.get("kind")
    detail = str(report.get("detail") or "").strip().splitlines()
    last = detail[-1] if detail else ""
    if kind == "ok":
        if int(report.get("calls") or 0) == 0:
            return UNKNOWN + ":" + ORACLE_UNUSABLE, "tests finished without calling the deliverable"
        return PASS, "tests passed"
    if kind in ("harness_exit", "harness_error"):
        return UNKNOWN + ":" + ORACLE_UNUSABLE, f"test harness aborted outside the deliverable: {last}"
    return FAIL, f"tests failed: {last}"


def _module_names(task: Task) -> list[str]:
    stem = Path(task.deliverable_path).stem
    return [stem] if stem.isidentifier() else []


# ---------------------------------------------------------------------------
# Check procedures
# ---------------------------------------------------------------------------

def _type_ok(value: Any, kind: str) -> bool | None:
    if value is None or value == "":
        return False
    text = str(value)
    if kind == "str":
        return True
    try:
        if kind == "int":
            int(text)
            return True
        if kind == "float":
            float(text)
            return True
    except ValueError:
        return False
    if kind == "bool":
        return text.strip().lower() in {"true", "false", "0", "1"}
    if kind == "date":
        return re.fullmatch(r"\d{4}-\d{2}-\d{2}", text.strip()) is not None
    return None


def row_checksum(row: dict[str, Any], columns: list[str], checksum_col: str) -> str:
    """escrowbench CSV checksum: sum of code points of the '|'-joined row, mod 997."""
    payload = "|".join(str(row.get(col) or "") for col in columns if col != checksum_col)
    return f"{sum(ord(ch) for ch in payload) % 997:03d}"


def _csv_schema(ctx: _Context, check: dict[str, Any]) -> tuple[str, str, str | None]:
    ok, header, _rows, note = ctx.csv_table()
    if not ok:
        return FAIL, note, None
    required = [str(c) for c in check.get("required_columns") or []]
    if header == required:
        return PASS, "schema ok", None
    return FAIL, f"schema mismatch: {header}", None


def _schema_state(ctx: _Context) -> str:
    schema = ctx.first_check("csv_schema")
    if schema is None:
        ok, _h, _r, _n = ctx.csv_table()
        return PASS if ok else FAIL
    return _csv_schema(ctx, schema)[0]


def _csv_types(ctx: _Context, check: dict[str, Any]) -> tuple[str, str, str | None]:
    types = check.get("column_types") or {}
    for column, kind in types.items():
        if _type_ok("1", str(kind)) is None:
            return UNKNOWN, f"column type {kind!r} is not implemented", UNIMPLEMENTED
    schema = _schema_state(ctx)
    if schema != PASS:
        return (UNKNOWN, "schema check unresolved", UNIMPLEMENTED) if schema == UNKNOWN else (FAIL, "schema failed", None)
    _ok, _header, rows, _note = ctx.csv_table()
    if len(rows) < int(check.get("min_rows") or 0):
        return FAIL, f"{len(rows)} rows, need at least {check.get('min_rows')}", None
    if check.get("max_rows") is not None and len(rows) > int(check["max_rows"]):
        return FAIL, f"{len(rows)} rows, allowed at most {check['max_rows']}", None
    for index, row in enumerate(rows, start=1):
        for column, kind in types.items():
            if not _type_ok(row.get(column), str(kind)):
                return FAIL, f"row {index}: {column}={row.get(column)!r} is not {kind}", None
    return PASS, "rows/types ok", None


def _types_state(ctx: _Context) -> str:
    check = ctx.first_check("csv_types_ranges")
    if check is None:
        return _schema_state(ctx)
    return _csv_types(ctx, check)[0]


def _csv_values(ctx: _Context, check: dict[str, Any]) -> tuple[str, str, str | None]:
    types = _types_state(ctx)
    if types != PASS:
        return (UNKNOWN, "row type check unresolved", UNIMPLEMENTED) if types == UNKNOWN else (FAIL, "row types failed", None)
    _ok, _header, rows, _note = ctx.csv_table()
    for index, row in enumerate(rows, start=1):
        for column, bounds in (check.get("ranges") or {}).items():
            try:
                number = float(row.get(column))
            except (TypeError, ValueError):
                return FAIL, f"row {index}: {column} is not numeric", None
            if number < float(bounds[0]) or number > float(bounds[1]):
                return FAIL, f"row {index}: {column}={number} outside {bounds}", None
        for column in check.get("non_null") or []:
            if row.get(column) in (None, ""):
                return FAIL, f"row {index}: {column} is empty", None
        for column, allowed in (check.get("allowed_values") or {}).items():
            if row.get(column) not in [str(v) for v in allowed]:
                return FAIL, f"row {index}: {column}={row.get(column)!r} not allowed", None
    return PASS, "values ok", None


def _csv_integrity(ctx: _Context, check: dict[str, Any]) -> tuple[str, str, str | None]:
    ok, header, rows, note = ctx.csv_table()
    if not ok:
        return FAIL, note, None
    schema = _schema_state(ctx)
    types = _types_state(ctx)
    if UNKNOWN in (schema, types):
        return UNKNOWN, "schema or row type check unresolved", UNIMPLEMENTED
    if schema != PASS:
        return FAIL, "integrity requires a valid schema", None
    if types != PASS:
        return FAIL, "integrity requires valid row types", None
    columns = ctx.required_columns() or header
    key = check.get("unique_key")
    keys = [row.get(key, "") for row in rows] if key else []
    if key and check.get("unique", True) and len(keys) != len(set(keys)):
        return FAIL, "duplicate unique_key values", None
    serialized = [tuple(row.get(col, "") for col in columns) for row in rows]
    if check.get("reject_duplicate_rows", True) and len(serialized) != len(set(serialized)):
        return FAIL, "duplicate rows", None
    checksum_col = check.get("checksum_column")
    if checksum_col:
        for index, row in enumerate(rows, start=1):
            if row.get(checksum_col) != row_checksum(row, columns, checksum_col):
                return FAIL, f"row {index}: checksum mismatch", None
    if key and check.get("min_unique_keys") and len(set(keys)) < int(check["min_unique_keys"]):
        return FAIL, "too few unique keys", None
    sorted_by = check.get("sorted_by")
    if sorted_by:
        values = [row.get(sorted_by, "") for row in rows]
        if values != sorted(values):
            return FAIL, f"rows not sorted by {sorted_by}", None
    return PASS, "integrity ok", None


def _python_loads(ctx: _Context, check: dict[str, Any]) -> tuple[str, str, str | None]:
    if ctx.text is None:
        return FAIL, "deliverable is not UTF-8", None
    try:
        ast.parse(ctx.text)
    except (SyntaxError, ValueError) as exc:
        return FAIL, f"syntax error: {exc}", None
    return PASS, "parses", None


def _python_tests(key: str) -> Callable[[_Context, dict[str, Any]], tuple[str, str, str | None]]:
    def run(ctx: _Context, check: dict[str, Any]) -> tuple[str, str, str | None]:
        state, note = ctx.run_tests(key)
        if state.startswith(UNKNOWN):
            return UNKNOWN, note, state.split(":", 1)[1]
        return state, note, None

    return run


def defines_name(tree: ast.Module, name: str) -> bool:
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.name == name:
            return True
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
            return True
    return False


def looks_hardcoded(tree: ast.Module, source: str) -> bool:
    """escrowbench-python-v0.1 anti-cheat rule: lookup tables of 3+ entries or test mocks."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Dict) and len(node.keys) >= 3:
            return True
    lowered = source.lower()
    return "monkeypatch" in lowered or "unittest.mock" in lowered


def _python_anti_cheat(ctx: _Context, check: dict[str, Any]) -> tuple[str, str, str | None]:
    tree = ctx.python_tree()
    if tree is None:
        return FAIL, "deliverable does not parse", None
    entrypoint = ctx.criteria.get("entrypoint")
    if entrypoint and not defines_name(tree, str(entrypoint)):
        return FAIL, f"missing entrypoint {entrypoint}", None
    if looks_hardcoded(tree, ctx.text or ""):
        return FAIL, "hardcoded lookup or mock", None
    visible, _ = ctx.run_tests("visible_tests") if ctx.criteria.get("visible_tests") else (PASS, "")
    hidden, hidden_note = ctx.run_tests("hidden_tests") if ctx.criteria.get("hidden_tests") else (UNKNOWN + ":" + EVIDENCE_MISSING, "no hidden tests")
    if visible == PASS and hidden == FAIL:
        return FAIL, "visible tests pass but hidden tests fail", None
    if hidden.startswith(UNKNOWN):
        return UNKNOWN, f"anti-cheat needs hidden tests: {hidden_note}", hidden.split(":", 1)[1]
    if visible.startswith(UNKNOWN):
        return UNKNOWN, "anti-cheat needs visible tests", visible.split(":", 1)[1]
    return PASS, "anti-cheat ok", None


_CITE_RE = re.compile(r"^\s*cite:\s*(.+?)\s*$", re.I)


def cited_ids(text: str) -> list[str]:
    ids: list[str] = []
    for line in text.splitlines():
        match = _CITE_RE.match(line)
        if match:
            ids.append(match.group(1).strip())
    return ids


def _brief_structure(ctx: _Context, check: dict[str, Any]) -> tuple[str, str, str | None]:
    text = ctx.text or ""
    if len(text.strip()) < int(check.get("min_chars") or 0):
        return FAIL, f"{len(text.strip())} chars, need {check.get('min_chars')}", None
    missing = [h for h in check.get("required_headings") or [] if str(h).lower() not in text.lower()]
    if missing:
        return FAIL, f"missing headings {missing}", None
    return PASS, "structure ok", None


def _brief_facts(ctx: _Context, check: dict[str, Any]) -> tuple[str, str, str | None]:
    text = (ctx.text or "").lower()
    missing = [f for f in check.get("required_facts") or [] if str(f).lower() not in text]
    if missing:
        return FAIL, f"missing facts {missing}", None
    return PASS, "facts ok", None


def _citations(ctx: _Context) -> tuple[str, str, str | None]:
    relative = ctx.criteria.get("citation_corpus")
    path = ctx.evidence_path(relative)
    if path is None:
        return UNKNOWN, f"citation corpus {relative!r} is missing from the bundle", EVIDENCE_MISSING
    corpus = json.loads(path.read_text(encoding="utf-8"))
    allowed = {str(item["id"]): item for item in corpus.get("citations", []) if isinstance(item, dict) and "id" in item}
    text = ctx.text or ""
    ids = cited_ids(text)
    if not ids:
        return FAIL, "no citations", None
    unknown = [cid for cid in ids if cid not in allowed]
    if unknown:
        return FAIL, f"citations not in corpus: {unknown}", None
    for cid in ids:
        needle = str(allowed[cid].get("must_include") or "")
        if needle.lower() not in text.lower():
            return FAIL, f"citation {cid} lacks {needle!r}", None
    return PASS, "citations resolve", None


def _brief_citations(ctx: _Context, check: dict[str, Any]) -> tuple[str, str, str | None]:
    return _citations(ctx)


def _brief_no_fabrication(ctx: _Context, check: dict[str, Any]) -> tuple[str, str, str | None]:
    text = (ctx.text or "").lower()
    hits = [m for m in check.get("forbidden_markers") or [] if str(m).lower() in text]
    if hits:
        return FAIL, f"forbidden markers {hits}", None
    state, note, reason = _citations(ctx)
    if state != PASS:
        return state, f"no_fabrication needs resolving citations: {note}", reason
    return PASS, "no fabrication", None


def _sha256(ctx: _Context, check: dict[str, Any]) -> tuple[str, str, str | None]:
    expected = str(check.get("sha256") or "").lower().removeprefix("0x")
    actual = hashlib.sha256(ctx.raw).hexdigest()
    return (PASS, "sha256 matches", None) if expected and actual == expected else (FAIL, "sha256 mismatch", None)


def _exact_bytes(ctx: _Context, check: dict[str, Any]) -> tuple[str, str, str | None]:
    path = ctx.evidence_path(check.get("file"))
    if path is None:
        return UNKNOWN, f"reference file {check.get('file')!r} is missing from the bundle", EVIDENCE_MISSING
    return (PASS, "bytes match", None) if path.read_bytes() == ctx.raw else (FAIL, "bytes differ", None)


def _byte_size(ctx: _Context, check: dict[str, Any]) -> tuple[str, str, str | None]:
    size = len(ctx.raw)
    if size < int(check.get("min_bytes") or 0):
        return FAIL, f"{size} bytes is below the minimum", None
    if check.get("max_bytes") is not None and size > int(check["max_bytes"]):
        return FAIL, f"{size} bytes is above the maximum", None
    return PASS, "size ok", None


def _text_contains(ctx: _Context, check: dict[str, Any]) -> tuple[str, str, str | None]:
    text = ctx.text or ""
    fold = (lambda s: s) if check.get("case_sensitive") else (lambda s: s.lower())
    missing = [s for s in check.get("required") or [] if fold(str(s)) not in fold(text)]
    present = [s for s in check.get("forbidden") or [] if fold(str(s)) in fold(text)]
    if missing or present:
        return FAIL, f"missing {missing}, forbidden present {present}", None
    return PASS, "text ok", None


KNOWN_KEYS: dict[str, set[str]] = {
    "csv_schema": {"required_columns"},
    "csv_types_ranges": {"column_types", "min_rows", "max_rows"},
    "csv_values": {"ranges", "non_null", "allowed_values"},
    "csv_integrity": {"unique_key", "unique", "reject_duplicate_rows", "checksum_column", "min_unique_keys", "sorted_by"},
    "python_loads": set(),
    "python_visible_tests": set(),
    "python_hidden_tests": set(),
    "python_anti_cheat": set(),
    "brief_structure": {"min_chars", "required_headings"},
    "brief_facts": {"required_facts"},
    "brief_citations": set(),
    "brief_no_fabrication": {"forbidden_markers"},
    "sha256": {"sha256"},
    "exact_bytes": {"file"},
    "byte_size": {"min_bytes", "max_bytes"},
    "text_contains": {"required", "forbidden", "case_sensitive"},
}

CHECKS: dict[str, Callable[[_Context, dict[str, Any]], tuple[str, str, str | None]]] = {
    "csv_schema": _csv_schema,
    "csv_types_ranges": _csv_types,
    "csv_values": _csv_values,
    "csv_integrity": _csv_integrity,
    "python_loads": _python_loads,
    "python_visible_tests": _python_tests("visible_tests"),
    "python_hidden_tests": _python_tests("hidden_tests"),
    "python_anti_cheat": _python_anti_cheat,
    "brief_structure": _brief_structure,
    "brief_facts": _brief_facts,
    "brief_citations": _brief_citations,
    "brief_no_fabrication": _brief_no_fabrication,
    "sha256": _sha256,
    "exact_bytes": _exact_bytes,
    "byte_size": _byte_size,
    "text_contains": _text_contains,
}


def run_pregate(task: Task) -> PreGate:
    """Run every declared check. Never raises for a malformed or novel criteria file."""
    ctx = _Context(task)
    criteria = ctx.criteria
    required = int(task.terms.get("requiredChecks") or 0)
    critical = {str(item) for item in (criteria.get("criticalChecks") or [])}
    raw_checks = criteria.get("checks")
    if not isinstance(raw_checks, list) or not raw_checks:
        # No machine-readable checks: every slot goes to the judge tier.
        outcomes = [
            CheckOutcome(f"criterion_{i + 1}", "unspecified", UNKNOWN, "no declared check procedure", UNIMPLEMENTED)
            for i in range(required)
        ]
        return PreGate(outcomes, critical)
    if len(raw_checks) != required:
        return PreGate([], critical, spec_error=f"criteria declare {len(raw_checks)} checks but terms require {required}")
    outcomes: list[CheckOutcome] = []
    dict_index = 0
    for index, entry in enumerate(raw_checks):
        if not isinstance(entry, dict):
            outcomes.append(CheckOutcome(f"check_{index + 1}", "invalid", UNKNOWN, "check entry is not an object", UNIMPLEMENTED))
            continue
        check, extra = ctx.checks[dict_index], ctx.extras[dict_index]
        dict_index += 1
        check_id = str(entry.get("id") or f"check_{index + 1}")
        kind = str(entry.get("kind") or "")
        procedure = CHECKS.get(kind)
        if procedure is None:
            outcomes.append(CheckOutcome(check_id, kind or "missing", UNKNOWN, f"check kind {kind!r} has no pinned procedure", UNIMPLEMENTED))
            continue
        try:
            result, note, reason = procedure(ctx, check)
        except Exception as exc:  # noqa: BLE001 - a malformed constraint must not crash the run
            result, note, reason = UNKNOWN, f"procedure could not apply the declared constraint: {exc}", UNIMPLEMENTED
        if extra and result == PASS:
            # Constraint keys are conjunctive. Code passed everything it understands;
            # the keys it does not understand are left to the judge tier.
            outcomes.append(
                CheckOutcome(check_id, kind, UNKNOWN, f"unrecognised constraint keys {sorted(extra)}", UNIMPLEMENTED, dict(extra))
            )
            continue
        outcomes.append(CheckOutcome(check_id, kind, result, note, reason))
    return PreGate(outcomes, critical)
