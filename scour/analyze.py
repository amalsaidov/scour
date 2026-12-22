"""Deterministic analysis: clone, detect language, run static analyzers, parse high-signal findings. No LLM."""
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path

# clippy "correctness" group (deny-by-default): these flag genuine bugs, not style.
CORRECTNESS_LINTS = {
    "absurd_extreme_comparisons", "almost_swapped", "approx_constant", "async_yields_async",
    "bad_bit_mask", "cast_slice_different_sizes", "char_lit_as_u8", "cmp_nan",
    "deprecated_semver", "derive_ord_xor_partial_ord", "derived_hash_with_manual_eq",
    "eq_op", "erasing_op", "ifs_same_cond", "ineffective_bit_mask", "infinite_iter",
    "inherent_to_string_shadow_display", "invalid_null_ptr_usage", "invalid_regex",
    "invalid_utf8_in_unchecked", "iter_next_loop", "iterator_step_by_zero",
    "let_underscore_lock", "match_str_case_mismatch", "mem_replace_with_uninit",
    "min_max", "mistyped_literal_suffixes", "modulo_one", "mut_from_ref",
    "never_loop", "non_octal_unix_permissions", "nonsensical_open_options",
    "not_unsafe_ptr_arg_deref", "out_of_bounds_indexing", "overly_complex_bool_expr",
    "panicking_unwrap", "possible_missing_comma", "read_line_without_trim",
    "recursive_format_impl", "redundant_comparisons", "reversed_empty_ranges",
    "self_assignment", "serde_api_misuse", "size_of_in_element_count",
    "suspicious_splitn", "transmute_null_to_fn", "transmuting_null", "undropped_manually_drops",
    "uninit_assumed_init", "uninit_vec", "unit_cmp", "unit_return_expecting_ord",
    "unsound_collection_transmute", "unused_io_amount", "useless_attribute",
    "vec_resize_to_zero", "while_immutable_condition", "wrong_transmute",
    "zst_offset", "invalid_atomic_ordering", "cast_ref_to_mut", "clone_double_ref",
}
SUSPICIOUS_LINTS = {
    "suspicious_arithmetic_impl", "suspicious_assignment_formatting", "suspicious_else_formatting",
    "suspicious_map", "suspicious_op_assign_impl", "suspicious_unary_op_formatting",
    "empty_loop", "float_equality_without_abs", "double_comparisons", "drop_copy", "forget_copy",
}


def run(cmd, cwd=None, timeout=900):
    try:
        return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return None


def shallow_clone(full_name, dest):
    url = f"https://github.com/{full_name}.git"
    r = run(["git", "clone", "--depth", "1", url, dest], timeout=300)
    return r is not None and r.returncode == 0


def detect_lang(path):
    p = Path(path)
    if (p / "Cargo.toml").exists():
        return "rust"
    if (p / "go.mod").exists():
        return "go"
    # search a couple of levels down for workspace members / nested modules
    for depth_glob in ("*/Cargo.toml", "*/*/Cargo.toml"):
        if any(p.glob(depth_glob)):
            return "rust"
    for depth_glob in ("*/go.mod", "*/*/go.mod"):
        if any(p.glob(depth_glob)):
            return "go"
    # Java: a build file, or any .java source anywhere
    for marker in ("pom.xml", "build.gradle", "build.gradle.kts", "settings.gradle"):
        if (p / marker).exists() or any(p.glob(f"*/{marker}")):
            return "java"
    try:
        next(p.rglob("*.java"))
        return "java"
    except StopIteration:
        pass
    return None


def _pmd_bin():
    """Locate the PMD executable: PATH, then ~/tools, then $PMD_HOME."""
    import shutil
    found = shutil.which("pmd")
    if found:
        return found
    for base in (Path.home() / "tools", Path("/opt"), Path.home() / ".local"):
        for c in base.glob("pmd-bin*/**/bin/pmd"):
            return str(c)
        for c in base.glob("**/pmd-bin-*/bin/pmd"):
            return str(c)
    env = os.environ.get("PMD_HOME")
    if env and (Path(env) / "bin" / "pmd").exists():
        return str(Path(env) / "bin" / "pmd")
    return None


# PMD rules that indicate a GENUINE bug (not style/maintainability). Curated allowlist so
# Java findings stay high-precision, like the clippy-correctness filter for Rust.
PMD_BUG_RULES = {
    "CloseResource", "CompareObjectsWithEquals", "UseEqualsToCompareStrings",
    "BrokenNullCheck", "MisplacedNullCheck", "UnusedNullCheckInEquals",
    "EmptyCatchBlock", "EmptyIfStmt", "EmptyWhileStmt", "EmptyFinallyBlock",
    "EmptySynchronizedBlock", "EmptyStatementNotInLoop", "EmptyTryBlock",
    "ReturnFromFinallyBlock", "UnconditionalIfStatement", "JumbledIncrementer",
    "DontCallThreadRun", "DoubleCheckedLocking", "AvoidCallingFinalize",
    "FinalizeDoesNotCallSuperFinalize", "FinalizeOnlyCallsSuperFinalize",
    "OverrideBothEqualsAndHashcode", "UselessOperationOnImmutable",
    "ClassCastExceptionWithToArray", "AvoidDecimalLiteralsInBigDecimalConstructor",
    "BigIntegerInstantiation", "CheckSkipResult", "DontUseFloatTypeForLoopIndices",
    "BadComparison", "ComparisonWithNaN", "EqualsNull", "NonCaseLabelInSwitchStatement",
    "SuspiciousEqualsMethodName", "SuspiciousHashcodeMethodName", "SuspiciousOctalEscape",
    "UnnecessaryConversionTemporary", "InstantiationToGetClass", "IdempotentOperations",
    "AvoidUsingOctalValues", "AvoidMultipleUnaryOperators", "AvoidAssertAsIdentifier",
    "AvoidEnumAsIdentifier", "MisplacedNullCheck", "InvalidLogMessageFormat",
    "MoreThanOneLogger", "AvoidBranchingStatementAsLastInLoop", "CheckResultSet",
    "DoNotCallGarbageCollectionExplicitly", "DoNotExtendJavaLangThrowable",
    "DoNotThrowExceptionInFinally", "AvoidLosingExceptionInformation",
    "UseLocaleWithCaseConversions", "UselessOperationOnImmutable",
    "ProperCloneImplementation", "CloneMethodMustImplementCloneable",
    "CloneMethodReturnTypeMustMatchClassName", "ArrayIsStoredDirectly",
    "MethodReturnsInternalArray", "ConstructorCallsOverridableMethod",
}


def parse_pmd(stdout):
    """Parse `pmd check -f json` into high-signal findings, keeping only genuine-bug rules.
    Pure, unit-testable."""
    findings = []
    try:
        data = json.loads(stdout)
    except (json.JSONDecodeError, TypeError):
        return findings
    for fileobj in data.get("files", []):
        fname = fileobj.get("filename", "")
        for v in fileobj.get("violations", []):
            rule = v.get("rule", "")
            if rule not in PMD_BUG_RULES:
                continue  # drop style/maintainability noise — keep precision high
            findings.append({
                "file": fname,
                "line": v.get("beginline", 0),
                "rule": f"pmd:{rule}",
                "category": "errorprone",
                "severity": 8,
                "message": (v.get("description") or "").strip(),
            })
    return findings


def analyze_java(path):
    """Run PMD's error-prone ruleset over Java sources (no build needed) and parse."""
    pmd = _pmd_bin()
    if not pmd:
        return []
    r = run([pmd, "check", "-d", path,
             "-R", "category/java/errorprone.xml,category/java/multithreading.xml",
             "-f", "json", "--no-progress", "--no-cache"], timeout=1200)
    if r is None or not r.stdout.strip():
        return []
    return parse_pmd(r.stdout)


def _module_dir(path, marker):
    """Return the dir containing the given marker file (root or nearest nested)."""
    p = Path(path)
    if (p / marker).exists():
        return str(p)
    for g in (f"*/{marker}", f"*/*/{marker}"):
        for m in p.glob(g):
            return str(m.parent)
    return str(p)


def parse_clippy(stdout):
    """Parse `cargo clippy --message-format=json` output into high-signal findings.
    Pure function (no subprocess) so it is unit-testable."""
    findings = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if obj.get("reason") != "compiler-message":
            continue
        msg = obj.get("message") or {}
        code = (msg.get("code") or {}).get("code") or ""
        level = msg.get("level") or ""
        if level not in ("warning", "error"):
            continue
        lint = code.split("::")[-1] if code.startswith("clippy::") else code
        if lint in CORRECTNESS_LINTS:
            cat, sev = "correctness", 9
        elif lint in SUSPICIOUS_LINTS:
            cat, sev = "suspicious", 6
        else:
            continue  # drop style/pedantic/unknown — minimize false positives
        spans = msg.get("spans") or []
        prim = next((s for s in spans if s.get("is_primary")), spans[0] if spans else None)
        if not prim:
            continue
        findings.append({
            "file": prim.get("file_name", ""),
            "line": prim.get("line_start", 0),
            "rule": code or lint,
            "category": cat,
            "severity": sev,
            "message": (msg.get("message") or "").strip(),
        })
    return findings


def analyze_rust(path):
    """Run clippy in `path` and parse. Returns high-signal findings."""
    r = run(["cargo", "clippy", "--message-format=json", "--quiet",
             "--", "-W", "clippy::correctness", "-W", "clippy::suspicious"],
            cwd=path, timeout=1200)
    if r is None:
        return []
    return parse_clippy(r.stdout)


def parse_go_vet(buf):
    """Parse `go vet -json` output (concatenated JSON objects) into findings.
    Pure function (no subprocess) so it is unit-testable."""
    findings = []
    dec = json.JSONDecoder()
    i = 0
    s = buf.strip()
    while i < len(s):
        s2 = s[i:].lstrip()
        if not s2.startswith("{"):
            break
        try:
            obj, off = dec.raw_decode(s2)
        except json.JSONDecodeError:
            break
        i = len(s) - len(s2) + off
        for pkg, analyzers in obj.items():
            if not isinstance(analyzers, dict):
                continue
            for analyzer, diags in analyzers.items():
                if not isinstance(diags, list):
                    continue
                for d in diags:
                    posn = d.get("posn", "")
                    file, _, rest = posn.partition(":")
                    line = 0
                    if rest:
                        try:
                            line = int(rest.split(":")[0])
                        except ValueError:
                            pass
                    findings.append({
                        "file": file,
                        "line": line,
                        "rule": f"vet:{analyzer}",
                        "category": "vet",
                        "severity": 7,
                        "message": d.get("message", "").strip(),
                    })
    return findings


def analyze_go(path):
    """Run `go vet -json` in `path` and parse. Returns findings."""
    r = run(["go", "vet", "-json", "./..."], cwd=path, timeout=900)
    if r is None:
        return []
    return parse_go_vet(r.stderr)


# --------------------------------------------------------------------------- #
# bugminer adapter — deterministic correctness-bug detectors (go / java / py). #
# Run alongside scour's native style analyzers so one clone yields both.       #
# --------------------------------------------------------------------------- #
# bugminer severity (string) -> scour severity (int; higher = more likely bug).
BUGMINER_SEVERITY = {"high": 9, "medium": 7, "low": 5}


def map_bugminer_findings(items):
    """Map bugminer Finding objects to scour-shaped finding dicts. Pure/testable.

    Each item needs `.file .line .pattern .severity .evidence .why`.
    Emits category='correctness', rule='bugminer:<detector>', mapped severity.
    """
    out = []
    for f in items:
        out.append({
            "file": getattr(f, "file", "") or "",
            "line": getattr(f, "line", 0) or 0,
            "rule": f"bugminer:{getattr(f, 'pattern', 'unknown')}",
            "category": "correctness",
            "severity": BUGMINER_SEVERITY.get(getattr(f, "severity", ""), 6),
            "message": (getattr(f, "why", "") or getattr(f, "evidence", "")
                        or "").strip(),
        })
    return out


def analyze_bugminer(path):
    """Run bugminer's correctness detectors over a cloned repo.

    bugminer is a sibling stdlib tool (~/bugminer); we import its engine
    in-process. If it is unavailable or errors, we degrade to [] so scour's
    native analyzers are never affected.
    """
    try:
        import sys
        bm = str(Path.home() / "bugminer")
        if bm not in sys.path:
            sys.path.insert(0, bm)
        from bugminer.engine import scan_path
    except Exception:
        return []
    try:
        return map_bugminer_findings(scan_path(path))
    except Exception:
        return []


def _dedup_findings(findings):
    """Drop exact (file, line, rule) duplicates while preserving order."""
    seen, out = set(), []
    for f in findings:
        key = (f.get("file"), f.get("line"), f.get("rule"))
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out


# --------------------------------------------------------------------------- #
# Test-source filter. Findings located in test trees are the dominant false-   #
# positive source for the heuristic (bugminer:*) and PMD (pmd:*) families:      #
# e.g. equals(null) contract tests, == identity checks in test fixtures. They  #
# are also rarely worth a PR. Native clippy/go-vet (genuine compiler/vet        #
# diagnostics) are kept even in tests. Pure + unit-testable.                    #
# --------------------------------------------------------------------------- #
_TEST_PATH_RE = re.compile(r"(^|/)(tests?|testing|__tests__|testdata|fixtures?)(/|$)",
                           re.IGNORECASE)
_NOISY_RULE_PREFIXES = ("pmd:", "bugminer:")


def is_test_path(file):
    """True when the path lives under a test source tree or is a test file.

    Matches a ``test``/``tests`` path segment (``src/test/``, ``/tests/``…),
    and language test-file conventions (``*Test.java``/``*Tests.java``,
    ``*_test.go``, ``test_*.py``/``*_test.py``). Does not match look-alikes
    such as ``/latest/`` or ``contest`` (the segment must equal ``test``).
    """
    f = (file or "").replace("\\", "/")
    if _TEST_PATH_RE.search(f):
        return True
    base = f.rsplit("/", 1)[-1]
    if base.endswith(("Test.java", "Tests.java", "TestCase.java", "IT.java")):
        return True
    if base.endswith("_test.go"):
        return True
    if base.endswith("_test.py") or (base.startswith("test_") and base.endswith(".py")):
        return True
    return False


def drop_test_findings(findings):
    """Remove test-located findings for the FP-prone rule families (pmd:*,
    bugminer:*). Keeps native clippy/go-vet findings untouched. Pure."""
    out = []
    for f in findings:
        if f.get("rule", "").startswith(_NOISY_RULE_PREFIXES) \
                and is_test_path(f.get("file", "")):
            continue
        out.append(f)
    return out


def analyze_repo(full_name):
    """Clone + analyze. Always returns (commit_sha, findings, lang, error, tmp).

    Runs the native style analyzer for the detected language AND bugminer's
    correctness detectors, so one clone produces both finding kinds.
    """
    tmp = tempfile.mkdtemp(prefix="scour-")
    dest = os.path.join(tmp, "repo")
    if not shallow_clone(full_name, dest):
        return None, [], None, "clone-failed", tmp
    sha = ""
    r = run(["git", "rev-parse", "HEAD"], cwd=dest)
    if r and r.returncode == 0:
        sha = r.stdout.strip()
    lang = detect_lang(dest)
    native = []
    if lang == "rust":
        native = analyze_rust(_module_dir(dest, "Cargo.toml"))
    elif lang == "go":
        native = analyze_go(_module_dir(dest, "go.mod"))
    elif lang == "java":
        native = analyze_java(dest)
    # bugminer runs on ANY clone (go/java/python), regardless of detected lang.
    correctness = analyze_bugminer(dest)
    findings = drop_test_findings(_dedup_findings(native + correctness))
    if not findings and lang not in ("rust", "go", "java"):
        # nothing native-supported and bugminer found nothing
        return sha, [], lang, "unsupported-lang", tmp
    return sha, findings, lang, None, tmp


def cleanup(tmp):
    subprocess.run(["rm", "-rf", tmp], timeout=60)
