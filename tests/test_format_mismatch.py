"""Regression tests for the bugminer:format-arg-mismatch detector.

Two guarantees, proven together:
  * known false-positive shapes produce NO finding (precision), and
  * genuine mismatches are STILL flagged (recall is not sacrificed).

The detector is pure (source string in, finding dicts out), so no clone is
needed. The walker test covers the test-path skip (FP class 1).
"""
import os
import tempfile
import unittest

from scour.analyze import analyze_formats, _is_format_test_path
from scour.detectors.format_mismatch import scan, RULE


def n(src, fname):
    return len(scan(src, fname))


class TestNoFalsePositives(unittest.TestCase):
    """Each of these is a legitimate shape that must NOT be flagged."""

    # ---- class 6: format call sitting inside a comment --------------------
    def test_java_line_comment(self):
        self.assertEqual(n('// String.format("%s %s", x);\nint a = 1;\n', "A.java"), 0)

    def test_java_block_comment(self):
        self.assertEqual(n('/* log.error("{} {}", a); */\nint a = 1;\n', "A.java"), 0)

    def test_go_line_comment(self):
        self.assertEqual(n('// fmt.Sprintf("%s %s", one)\nvar x int\n', "a.go"), 0)

    def test_py_hash_comment(self):
        self.assertEqual(n('# "{} {}".format(x)\ny = 1\n', "a.py"), 0)

    def test_comment_does_not_eat_string_url(self):
        # a `//` inside a string literal must NOT be treated as a comment
        self.assertEqual(n('fmt.Sprintf("http://%s/x", host)\n', "a.go"), 0)

    def test_hash_inside_py_string_is_not_comment(self):
        # the `#` is inside the literal, so it must not start a comment that
        # would swallow `.format(c)` and change the arg count.
        self.assertEqual(n('"value {} #tag".format(c)\n', "a.py"), 0)

    # ---- class 4: Python splat / kwargs forwarding ------------------------
    def test_py_star_args(self):
        self.assertEqual(n('"{} {}".format(*args)\n', "a.py"), 0)

    def test_py_kwargs(self):
        self.assertEqual(n('"{} {}".format(**kw)\n', "a.py"), 0)

    def test_py_mixed_trailing_splat(self):
        self.assertEqual(n('"{} {}".format(a, *rest)\n', "a.py"), 0)

    # ---- class 3: Python escaped braces & non-{} formatting ---------------
    def test_py_escaped_braces(self):
        self.assertEqual(n('"{{}} {}".format(x)\n', "a.py"), 0)

    def test_py_fstring_not_scanned(self):
        self.assertEqual(n('x = f"{a} {b} {c}"\n', "a.py"), 0)

    def test_py_percent_not_scanned(self):
        self.assertEqual(n('"%s %s %s" % (a, b)\n', "a.py"), 0)

    # ---- class 2: slf4j trailing Throwable --------------------------------
    def test_slf4j_trailing_throwable(self):
        self.assertEqual(n('log.error("load failed for {}", id, ex);\n', "A.java"), 0)

    def test_slf4j_exact_match(self):
        self.assertEqual(n('logger.info("{} of {}", a, b);\n', "A.java"), 0)

    # ---- class 5: escapes, no-arg verbs, positional reuse -----------------
    def test_java_literal_percent(self):
        self.assertEqual(n('String.format("100%% done: %s", x);\n', "A.java"), 0)

    def test_java_newline_verb(self):
        self.assertEqual(n('String.format("%s%n", x);\n', "A.java"), 0)

    def test_java_positional_reuse(self):
        self.assertEqual(n('String.format("%1$s %2$s %1$s", a, b);\n', "A.java"), 0)

    def test_java_angle_reuse(self):
        self.assertEqual(n('String.format("%s %<s", a);\n', "A.java"), 0)

    def test_go_explicit_index(self):
        self.assertEqual(n('fmt.Sprintf("%[2]d %[1]d", a, b)\n', "a.go"), 0)

    def test_go_star_width(self):
        self.assertEqual(n('fmt.Sprintf("%*d", width, val)\n', "a.go"), 0)

    def test_java_datetime_verb(self):
        self.assertEqual(n('String.format("%tY-%<tm", when);\n', "A.java"), 0)

    # ---- class 6 (concat) + variable format strings -----------------------
    def test_concatenated_format_skipped(self):
        self.assertEqual(n('String.format("%s " + suffix, a, b);\n', "A.java"), 0)

    def test_variable_format_skipped(self):
        self.assertEqual(n('String.format(fmt, a, b);\n', "A.java"), 0)

    def test_go_varargs_spread_skipped(self):
        self.assertEqual(n('fmt.Sprintf("%s %s", xs...)\n', "a.go"), 0)


class TestTruePositivesStillFire(unittest.TestCase):
    """Genuine mismatches must still be reported."""

    def test_java_too_few(self):
        f = scan('String.format("%s %s", onlyOne);\n', "A.java")
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0]["rule"], RULE)
        self.assertEqual(f[0]["category"], "correctness")

    def test_braces_passed_to_string_format(self):
        # slf4j-style {} accidentally handed to String.format: 0 % verbs, 2 args
        self.assertEqual(n('String.format("{} {}", a, b);\n', "A.java"), 1)

    def test_go_too_few(self):
        self.assertEqual(n('fmt.Errorf("%s %s happened", one)\n', "a.go"), 1)

    def test_go_too_many(self):
        self.assertEqual(n('fmt.Printf("%s\\n", a, b)\n', "a.go"), 1)

    def test_slf4j_too_few(self):
        self.assertEqual(n('log.info("{} {} {}", a, b);\n', "A.java"), 1)

    def test_slf4j_too_many_beyond_throwable(self):
        # two extra args beyond the single legal trailing cause -> flagged
        self.assertEqual(n('log.warn("{}", a, b, c);\n', "A.java"), 1)

    def test_py_too_few(self):
        self.assertEqual(n('"{} {}".format(a)\n', "a.py"), 1)

    def test_real_sample_five_s_three_args(self):
        self.assertEqual(
            n('String.format("%s %s %s %s %s", a, b, c);\n', "A.java"), 1)


class TestTestPathSkip(unittest.TestCase):
    """FP class 1: findings in test trees/files are skipped for this rule."""

    def test_path_classifier(self):
        for p in ("src/test/java/com/x/FooTest.java", "pkg/thing_test.go",
                  "mod/test_thing.py", "a/FormatConformanceTest.java",
                  "x/testdata/bad.go", "y/fixtures/z.py"):
            self.assertTrue(_is_format_test_path(p), p)
        for p in ("src/main/java/com/x/Foo.java", "cmd/main.go",
                  "release/latest/Foo.java", "game/contest.go"):
            self.assertFalse(_is_format_test_path(p), p)

    def test_walker_skips_tests_keeps_main(self):
        with tempfile.TemporaryDirectory() as d:
            main_dir = os.path.join(d, "src", "main", "java")
            test_dir = os.path.join(d, "src", "test", "java")
            os.makedirs(main_dir)
            os.makedirs(test_dir)
            bug = 'class X { void m() { String.format("%s %s", only); } }\n'
            with open(os.path.join(main_dir, "X.java"), "w") as fh:
                fh.write(bug)
            with open(os.path.join(test_dir, "XTest.java"), "w") as fh:
                fh.write(bug)
            findings = analyze_formats(d)
            self.assertEqual(len(findings), 1)
            self.assertTrue(findings[0]["file"].endswith("X.java"))
            self.assertNotIn("test", findings[0]["file"].lower())


if __name__ == "__main__":
    unittest.main()
