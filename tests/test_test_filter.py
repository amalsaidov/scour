"""Unit tests for the test-source finding filter (pure, no clone needed)."""
import unittest

from scour.analyze import is_test_path, drop_test_findings


class TestIsTestPath(unittest.TestCase):
    def test_test_segments(self):
        for p in (
            "src/test/java/com/x/FooTest.java",
            "/var/folders/T/scour-ab/repo/src/test/java/A.java",
            "foo/tests/bar.go",
            "pkg/testdata/x.go",
            "a/__tests__/b.js",
            "x/fixtures/y.java",
        ):
            self.assertTrue(is_test_path(p), p)

    def test_test_file_conventions(self):
        for p in ("a/FooTest.java", "a/FooTests.java", "a/FooIT.java",
                  "pkg/thing_test.go", "mod/test_thing.py", "mod/thing_test.py"):
            self.assertTrue(is_test_path(p), p)

    def test_non_test_lookalikes(self):
        for p in (
            "src/main/java/com/x/Foo.java",
            "release/latest/Foo.java",   # 'latest' != 'test'
            "game/contest.go",           # 'contest' != 'test'
            "cmd/main.go",
            "src/foo.rs",
        ):
            self.assertFalse(is_test_path(p), p)

    def test_empty_is_not_test(self):
        self.assertFalse(is_test_path(""))
        self.assertFalse(is_test_path(None))


class TestDropTestFindings(unittest.TestCase):
    def _f(self, rule, file):
        return {"rule": rule, "file": file, "line": 1, "category": "x", "severity": 8}

    def test_drops_noisy_rules_in_tests(self):
        findings = [
            self._f("pmd:EqualsNull", "src/test/java/AgentProxyEqualsTest.java"),
            self._f("bugminer:format-arg-mismatch", "pkg/foo_test.go"),
        ]
        self.assertEqual(drop_test_findings(findings), [])

    def test_keeps_noisy_rules_in_main(self):
        findings = [
            self._f("pmd:UseEqualsToCompareStrings", "src/main/java/A.java"),
            self._f("bugminer:go-pointer-copy-mutate", "pkg/foo.go"),
        ]
        self.assertEqual(len(drop_test_findings(findings)), 2)

    def test_keeps_native_even_in_tests(self):
        # clippy / go-vet are genuine compiler/vet diagnostics; never dropped
        findings = [
            self._f("clippy::eq_op", "tests/it.rs"),
            self._f("vet:printf", "pkg/foo_test.go"),
        ]
        self.assertEqual(len(drop_test_findings(findings)), 2)


if __name__ == "__main__":
    unittest.main()
