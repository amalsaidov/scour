"""Unit tests for cargo cache/build isolation during Rust analysis."""
import os
import unittest

from scour.analyze import rust_isolated_env


class TestRustIsolatedEnv(unittest.TestCase):
    def test_cargo_home_and_target_under_clone(self):
        path = "/tmp/scour-xyz/repo"
        env = rust_isolated_env(path, base_env={"PATH": "/usr/bin"})
        self.assertEqual(env["CARGO_HOME"], os.path.join(path, ".scour-cargo"))
        self.assertEqual(env["CARGO_TARGET_DIR"], os.path.join(path, ".scour-target"))
        # both live under the throwaway clone, so cleanup() reclaims them
        self.assertTrue(env["CARGO_HOME"].startswith(path))
        self.assertTrue(env["CARGO_TARGET_DIR"].startswith(path))

    def test_preserves_base_env(self):
        env = rust_isolated_env("/tmp/c", base_env={"PATH": "/usr/bin", "FOO": "bar"})
        self.assertEqual(env["PATH"], "/usr/bin")
        self.assertEqual(env["FOO"], "bar")

    def test_does_not_mutate_process_environ(self):
        before = dict(os.environ)
        rust_isolated_env("/tmp/c")  # defaults to copying os.environ
        self.assertNotIn("CARGO_HOME", os.environ.keys() - before.keys())
        self.assertEqual(dict(os.environ), before)


if __name__ == "__main__":
    unittest.main()
