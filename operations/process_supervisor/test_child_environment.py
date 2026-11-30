"""Permanent tests for restricted child environments."""

import unittest

from .child_environment import (
    ALLOWED_ENVIRONMENT,
    build_child_environment,
)


class ChildEnvironmentTests(unittest.TestCase):

    def setUp(self):
        self.source = {
            "SystemRoot": r"C:\Windows",
            "LOCALAPPDATA": r"C:\Fixture\Local",
            "ProgramFiles": r"C:\Program Files",
        }

    def test_env01_required_values(self):
        result = build_child_environment(self.source)
        self.assertEqual(len(result), 3)

    def test_env02_normalized_names(self):
        result = build_child_environment(self.source)
        self.assertIn("SYSTEMROOT", result)

    def test_env03_source_not_modified(self):
        before = dict(self.source)
        build_child_environment(self.source)
        self.assertEqual(self.source, before)

    def test_env04_database_overrides_removed(self):
        self.source.update({
            "PGPASSWORD": "synthetic",
            "PGHOST": "synthetic",
            "DATABASE_URL": "synthetic",
            "PERSISTGUARD_DATABASE_URL": "synthetic",
        })
        result = build_child_environment(self.source)
        self.assertEqual(len(result), 3)

    def test_env05_python_overrides_removed(self):
        self.source.update({
            "PYTHONPATH": "synthetic",
            "PYTHONHOME": "synthetic",
            "PYTHONSTARTUP": "synthetic",
        })
        result = build_child_environment(self.source)
        self.assertEqual(len(result), 3)

    def test_env06_execution_overrides_removed(self):
        self.source.update({
            "PATH": "synthetic",
            "PSModulePath": "synthetic",
            "COMSPEC": "synthetic",
            "UVICORN_HOST": "synthetic",
        })
        result = build_child_environment(self.source)
        self.assertEqual(len(result), 3)

    def test_env07_unknown_names_removed(self):
        self.source["UNKNOWN_SECRET"] = "synthetic"
        result = build_child_environment(self.source)
        self.assertNotIn("UNKNOWN_SECRET", result)

    def test_env08_missing_required_value(self):
        del self.source["LOCALAPPDATA"]
        with self.assertRaises(ValueError):
            build_child_environment(self.source)

    def test_env09_duplicate_case_rejected(self):
        self.source["SYSTEMROOT"] = r"C:\Other"
        with self.assertRaises(ValueError):
            build_child_environment(self.source)

    def test_env10_invalid_values_rejected(self):
        for value in ("", " ", None, "bad\x00value"):
            with self.subTest(value=value):
                self.source["LOCALAPPDATA"] = value
                with self.assertRaises(ValueError):
                    build_child_environment(self.source)

    def test_env11_invalid_mapping_rejected(self):
        with self.assertRaises(ValueError):
            build_child_environment(None)

    def test_env12_exact_allowlist(self):
        source = {
            name: "fixture"
            for name in ALLOWED_ENVIRONMENT
        }
        source["UNAPPROVED"] = "fixture"
        result = build_child_environment(source)
        self.assertEqual(
            set(result),
            ALLOWED_ENVIRONMENT,
        )


if __name__ == "__main__":
    unittest.main()
