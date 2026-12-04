import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch
from uuid import uuid4

from fastapi import HTTPException
from persistguard.api import (
    RuleDraftTest,
    RuleSample,
    delete_detection_rule,
    matched_sample_indices,
    preview_detection_rule,
)


class RuleDraftPreviewTests(unittest.TestCase):
    def test_draft_preview_returns_only_matching_sample_indexes(self):
        draft = RuleDraftTest(
            name="Preview service rule",
            source="services",
            field="command",
            pattern="fixture-agent.exe",
            score=40,
            samples=[
                RuleSample(path="Updater", command="C:\\Fixtures\\fixture-agent.exe"),
                RuleSample(path="Ordinary", command="C:\\Windows\\ordinary.exe"),
            ],
        )

        self.assertEqual(matched_sample_indices(draft, draft.samples), [0])

    def test_draft_preview_supports_path_matches_and_no_match_results(self):
        draft = RuleDraftTest(
            name="Preview startup path rule",
            source="startup_folders",
            field="path",
            pattern="AppData\\Roaming\\PersistGuard",
            score=25,
            samples=[
                RuleSample(
                    path="C:\\Users\\Analyst\\AppData\\Roaming\\PersistGuard\\agent.exe"
                ),
                RuleSample(path="C:\\Windows\\System32\\notepad.exe"),
            ],
        )

        self.assertEqual(matched_sample_indices(draft, draft.samples), [0])
        self.assertEqual(
            matched_sample_indices(
                draft, [RuleSample(path="C:\\Windows\\System32\\notepad.exe")]
            ),
            [],
        )

    def test_preview_endpoint_is_non_persistent_and_records_audit(self):
        draft = RuleDraftTest(
            name="Preview service rule",
            source="services",
            field="command",
            pattern="fixture-agent.exe",
            score=40,
            samples=[
                RuleSample(path="Updater", command="C:\\Fixtures\\fixture-agent.exe")
            ],
        )
        user, session = SimpleNamespace(), Mock()

        with (
            patch("persistguard.api.require_admin"),
            patch("persistguard.api.commit_audit_event") as audit,
        ):
            result = preview_detection_rule(draft, user, session)

        self.assertEqual(result.matched_indices, [0])
        session.add.assert_not_called()
        session.delete.assert_not_called()
        audit.assert_called_once_with(session, user, "detection_rules.test_draft", 200)

    def test_delete_endpoint_rejects_enabled_rule_without_deleting(self):
        rule_id, user, session = uuid4(), SimpleNamespace(), Mock()

        with (
            patch(
                "persistguard.api.rule_for_update",
                return_value=SimpleNamespace(enabled=True),
            ),
            patch("persistguard.api.commit_audit_event"),
            self.assertRaises(HTTPException) as error,
        ):
            delete_detection_rule(rule_id, user, session, revision=1)

        self.assertEqual(error.exception.status_code, 409)
        session.delete.assert_not_called()
        session.flush.assert_not_called()

    def test_delete_endpoint_audits_disabled_rule_after_flush(self):
        rule_id, user, session = uuid4(), SimpleNamespace(), Mock()
        rule = SimpleNamespace(enabled=False)

        with (
            patch("persistguard.api.rule_for_update", return_value=rule),
            patch("persistguard.api.commit_audit_event") as audit,
        ):
            result = delete_detection_rule(rule_id, user, session, revision=7)

        self.assertEqual(result, {"deleted": True})
        session.delete.assert_called_once_with(rule)
        session.flush.assert_called_once_with()
        audit.assert_called_once_with(
            session, user, "detection_rules.delete", 200, target_id=rule_id
        )
