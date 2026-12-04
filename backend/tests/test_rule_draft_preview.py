from types import SimpleNamespace
from unittest.mock import Mock
from uuid import uuid4

import pytest
from fastapi import HTTPException
from persistguard.api import (
    RuleDraftTest,
    RuleSample,
    delete_detection_rule,
    matched_sample_indices,
    preview_detection_rule,
)


def test_draft_preview_returns_only_matching_sample_indexes():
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

    assert matched_sample_indices(draft, draft.samples) == [0]


def test_draft_preview_supports_path_matches_and_no_match_results():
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

    assert matched_sample_indices(draft, draft.samples) == [0]
    assert (
        matched_sample_indices(
            draft, [RuleSample(path="C:\\Windows\\System32\\notepad.exe")]
        )
        == []
    )


def test_preview_endpoint_is_non_persistent_and_records_audit(monkeypatch):
    draft = RuleDraftTest(
        name="Preview service rule",
        source="services",
        field="command",
        pattern="fixture-agent.exe",
        score=40,
        samples=[RuleSample(path="Updater", command="C:\\Fixtures\\fixture-agent.exe")],
    )
    user, session = SimpleNamespace(), Mock()
    audit = Mock()
    monkeypatch.setattr("persistguard.api.require_admin", Mock())
    monkeypatch.setattr("persistguard.api.commit_audit_event", audit)

    result = preview_detection_rule(draft, user, session)

    assert result.matched_indices == [0]
    session.add.assert_not_called()
    session.delete.assert_not_called()
    audit.assert_called_once_with(session, user, "detection_rules.test_draft", 200)


def test_delete_endpoint_rejects_enabled_rule_without_deleting(monkeypatch):
    rule_id, user, session = uuid4(), SimpleNamespace(), Mock()
    monkeypatch.setattr(
        "persistguard.api.rule_for_update", lambda *args: SimpleNamespace(enabled=True)
    )
    monkeypatch.setattr("persistguard.api.commit_audit_event", Mock())

    with pytest.raises(HTTPException) as error:
        delete_detection_rule(rule_id, user, session, revision=1)

    assert error.value.status_code == 409
    session.delete.assert_not_called()
    session.flush.assert_not_called()


def test_delete_endpoint_audits_disabled_rule_after_flush(monkeypatch):
    rule_id, user, session = uuid4(), SimpleNamespace(), Mock()
    rule = SimpleNamespace(enabled=False)
    audit = Mock()
    monkeypatch.setattr("persistguard.api.rule_for_update", lambda *args: rule)
    monkeypatch.setattr("persistguard.api.commit_audit_event", audit)

    result = delete_detection_rule(rule_id, user, session, revision=7)

    assert result == {"deleted": True}
    session.delete.assert_called_once_with(rule)
    session.flush.assert_called_once_with()
    audit.assert_called_once_with(
        session, user, "detection_rules.delete", 200, target_id=rule_id
    )
