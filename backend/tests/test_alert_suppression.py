import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from persistguard.alert_suppression import fingerprint, eligible


class SuppressionTests(unittest.TestCase):
    def test_stable_fingerprint_and_changed_evidence(self):
        a = {"findings":[{"path":"fixture", "score":50,"artifact_index":1,"baseline_job_id":"a"}], "rules":[]}
        b = {"findings":[{"path":"fixture", "score":50,"artifact_index":9,"baseline_job_id":"b"}], "rules":[]}
        self.assertEqual(fingerprint(a),fingerprint(b))
        b["findings"][0]["score"]=60
        self.assertNotEqual(fingerprint(a),fingerprint(b))

    def test_safety_and_expiry(self):
        now=datetime.now(timezone.utc)
        previous=SimpleNamespace(status="new",suppression_fingerprint="same",created_at=now)
        self.assertTrue(eligible(previous,"same","high",now+timedelta(hours=23),24))
        self.assertFalse(eligible(previous,"same","high",now+timedelta(hours=24),24))
        self.assertFalse(eligible(previous,"same","critical",now,24))
        self.assertFalse(eligible(previous,"changed","high",now,24))
        previous.status="resolved"
        self.assertFalse(eligible(previous,"same","high",now,24))
