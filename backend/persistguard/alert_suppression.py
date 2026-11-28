"""Conservative scan-level duplicate matching; never changes scoring."""
import json
from hashlib import sha256
from datetime import timedelta


def fingerprint(evidence):
    def canonical(value):
        return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    findings = [
        {key: value for key, value in row.items()
         if key not in ("baseline_job_id", "artifact_index", "fingerprint")}
        for row in evidence["findings"]
    ]
    payload = {**evidence, "findings": sorted(findings, key=canonical)}
    return sha256(canonical(payload).encode("utf-8")).hexdigest()


def eligible(previous, current_fingerprint, severity, now, hours):
    return (previous is not None and severity != "critical"
            and previous.status != "resolved"
            and previous.suppression_fingerprint == current_fingerprint
            and previous.created_at <= now < previous.created_at + timedelta(hours=hours))
