"""Unit tests for the Case Workspace API router."""

import pytest
from fastapi.testclient import TestClient

from src.api.app import app


@pytest.fixture
def client():
    return TestClient(app)


def test_list_cases_empty(client, monkeypatch, tmp_path):
    monkeypatch.setenv("ONECASE_ROOT", str(tmp_path))
    from src.api import case_routes
    monkeypatch.setattr(case_routes, "ONECASE_ROOT", tmp_path)

    res = client.get("/api/cases")
    assert res.status_code == 200
    assert res.json() == []


def test_create_and_get_case_lifecycle(client, monkeypatch, tmp_path):
    monkeypatch.setenv("ONECASE_ROOT", str(tmp_path))
    from src.api import case_routes
    monkeypatch.setattr(case_routes, "ONECASE_ROOT", tmp_path)

    # 1. Create case
    res = client.post(
        "/api/cases",
        json={
            "subject": "target_user",
            "title": "Investigative Case #1",
            "requirements": ["Locate accounts", "Identify aliases"],
            "retention_days": 365,
            "opsec_policy": "PALE_SHIELD",
        },
    )
    assert res.status_code == 200
    data = res.json()
    assert data["success"] is True
    cid = data["case_id"]

    # 2. List cases
    res = client.get("/api/cases")
    assert res.status_code == 200
    cases = res.json()
    assert len(cases) == 1
    assert cases[0]["case_id"] == cid
    assert cases[0]["requirements_count"] == 2

    # 3. Get case detail
    res = client.get(f"/api/cases/{cid}")
    assert res.status_code == 200
    detail = res.json()
    assert detail["case_id"] == cid
    assert detail["subject"] == "target_user"

    # 4. Capture evidence
    res = client.post(
        f"/api/cases/{cid}/evidence",
        json={
            "focus": "PR-01",
            "content": "Sample intelligence finding data",
            "source_type": "manual:test",
            "outcome": "found",
        },
    )
    assert res.status_code == 200
    ev_data = res.json()
    assert ev_data["success"] is True
    assert ev_data["uid"].startswith("EV-")

    # 5. Check DSAR compliance
    res = client.get(f"/api/cases/{cid}/compliance/dsar")
    assert res.status_code == 200
    dsar = res.json()
    assert dsar["compliant"] is True
    assert dsar["evidence_count"] == 1

    # 6. Check Art 22 safeguards
    res = client.get(f"/api/cases/{cid}/compliance/art22")
    assert res.status_code == 200
    art22 = res.json()
    assert art22["compliant"] is True

    # 7. Purge / Crypto-shred
    res = client.delete(f"/api/cases/{cid}?shred=true")
    assert res.status_code == 200
    purge_data = res.json()
    assert purge_data["success"] is True
