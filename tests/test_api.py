"""HTTP API smoke tests — thin adapter, so just the seams: ingest, actions,
error mapping, admin."""

import pytest

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient  # noqa: E402

from conftest import envelope, make_home  # noqa: E402
from security_bastard.api import build_app  # noqa: E402
from security_bastard.engine import Engine  # noqa: E402


@pytest.fixture
def client(tmp_path):
    engine = Engine(make_home(tmp_path))
    return TestClient(build_app(engine))


def test_ingest_and_fetch(client):
    response = client.post("/ingest", json=envelope())
    assert response.status_code == 200
    fid = response.json()["finding_id"]

    got = client.get(f"/findings/{fid}")
    assert got.status_code == 200
    assert got.json()["state"] == "open"

    listing = client.get("/findings", params={"state": "open"})
    assert len(listing.json()) == 1


def test_contract_violation_is_422(client):
    bad = envelope()
    del bad["payload"]["evidence"]
    response = client.post("/ingest", json=bad)
    assert response.status_code == 422
    assert "$.payload.evidence" in response.json()["detail"]


def test_unknown_finding_is_404(client):
    assert client.get("/findings/SB-nope").status_code == 404


def test_snooze_via_api(client):
    fid = client.post("/ingest", json=envelope()).json()["finding_id"]
    response = client.post(f"/findings/{fid}/snooze",
                           json={"by": "team-media", "days": 5})
    assert response.status_code == 200
    assert response.json()["snoozes_used"] == 1


def test_forbidden_snooze_is_422(client):
    env = envelope()
    env["payload"]["finding_type"] = "test.live-deletion"
    fid = client.post("/ingest", json=env).json()["finding_id"]
    response = client.post(f"/findings/{fid}/snooze",
                           json={"by": "team-media", "days": 5})
    assert response.status_code == 422


def test_status_and_admin(client):
    client.post("/ingest", json=envelope())
    status = client.get("/status").json()
    assert status["findings_by_state"]["open"] == 1

    kill = client.post("/admin/kill-switch",
                       json={"engaged": True, "by": "sec", "reason": "test"})
    assert kill.status_code == 200

    verify = client.get("/admin/audit/verify")
    assert verify.json()["ok"] is True
