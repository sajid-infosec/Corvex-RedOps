"""L-1 and L-2: one run of a schedule at a time; ``enable`` reads a JSON body.

Baseline (19 Nov): a new schedule is due at once, so "run now" right after
creating it started a second run beside the background tick's, two runs and
two webhook posts in the same second. ``POST /schedules/{id}/enable`` read
``enabled`` only from the query; ``{"enabled": false}`` left it enabled.
"""
from __future__ import annotations

import threading
import time
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from pentestiq.api.app import create_app
from pentestiq.auth.service import AuthService
from pentestiq.models import Engagement
from pentestiq.scheduling.service import ScheduleService
from pentestiq.storage import SqliteAuthStore, SqliteEngagementStore


class SlowEngine:
    def __init__(self):
        self.gate, self.started, self.runs = threading.Event(), threading.Event(), 0

    def build_from_dict(self, scope):
        return Engagement(name="scheduled")

    def execute(self, eng):
        self.runs += 1
        self.started.set()
        self.gate.wait(10)
        return eng


class Store:
    def __init__(self):
        self.items = []

    def create(self, tid, eng, status="created", schedule_id=None):
        self.items.append(SimpleNamespace(id=eng.id, engagement=eng, status=status))

    def update(self, tid, eid, **kw):
        pass

    def list_by_schedule(self, tid, sid):
        return list(reversed(self.items))


class Schedules:
    def __init__(self, sch):
        self.sch, self.marked = sch, 0

    def get(self, tid, sid):
        return self.sch if sid == self.sch.id else None

    def due(self, now=None):
        return [self.sch]

    def mark_run(self, *a):
        self.marked += 1


def test_run_now_during_a_running_tick_does_not_start_a_second_run():
    sch = SimpleNamespace(id="s1", tenant_id="t", scope={}, interval_seconds=3600)
    engine, eng_store, sched = SlowEngine(), Store(), Schedules(sch)
    svc = ScheduleService(eng_store, sched, engine)
    tick = threading.Thread(target=svc.tick)
    tick.start()
    assert engine.started.wait(5)
    assert svc.is_running("s1")
    assert svc.run_now("t", "s1") == "running"            # refused, not a second run
    engine.gate.set()
    tick.join(5)
    assert engine.runs == 1 and len(eng_store.items) == 1 and sched.marked == 1
    assert not svc.is_running("s1")
    # once the run is over, "run now" works again
    assert svc.run_now("t", "s1") not in (None, "running")
    assert engine.runs == 2


@pytest.fixture
def api(tmp_path):
    db = str(tmp_path / "t.db")
    app = create_app(store=SqliteEngagementStore(db), auth=AuthService(SqliteAuthStore(db), "s", 3600),
                     start_scheduler=False)
    c = TestClient(app)
    tok = c.post("/auth/register", json={"tenant_name": "Acme", "username": "o",
                                         "password": "password1234"}).json()["token"]
    H = {"Authorization": f"Bearer {tok}"}
    sid = c.post("/schedules", headers=H, json={"name": "n", "interval_seconds": 3600}).json()["id"]
    return c, H, sid, app


def test_api_run_now_while_running_is_409(api):
    c, H, sid, app = api
    app.state.sched_service._running.add(sid)
    r = c.post(f"/schedules/{sid}/run-now", headers=H)
    assert r.status_code == 409 and "already in progress" in r.json()["detail"]


def test_enable_reads_a_json_body_and_still_the_query(api):
    c, H, sid, _ = api
    assert c.post(f"/schedules/{sid}/enable", headers=H, json={"enabled": False}).json()["enabled"] is False
    assert c.post(f"/schedules/{sid}/enable", headers=H, json={"enabled": True}).json()["enabled"] is True
    assert c.post(f"/schedules/{sid}/enable?enabled=false", headers=H).json()["enabled"] is False
    assert c.post(f"/schedules/{sid}/enable", headers=H).json()["enabled"] is True     # bare: on
    assert c.post(f"/schedules/{sid}/enable", headers=H, json={"enabled": "no"}).status_code == 422
