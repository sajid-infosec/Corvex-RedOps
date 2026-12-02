"""The self-learning confidence model is per workspace.

One model file served the whole install: retraining with one workspace's labels replaced the
model that put a "model confidence" on every other workspace's findings. Found while checking
the write-up model features on 2 Dec 2026.
"""
from __future__ import annotations

import os

from pentestiq.ai.feedback import ConfidenceModel, FeedbackStore, TenantConfidenceModels
from pentestiq.models import Asset, AssetType, Confidence, Finding, Severity


def _f(sev=Severity.MEDIUM, conf=Confidence.MEDIUM, status="detected"):
    a = Asset(type=AssetType.WEB, identifier="https://shop.example.test")
    return Finding(asset=a, title="Missing header", category="A05:2021", severity=sev, confidence=conf,
                   status=status, source_tools=["corvex-checks"])


def _label(store, tenant, n=8):
    for _ in range(n):       # this workspace: medium findings are noise, validated ones are real
        store.record(tenant, "e1", _f(), "false_positive")
        store.record(tenant, "e1", _f(Severity.HIGH, Confidence.HIGH, "validated"), "confirmed")


def test_one_workspace_training_never_scores_another(tmp_path):
    store = FeedbackStore(str(tmp_path / "fb.db"))
    models = TenantConfidenceModels(str(tmp_path / "ai_confidence"), store=store)
    _label(store, "tenant-a")
    assert models.train(store, "tenant-a")["trained"] is True
    a, b = models.for_tenant("tenant-a"), models.for_tenant("tenant-b")
    assert a.is_trained and not b.is_trained
    assert a.predict_real(_f()) < 0.5                                      # learned from A's labels
    assert b.predict_real(_f()) == ConfidenceModel(str(tmp_path / "x.pkl")).predict_real(_f())   # heuristic
    assert os.path.isfile(tmp_path / "ai_confidence" / "tenant-a.pkl")
    # a fresh process loads each workspace's own model
    again = TenantConfidenceModels(str(tmp_path / "ai_confidence"), store=store)
    assert again.for_tenant("tenant-a").is_trained and not again.for_tenant("tenant-b").is_trained


def test_a_model_from_before_the_split_stays_with_its_workspace(tmp_path):
    store = FeedbackStore(str(tmp_path / "fb.db"))
    _label(store, "tenant-a")
    legacy = ConfidenceModel(str(tmp_path / "ai_confidence.pkl"))
    assert legacy.train(store, "tenant-a")["trained"] is True
    models = TenantConfidenceModels(str(tmp_path / "ai_confidence"), store=store,
                                    legacy_path=str(tmp_path / "ai_confidence.pkl"))
    assert models.for_tenant("tenant-a").is_trained          # its labels are the only ones: it's A's
    assert not models.for_tenant("tenant-b").is_trained
    _label(store, "tenant-b", 1)                               # labels from two workspaces: owner unknown
    fresh = TenantConfidenceModels(str(tmp_path / "ai_confidence2"), store=store,
                                   legacy_path=str(tmp_path / "ai_confidence.pkl"))
    assert not fresh.for_tenant("tenant-a").is_trained


def test_tenant_ids_cannot_leave_the_model_folder(tmp_path):
    models = TenantConfidenceModels(str(tmp_path / "ai_confidence"))
    m = models.for_tenant("../../etc/x")
    assert os.path.dirname(m.model_path) == str(tmp_path / "ai_confidence")


def test_console_trains_and_reports_the_signed_in_workspace_model(tmp_path):
    from fastapi.testclient import TestClient
    from pentestiq.api.app import create_app
    from pentestiq.auth.service import AuthService
    from pentestiq.config import AppConfig
    from pentestiq.storage import SqliteAuthStore, SqliteEngagementStore
    db = str(tmp_path / "c.db")
    app = create_app(store=SqliteEngagementStore(db),
                     auth=AuthService(SqliteAuthStore(db), secret_key="s", session_ttl=3600),
                     config=AppConfig(data_dir=str(tmp_path)))
    c = TestClient(app)
    H = {"Authorization": "Bearer " + c.post("/auth/login", json={"username": "pentestiq",
                                                                  "password": "p3nt3st!q-admin"}).json()["token"]}
    tenant = c.get("/me", headers=H).json()["tenant_id"]
    _label(FeedbackStore(str(tmp_path / "ai_feedback.db")), tenant)
    assert c.get("/ai/status", headers=H).json()["confidence_model_trained"] is False
    assert c.post("/ai/retrain", headers=H).json()["trained"] is True
    assert c.get("/ai/status", headers=H).json()["confidence_model_trained"] is True
    assert os.path.isfile(tmp_path / "ai_confidence" / f"{TenantConfidenceModels._key(tenant)}.pkl")
    assert not os.path.exists(tmp_path / "ai_confidence.pkl")          # the shared file is gone
