"""H-7: the practice lab publishes its vulnerable apps on 127.0.0.1 only."""
from __future__ import annotations

from pathlib import Path

import yaml

LAB = Path(__file__).resolve().parents[1] / "lab" / "docker-compose.yml"


def _services():
    return (yaml.safe_load(LAB.read_text(encoding="utf-8")) or {}).get("services", {})


def test_every_published_port_is_loopback_only():
    published = [(name, p) for name, svc in _services().items() for p in (svc.get("ports") or [])]
    assert published, "the lab publishes no ports?"
    for name, p in published:
        assert str(p).startswith("127.0.0.1:"), f"{name} publishes {p} beyond this computer"


def test_lab_does_not_take_the_console_port_or_the_old_name():
    for name, svc in _services().items():
        assert not any(str(p).split(":")[-2] == "8080" for p in (svc.get("ports") or [])), name
        assert "ptiq" not in (svc.get("container_name") or "") and "pentestiq" not in name
