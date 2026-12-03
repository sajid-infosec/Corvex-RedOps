"""Console review, Schedules and Projects (3 Dec 2026).

Both pages opened with a form, with their list underneath, and Schedules asked for raw
"web= api=" syntax in a label. Now each page opens with a sentence title and its list; the form
opens from a "New schedule" or "New project" button, and the target help is written out.
"""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HTML = (ROOT / "pentestiq/api/static/index.html").read_text(encoding="utf-8")
SCRIPT = HTML.split("<script>", 1)[1]


def _section(v):
    return HTML.split(f'<section class="view" id="v-{v}">', 1)[1].split("\n      </section>", 1)[0]


def _function(name):
    m = re.search(r"(?:async )?function %s\(.*?\n}\n" % re.escape(name), SCRIPT, re.S)
    assert m, f"no function {name}"
    return m.group(0)


def test_schedules_open_with_the_list_and_a_new_schedule_button():
    sec = _section("schedules")
    assert '<h2 id="sc_title">' in sec
    assert sec.index('id="sc_form" hidden') < sec.index('id="sc_list"') or 'id="sc_form" hidden' in sec
    assert "onclick=\"scForm(true)\"" in sec and "New schedule" in sec
    assert "web= api=" not in sec and "<table" not in sec
    assert "api=</code>" in sec and "wordpress=</code>" in sec
    load = _function("loadSchedules")
    assert "sc_title" in load and "Not run yet" in load and "No scheduled scans yet" in load
    assert " · " not in load


def test_projects_open_with_the_list_and_a_new_project_button():
    sec = _section("projects")
    assert '<h2 id="pj_title">' in sec
    assert 'id="pj_form" hidden' in sec and "onclick=\"pjForm(true)\"" in sec and "New project" in sec
    assert "+ Create" not in sec
    load = _function("loadProjects")
    assert "pj_title" in load and "No remediation projects yet" in load
    for fn in ("loadProjects", "openProject"):
        assert " · " not in _function(fn) and '" · "' not in _function(fn), fn


def test_forms_close_after_creating():
    assert 'scForm(false)' in _function("createSchedule")
    assert 'pjForm(false)' in _function("createProject")
