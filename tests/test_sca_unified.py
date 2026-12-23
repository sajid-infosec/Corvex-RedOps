"""SCA unification: multi-ecosystem parsing (via the shared lockfile engine),
tree discovery, and SPDX 2.3 output. The native npm/Python behaviour is covered
by test_sca.py; here we verify the widened ecosystem coverage and the new
whole-tree scan + SPDX document, all offline (no network, no vuln lookup)."""
from __future__ import annotations

import json
import os

import pytest

from pentestiq.sca import (parse_components, scan_dependencies,
                           scan_dependencies_tree, build_spdx, build_sbom)


# --------------------------------------------------------------------------- #
# ecosystem breadth — formats the native parsers never handled
# --------------------------------------------------------------------------- #
GO_MOD = (
    "module example.com/x\n"
    "go 1.21\n"
    "require (\n"
    "\tgithub.com/gin-gonic/gin v1.9.1\n"
    "\tgolang.org/x/crypto v0.17.0\n"
    ")\n"
)
GEMFILE_LOCK = (
    "GEM\n  remote: https://rubygems.org/\n  specs:\n"
    "    rails (7.0.4)\n    nokogiri (1.13.9)\n"
)
COMPOSER_LOCK = json.dumps({
    "packages": [{"name": "monolog/monolog", "version": "2.8.0"}],
    "packages-dev": [{"name": "phpunit/phpunit", "version": "9.5.0"}],
})
CARGO_LOCK = (
    '[[package]]\nname = "serde"\nversion = "1.0.152"\n'
    'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
)
POM_XML = (
    "<project><dependencies>"
    "<dependency><groupId>org.apache.commons</groupId>"
    "<artifactId>commons-text</artifactId><version>1.9</version></dependency>"
    "</dependencies></project>"
)


def _engine_available() -> bool:
    try:
        import cloudsec_engine.sca.lockfiles  # noqa: F401
        return True
    except Exception:
        return False


requires_engine = pytest.mark.skipif(
    not _engine_available(), reason="shared lockfile engine not in this edition")


@requires_engine
def test_go_mod_components_and_purl():
    comps = parse_components(GO_MOD, "go.mod")
    names = {c.name for c in comps}
    assert "github.com/gin-gonic/gin" in names
    assert all(c.ecosystem == "Go" for c in comps)
    gin = next(c for c in comps if c.name.endswith("/gin"))
    assert gin.version == "v1.9.1"
    assert gin.purl == "pkg:golang/github.com/gin-gonic/gin@v1.9.1"


@requires_engine
def test_gemfile_lock_rubygems():
    comps = parse_components(GEMFILE_LOCK, "Gemfile.lock")
    by = {c.name: c for c in comps}
    assert by["rails"].ecosystem == "RubyGems"
    assert by["rails"].purl == "pkg:gem/rails@7.0.4"
    assert by["nokogiri"].version == "1.13.9"


@requires_engine
def test_composer_lock_packagist_and_dev_scope():
    comps = parse_components(COMPOSER_LOCK, "composer.lock")
    by = {c.name: c for c in comps}
    assert by["monolog/monolog"].ecosystem == "Packagist"
    assert by["monolog/monolog"].purl == "pkg:composer/monolog/monolog@2.8.0"
    assert by["phpunit/phpunit"].scope == "optional"      # packages-dev -> optional


@requires_engine
def test_cargo_lock_is_crates_not_pypi():
    # regression: Cargo.lock's [[package]] blocks must not be sniffed as poetry (PyPI)
    comps = parse_components(CARGO_LOCK, "Cargo.lock")
    assert comps and comps[0].ecosystem == "crates.io"
    assert comps[0].purl == "pkg:cargo/serde@1.0.152"


@requires_engine
def test_pom_xml_maven_coordinates_in_purl():
    comps = parse_components(POM_XML, "pom.xml")
    assert comps and comps[0].ecosystem == "Maven"
    # group:artifact -> group/artifact in the purl
    assert comps[0].purl == "pkg:maven/org.apache.commons/commons-text@1.9"


# --------------------------------------------------------------------------- #
# native formats keep their exact behaviour (content-sniff never hijacks them)
# --------------------------------------------------------------------------- #
def test_poetry_lock_still_pypi_by_filename():
    poetry = '[[package]]\nname = "requests"\nversion = "2.28.1"\n'
    comps = parse_components(poetry, "poetry.lock")
    assert comps and comps[0].ecosystem == "PyPI"


def test_content_only_npm_still_detected_without_filename():
    npm = json.dumps({"lockfileVersion": 3,
                      "packages": {"": {}, "node_modules/x": {"name": "x", "version": "1.0.0"}}})
    comps = parse_components(npm, None)
    assert comps and comps[0].ecosystem == "npm" and comps[0].version == "1.0.0"


def test_unknown_file_is_empty():
    assert parse_components("just some text", "notes.txt") == []


# --------------------------------------------------------------------------- #
# whole-tree scan
# --------------------------------------------------------------------------- #
def test_tree_scan_unions_and_dedupes(tmp_path):
    (tmp_path / "go.mod").write_text(GO_MOD)
    (tmp_path / "package-lock.json").write_text(json.dumps(
        {"lockfileVersion": 3, "packages": {"": {}, "node_modules/left-pad": {
            "name": "left-pad", "version": "1.3.0"}}}))
    (tmp_path / "requirements.txt").write_text("flask==2.0.0\n")
    # a duplicate lockfile in a subdir must collapse, not double-count
    sub = tmp_path / "svc"
    sub.mkdir()
    (sub / "requirements.txt").write_text("flask==2.0.0\n")
    # skipped dirs must be ignored
    skip = tmp_path / "node_modules"
    skip.mkdir()
    (skip / "package-lock.json").write_text("{}")

    r = scan_dependencies_tree(str(tmp_path), offline=True)
    keys = {c.key for c in r.components}
    assert "npm:left-pad@1.3.0" in keys
    assert "PyPI:flask@2.0.0" in keys
    assert len([c for c in r.components if c.name == "flask"]) == 1   # deduped
    if _engine_available():
        assert "Go" in r.ecosystems and "npm" in r.ecosystems and "PyPI" in r.ecosystems


def test_tree_scan_single_file(tmp_path):
    f = tmp_path / "requirements.txt"
    f.write_text("requests==2.28.1\n")
    r = scan_dependencies_tree(str(f), offline=True)
    assert r.component_count == 1 and r.components[0].name == "requests"


# --------------------------------------------------------------------------- #
# SPDX 2.3 output
# --------------------------------------------------------------------------- #
def test_spdx_document_shape():
    r = scan_dependencies("flask==2.0.0\nrequests==2.28.1\n",
                          filename="requirements.txt", offline=True)
    doc = r.spdx
    assert doc["spdxVersion"] == "SPDX-2.3"
    assert doc["dataLicense"] == "CC0-1.0"
    assert doc["SPDXID"] == "SPDXRef-DOCUMENT"
    assert len(doc["packages"]) == 2
    assert len(doc["relationships"]) == 2
    pkg = doc["packages"][0]
    assert pkg["externalRefs"][0]["referenceType"] == "purl"
    assert pkg["externalRefs"][0]["referenceLocator"].startswith("pkg:pypi/")
    assert all(r_["relationshipType"] == "DESCRIBES" for r_ in doc["relationships"])
    assert all(r_["spdxElementId"] == "SPDXRef-DOCUMENT" for r_ in doc["relationships"])


def test_spdx_ids_unique_even_with_collisions():
    from pentestiq.sca import Component
    # two components that normalise to the same SPDXID stem must stay distinct
    comps = [Component("a.b", "1", "PyPI"), Component("a-b", "1", "PyPI")]
    doc = build_spdx(comps, subject="x")
    ids = [p["SPDXID"] for p in doc["packages"]]
    assert len(ids) == len(set(ids)) == 2


def test_both_sboms_produced_from_one_parse():
    r = scan_dependencies("flask==2.0.0\n", filename="requirements.txt", offline=True)
    assert r.sbom["bomFormat"] == "CycloneDX"
    assert r.spdx["spdxVersion"] == "SPDX-2.3"
    # same component count in both
    assert len(r.sbom["components"]) == len(r.spdx["packages"]) == 1
