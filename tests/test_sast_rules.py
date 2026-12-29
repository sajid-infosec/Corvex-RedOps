"""Native engine rule hardening: template injection (SSTI) and NoSQL (MongoDB) injection in the
back-end languages the taint engine did not yet cover for them (Java, PHP, C#).

Python / JavaScript / Go already carry these classes; these cases close the Java / PHP / C# gap.
Each class is checked three ways, per the engine's contract: a vulnerable sample is flagged with
the right CWE / OWASP category, a sanitized-or-constant sample is NOT flagged, and malformed / odd
input degrades gracefully (the scan completes and raises nothing). Pure static analysis of code
fixtures -- the analyzed code is never executed.
"""
from __future__ import annotations

import importlib.util

import pytest

corvex_sast = pytest.importorskip("corvex_sast")
from corvex_sast.scanner import ScanConfig, scan  # noqa: E402


def _parser(mod: str):
    """Java / PHP / C# need their tree-sitter parser packages; without one the scan falls back to
    the lexical pass and these interprocedural cases cannot be found, so skip rather than fail."""
    return pytest.mark.skipif(importlib.util.find_spec(mod) is None,
                              reason=f"{mod} is not installed: reinstall the project's dependencies")


needs_java = _parser("tree_sitter_java")
needs_php = _parser("tree_sitter_php")
needs_csharp = _parser("tree_sitter_c_sharp")

CWE = {"ssti": 1336, "nosqli": 943}
OWASP21 = {"ssti": "A03:2021", "nosqli": "A03:2021"}


def _write(root, files: dict):
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return root


def _findings(root, **cfg):
    cfg.setdefault("min_confidence", "low")
    cfg.setdefault("min_severity", "info")
    return scan(str(root), ScanConfig(**cfg)).findings


def _of_kind(findings, kind):
    out = [f for f in findings if f.kind == kind]
    for f in out:                                   # the classification must match the catalog
        assert f.rule_id.endswith("." + kind)
        assert f.cwe == CWE[kind]
        assert f.owasp2021 == OWASP21[kind]
        assert f.references and str(CWE[kind]) in f.references[0]
    return out


# ============================================================================ Java

JAVA_SSTI_VULN = '''import freemarker.template.Template;
import freemarker.template.Configuration;
import org.apache.velocity.app.Velocity;
import org.apache.velocity.VelocityContext;
import java.io.StringWriter;
import org.springframework.web.bind.annotation.*;
@RestController
public class T {
  @GetMapping("/a")
  public String a(@RequestParam String name) throws Exception {
    Template t = new Template("n", name, new Configuration());
    StringWriter sw = new StringWriter();
    Velocity.evaluate(new VelocityContext(), sw, "tag", name);
    return "ok";
  }
}
'''

JAVA_SSTI_SAFE = '''import freemarker.template.Template;
import freemarker.template.Configuration;
import org.springframework.web.bind.annotation.*;
import java.util.*;
@RestController
public class T {
  @GetMapping("/a")
  public String a(@RequestParam String name) throws Exception {
    Template t = new Template("n", "<p>${title}</p>", new Configuration());
    Map<String,Object> model = new HashMap<>();
    model.put("title", name);
    return "ok";
  }
}
'''

JAVA_NOSQL_VULN = '''import org.bson.Document;
import org.springframework.web.bind.annotation.*;
@RestController
public class T {
  @GetMapping("/c")
  public String c(@RequestParam String q) {
    Document filter = Document.parse(q);
    return "ok";
  }
}
'''

JAVA_NOSQL_SAFE = '''import org.bson.Document;
import com.mongodb.client.model.Filters;
import org.springframework.web.bind.annotation.*;
@RestController
public class T {
  @GetMapping("/d")
  public String d(@RequestParam String q) {
    Object typed = Filters.eq("name", q);
    Document fixed = Document.parse("{ \\"active\\": true }");
    return "ok";
  }
}
'''


@needs_java
def test_java_ssti_flags_template_compiled_from_request(tmp_path):
    ssti = _of_kind(_findings(_write(tmp_path, {"T.java": JAVA_SSTI_VULN})), "ssti")
    assert {f.line for f in ssti} == {11, 13}          # FreeMarker ctor + Velocity.evaluate
    assert all(f.severity == "high" for f in ssti)


@needs_java
def test_java_ssti_fixed_template_with_data_model_is_safe(tmp_path):
    assert _of_kind(_findings(_write(tmp_path, {"T.java": JAVA_SSTI_SAFE})), "ssti") == []


@needs_java
def test_java_nosqli_flags_request_parsed_into_query(tmp_path):
    nosql = _of_kind(_findings(_write(tmp_path, {"T.java": JAVA_NOSQL_VULN})), "nosqli")
    assert [f.line for f in nosql] == [7]


@needs_java
def test_java_nosqli_typed_filter_and_constant_parse_are_safe(tmp_path):
    assert _of_kind(_findings(_write(tmp_path, {"T.java": JAVA_NOSQL_SAFE})), "nosqli") == []


# ============================================================================ PHP

PHP_SSTI_VULN = '''<?php
$name = $_GET['name'];
$t = $twig->createTemplate($name);
\\Illuminate\\Support\\Facades\\Blade::render($name);
$smarty->fetch("string:" . $name);
'''

PHP_SSTI_SAFE = '''<?php
$name = $_GET['name'];
$t = $twig->createTemplate("<p>{{ title }}</p>");
$smarty->fetch("index.tpl");
'''

PHP_NOSQL_VULN = '''<?php
$collection->find(['user' => $_GET['user']]);
$collection->find(['$where' => $_GET['w']]);
new \\MongoDB\\BSON\\Javascript($_GET['js']);
'''

PHP_NOSQL_SAFE = '''<?php
$collection->find(['age' => intval($_GET['age'])]);
$collection->find(['status' => 'active']);
'''


@needs_php
def test_php_ssti_flags_user_template_string(tmp_path):
    ssti = _of_kind(_findings(_write(tmp_path, {"a.php": PHP_SSTI_VULN})), "ssti")
    assert {f.line for f in ssti} == {3, 4, 5}         # createTemplate, Blade::render, Smarty string:


@needs_php
def test_php_ssti_constant_template_and_file_resource_are_safe(tmp_path):
    assert _of_kind(_findings(_write(tmp_path, {"b.php": PHP_SSTI_SAFE})), "ssti") == []


@needs_php
def test_php_nosqli_flags_operator_injection_and_where(tmp_path):
    nosql = _of_kind(_findings(_write(tmp_path, {"c.php": PHP_NOSQL_VULN})), "nosqli")
    assert {f.line for f in nosql} == {2, 3, 4}        # array operator, $where, $where JS object


@needs_php
def test_php_nosqli_coerced_scalar_and_constant_filter_are_safe(tmp_path):
    assert _of_kind(_findings(_write(tmp_path, {"d.php": PHP_NOSQL_SAFE})), "nosqli") == []


# ============================================================================ C#

CS_SSTI_VULN = '''using RazorEngine;
using RazorEngine.Templating;
using Microsoft.AspNetCore.Mvc;
public class T : ControllerBase {
  public string Go(string name) {
    return Engine.Razor.RunCompile(name, "k", null, null);
  }
}
'''

CS_SSTI_SAFE = '''using RazorEngine;
using Microsoft.AspNetCore.Mvc;
public class T : ControllerBase {
  public string Go(string name) {
    return Engine.Razor.RunCompile("<p>@Model.Title</p>", "k", null, new { Title = name });
  }
}
'''

CS_NOSQL_VULN = '''using MongoDB.Bson;
using Microsoft.AspNetCore.Mvc;
public class T : ControllerBase {
  public string Go(string q) {
    var filter = BsonDocument.Parse(q);
    return "ok";
  }
}
'''

CS_NOSQL_SAFE = '''using MongoDB.Bson;
using Microsoft.AspNetCore.Mvc;
public class T : ControllerBase {
  public string Go(string q) {
    var filter = BsonDocument.Parse("{ active: true }");
    return "ok";
  }
}
'''


@needs_csharp
def test_csharp_ssti_flags_runtime_compiled_template(tmp_path):
    ssti = _of_kind(_findings(_write(tmp_path, {"T.cs": CS_SSTI_VULN})), "ssti")
    assert [f.line for f in ssti] == [6]


@needs_csharp
def test_csharp_ssti_fixed_template_with_model_is_safe(tmp_path):
    assert _of_kind(_findings(_write(tmp_path, {"T.cs": CS_SSTI_SAFE})), "ssti") == []


@needs_csharp
def test_csharp_nosqli_flags_request_parsed_into_document(tmp_path):
    nosql = _of_kind(_findings(_write(tmp_path, {"T.cs": CS_NOSQL_VULN})), "nosqli")
    assert [f.line for f in nosql] == [5]


@needs_csharp
def test_csharp_nosqli_constant_document_is_safe(tmp_path):
    assert _of_kind(_findings(_write(tmp_path, {"T.cs": CS_NOSQL_SAFE})), "nosqli") == []


# ============================================================================ graceful degradation

# truncated bodies, calls with no arguments, and a template/query sink fed a value that can never
# be tainted: the scan must complete and raise nothing, and invent no SSTI / NoSQLi finding.
MALFORMED = {
    "a.php": "<?php $t = $twig->createTemplate(); $collection->find(); "
             "new \\MongoDB\\BSON\\Javascript(); $smarty->fetch($undefined",
    "T.java": "public class T { void x() { Document.parse(); new Template(); "
              "Velocity.evaluate(); } ",            # unbalanced braces, empty calls
    "T.cs": "public class T { void X() { BsonDocument.Parse(); Engine.Razor.RunCompile(); ",
    "weird.php": "<?php $twig->createTemplate(\xff\xfe); ",
}


@needs_php
@needs_java
@needs_csharp
def test_malformed_and_argless_input_degrades_without_crash_or_false_positive(tmp_path):
    findings = _findings(_write(tmp_path, MALFORMED))     # must not raise
    assert [f for f in findings if f.kind in ("ssti", "nosqli")] == []


@needs_php
def test_scan_returns_a_result_object_on_odd_input(tmp_path):
    res = scan(str(_write(tmp_path, {"x.php": "<?php $a->find(123); $b->createTemplate(;"})),
               ScanConfig(min_confidence="low"))
    assert hasattr(res, "findings") and isinstance(res.findings, list)
