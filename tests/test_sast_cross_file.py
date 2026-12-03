"""Code analysis: Go methods and packages, C# Web Forms controls and partial classes.

Each case below was missed in the live run against public intentionally-vulnerable
apps: a Go method called on a struct, a Go helper whose name exists in two packages,
a Go type whose methods sit in another file, a value typed into a Web Forms text box,
and a page whose controls are declared in its designer file.
"""
from __future__ import annotations

import pytest

corvex_sast = pytest.importorskip("corvex_sast")
from corvex_sast.scanner import ScanConfig, scan  # noqa: E402

import importlib.util  # noqa: E402
from pathlib import Path  # noqa: E402


def _parser(mod: str):
    """Go and C# need their parser packages; without one the scan falls back to the lexical
    pass and these cases cannot be found, so say so instead of failing."""
    return pytest.mark.skipif(importlib.util.find_spec(mod) is None,
                              reason=f"{mod} is not installed: reinstall the project's dependencies")


needs_go = _parser("tree_sitter_go")
needs_csharp = _parser("tree_sitter_c_sharp")


def test_the_go_and_csharp_parsers_are_dependencies():
    """A skip above must never hide a dropped dependency."""
    toml = Path(__file__).resolve().parents[1] / "pyproject.toml"
    text = toml.read_text(encoding="utf-8")      # tomllib is 3.11+, and CI still runs 3.10
    deps = text.split("dependencies = [", 1)[1].split("]", 1)[0]
    assert '"tree-sitter-go' in deps and '"tree-sitter-c-sharp' in deps


def _write(root, files: dict):
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return root


def _kinds(root, **cfg):
    res = scan(str(root), ScanConfig(**cfg))
    return sorted((f.rule_id, f.file, f.line) for f in res.findings)


def _sqli(found):
    return [f for f in found if f[0].endswith(".sqli")]


# ------------------------------------------------------------------------- Go

GO_METHOD = '''package main
import ("database/sql"; "fmt"; "net/http")
var DB *sql.DB
type P struct{}
func (p *P) Get(uid string) {
    q := fmt.Sprintf("SELECT * FROM t WHERE id=%s", uid)
    DB.Query(q)
}
func handler(w http.ResponseWriter, r *http.Request) {
    uid := r.FormValue("uid")
    p := &P{}
    p.Get(uid)
}
'''


@needs_go
def test_go_method_on_a_struct_receives_its_arguments(tmp_path):
    found = _sqli(_kinds(_write(tmp_path, {"main.go": GO_METHOD})))
    assert [(f[1], f[2]) for f in found] == [("main.go", 7)]


_PROFILE = '''package {pkg}
import ("database/sql"; "fmt")
var DB *sql.DB
type Profile struct {{ Uid int }}
func NewProfile() *Profile {{ return &Profile{{}} }}
{method}
'''
_UNSAFE = '''func (p *Profile) Load(uid string) error {
    q := fmt.Sprintf("SELECT * FROM profile WHERE uid=%s", uid)
    DB.Query(q)
    return nil
}'''
_SAFE = '''func (p *Profile) Save(uid string) error {
    DB.Exec("UPDATE profile SET seen=1 WHERE uid=?", uid)
    fmt.Println(uid)
    return nil
}'''
_HANDLER = '''package sqli
import "net/http"
func handler(w http.ResponseWriter, r *http.Request) {
    uid := r.FormValue("uid")
    p := NewProfile()
    p.Load(uid)
}
'''


@needs_go
def test_go_bare_call_resolves_in_its_own_package(tmp_path):
    # two packages both define NewProfile/Profile; only the caller's package has Load()
    _write(tmp_path, {
        "vuln/idor/profile.go": _PROFILE.format(pkg="idor", method=_SAFE),
        "vuln/sqli/profile.go": _PROFILE.format(pkg="sqli", method=_UNSAFE),
        "vuln/sqli/handler.go": _HANDLER,
    })
    found = _sqli(_kinds(tmp_path))
    assert [(f[1], f[2]) for f in found] == [("vuln/sqli/profile.go", 8)]


@needs_go
def test_go_methods_declared_in_another_file(tmp_path):
    _write(tmp_path, {
        "types.go": 'package main\nimport "database/sql"\nvar DB *sql.DB\n'
                    'type Store struct{ name string }\nfunc NewStore() *Store { return &Store{} }\n',
        "store.go": 'package main\nimport "fmt"\nfunc (s *Store) Find(id string) {\n'
                    '    q := fmt.Sprintf("SELECT * FROM t WHERE id=%s", id)\n    DB.Query(q)\n}\n',
        "main.go": 'package main\nimport "net/http"\nfunc handler(w http.ResponseWriter, r *http.Request) {\n'
                   '    s := NewStore()\n    s.Find(r.URL.Query().Get("id"))\n}\n',
    })
    found = _sqli(_kinds(tmp_path))
    assert [(f[1], f[2]) for f in found] == [("store.go", 5)]


# ------------------------------------------------------------------------- C#

def _page(field_decl: str, expr: str) -> str:
    return f'''using MySql.Data.MySqlClient;
public partial class P : System.Web.UI.Page {{
    {field_decl}
    protected void Go(object s, System.EventArgs e) {{
        var c = new MySqlCommand("select * from c where email = '" + {expr} + "'");
        c.ExecuteReader();
    }}
}}
'''


@needs_csharp
@pytest.mark.parametrize("decl,expr", [
    ("protected System.Web.UI.WebControls.TextBox txtEmail;", "txtEmail.Text"),
    ("protected global::System.Web.UI.WebControls.HiddenField hidId;", "hidId.Value"),
    ("protected System.Web.UI.WebControls.DropDownList ddl;", "ddl.SelectedValue"),
    ("protected System.Web.UI.HtmlControls.HtmlInputText box;", "box.Value"),
])
def test_csharp_web_form_input_is_attacker_data(tmp_path, decl, expr):
    found = _sqli(_kinds(_write(tmp_path, {"P.aspx.cs": _page(decl, expr)})))
    assert [(f[1], f[2]) for f in found] == [("P.aspx.cs", 5)]


@needs_csharp
def test_csharp_label_text_is_not_input(tmp_path):
    page = _page("protected System.Web.UI.WebControls.Label lblName;", "lblName.Text")
    assert _sqli(_kinds(_write(tmp_path, {"P.aspx.cs": page}))) == []


@needs_csharp
def test_csharp_desktop_text_box_counts_as_local_input(tmp_path):
    form = '''using System.Data.SqlClient;
public partial class F : System.Windows.Forms.Form {
    private System.Windows.Forms.TextBox txtName;
    private void Go() {
        var c = new SqlCommand("select * from u where n = '" + txtName.Text + "'");
        c.ExecuteReader();
    }
}
'''
    _write(tmp_path, {"F.cs": form})
    assert _sqli(_kinds(tmp_path)) == []                       # not remote by default
    assert len(_sqli(_kinds(tmp_path, sources=("remote", "weakrand", "local")))) == 1


PAGE = '''using System;
namespace App {
  public partial class ProductDetails : System.Web.UI.Page {
    private IDbProvider du = Settings.CurrentDbProvider;
    protected void btnSave_Click(object sender, EventArgs e) {
      string msg = du.AddComment(hiddenFieldProductID.Value, txtEmail.Text);
    }
  }
}
'''
DESIGNER = '''namespace App {
  public partial class ProductDetails {
    protected global::System.Web.UI.WebControls.TextBox txtEmail;
    protected global::System.Web.UI.WebControls.HiddenField hiddenFieldProductID;
  }
}
'''
DB = '''using MySql.Data.MySqlClient;
namespace App {
  public interface IDbProvider { string AddComment(string code, string email); }
  public class MySqlDbProvider : IDbProvider {
    public string AddComment(string code, string email) {
      string sql = "insert into C values ('" + code + "','" + email + "')";
      using (MySqlConnection c = new MySqlConnection("x")) {
        MySqlCommand cmd = new MySqlCommand(sql, c);
        cmd.ExecuteNonQuery();
      }
      return null;
    }
  }
  public static class Settings { public static IDbProvider CurrentDbProvider { get; set; } }
}
'''


@needs_csharp
@pytest.mark.parametrize("order", [("page", "designer"), ("designer", "page")])
def test_csharp_partial_page_sees_designer_controls(tmp_path, order):
    # file names decide parse order; the controls must be found either way round
    first, second = "A.cs", "B.cs"
    files = {first: PAGE, second: DESIGNER} if order[0] == "page" else {first: DESIGNER, second: PAGE}
    _write(tmp_path, {**files, "Db.cs": DB})
    found = _sqli(_kinds(tmp_path))
    assert [(f[1], f[2]) for f in found] == [("Db.cs", 8)]


@needs_csharp
def test_partial_class_members_are_merged():
    from corvex_sast.analysis.project import Project
    from corvex_sast.frontends import parse_file

    mods = [parse_file(DESIGNER, "P.aspx.designer.cs", "csharp")[0],
            parse_file(PAGE, "P.aspx.cs", "csharp")[0]]
    proj = Project(mods)
    c = proj.find_class("App.ProductDetails")
    assert {"txtEmail", "hiddenFieldProductID", "du"} <= set(c.fields)
    assert "btnSave_Click" in c.methods
    assert any("Page" in b for b in c.bases)
    assert c.field_files["du"] == "P.aspx.cs"
    # every module now points at the one merged class
    assert all(m.classes["App.ProductDetails"] is c for m in mods)
