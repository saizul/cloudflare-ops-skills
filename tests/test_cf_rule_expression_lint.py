import json

import pytest

from conftest import load_script, run_script

SKILL, SCRIPT = "cf-rule-expression-lint", "expr_lint.py"
mod = load_script(SKILL, SCRIPT)


def checks(expr):
    return {f["check"] for f in mod.lint(expr)}


def test_clean():
    assert mod.lint('(lower(http.request.uri.path) eq "/xmlrpc.php") and ip.src.country ne "BD"') == []


@pytest.mark.parametrize(
    "expr,check",
    [
        ('(http.host eq "example.com"', "parens"),
        ('http.request.uri.path eq "/wp-login.php', "quotes"),
        ('ip.geoip.country eq "US"', "deprecated-field"),
        ('http.reqest.uri.path eq "/x"', "unknown-field"),
        ('http.request.uri.path eq "/admin"', "case"),
        ('lower(http.request.uri.path) eq "/blog/"', "path-eq"),
        ('http.request.uri.path matches "^/wp-"', "regex"),
        ('http.host eq "a.example" or http.host eq "b.example" and ip.src.country eq "US"', "precedence"),
        ("ip.src eq {192.0.2.1 192.0.2.2}", "set-operator"),
    ],
)
def test_findings(expr, check):
    assert check in checks(expr)


def test_parenthesised_mix_ok():
    assert "precedence" not in checks('(http.host eq "a" or http.host eq "b") and ip.src.country eq "US"')


def test_strings_ignored():
    assert "unknown-field" not in checks('http.user_agent contains "http.fake.field"')


def test_header_maps_ok():
    assert checks('any(http.request.headers["x-test"][*] eq "1")') == set()


def test_cli(tmp_path):
    f = tmp_path / "r.json"
    f.write_text(json.dumps({"rules": [{"description": "bad", "expression": '(ip.src eq "1.2.3.4"'}]}))
    r = run_script(SKILL, SCRIPT, "--rules", str(f), "--json")
    assert r.returncode == 1 and json.loads(r.stdout)[0]["rule"] == "bad"
    assert run_script(SKILL, SCRIPT, 'ip.src.country eq "BD"').returncode == 0
    assert run_script(SKILL, SCRIPT).returncode == 2
