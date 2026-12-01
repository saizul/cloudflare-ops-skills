import json

from conftest import load_script, run_script

SKILL, SCRIPT = "cf-cache-rule-review", "cache_rules_review.py"
mod = load_script(SKILL, SCRIPT)
SAFE = (
    '(http.request.method in {"GET" "HEAD"} and not starts_with(http.request.uri.path, "/wp-admin") '
    'and not http.request.uri.path in {"/wp-login.php" "/xmlrpc.php"} and not starts_with(http.request.uri.path, "/wp-json") '
    'and not http.request.uri.path contains "preview" and not http.request.uri.query contains "s=" '
    'and not http.cookie contains "wordpress_logged_in" and not http.cookie contains "comment_author" '
    'and not http.cookie contains "wp-postpass")'
)


def rule(expr, ttl=1800, status=True):
    et = {"mode": "override_origin", "default": ttl}
    if status:
        et["status_code_ttl"] = [{"status_code_range": {"from": 300, "to": 599}, "value": 0}]
    return {
        "description": "HTML",
        "expression": expr,
        "action": "set_cache_settings",
        "action_parameters": {"cache": True, "edge_ttl": et},
    }


def checks(rules, profiles=("wordpress",)):
    return {f["check"] for f in mod.review(rules, list(profiles))}


def test_safe_rule_clean():
    assert mod.review([rule(SAFE)], ["wordpress"]) == []


def test_cache_everything_flagged():
    c = checks([rule("true")])
    assert {"path-not-excluded", "cookie-bypass", "method"} <= c


def test_woocommerce_profile_needs_more():
    assert "cookie-bypass" in checks([rule(SAFE)], ("wordpress", "woocommerce"))


def test_ttl_and_status():
    c = checks([rule(SAFE, ttl=86400, status=False)])
    assert {"ttl", "status-ttl"} <= c


def test_bypass_and_static_rules_ignored():
    bypass = {"expression": "true", "action": "set_cache_settings", "action_parameters": {"cache": False}}
    static = {"expression": 'http.request.uri.path.extension in {"css" "js"}', "action_parameters": {"cache": True}}
    disabled = dict(rule("true"), enabled=False)
    assert mod.review([bypass, static, disabled], ["wordpress"]) == []


def test_cli(tmp_path):
    f = tmp_path / "r.json"
    f.write_text(json.dumps({"rules": [rule("true")]}))
    r = run_script(SKILL, SCRIPT, str(f), "--json")
    assert r.returncode == 1 and json.loads(r.stdout)
    f.write_text(json.dumps([rule(SAFE)]))
    assert run_script(SKILL, SCRIPT, str(f)).returncode == 0
