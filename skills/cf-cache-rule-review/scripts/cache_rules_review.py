#!/usr/bin/env python3
"""Review edge cache rules that cache HTML, so logged-in pages and carts never leak.

Reads a JSON export of cache rules (a ruleset with "rules", or a plain list) where each
rule has "expression", "action" and "action_parameters" (cache true/false, edge_ttl).
For rules that cache everything or HTML, checks that admin, login, API, preview, cart,
checkout and account paths are excluded, that session cookies bypass the cache, that
non-GET requests are excluded, and that HTML edge TTLs are sensible.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

PROFILES = {
    "wordpress": {
        "paths": ["/wp-admin", "/wp-login.php", "/wp-json", "xmlrpc.php", "preview"],
        "cookies": ["wordpress_logged_in", "comment_author", "wp-postpass"],
    },
    "woocommerce": {
        "paths": ["/cart", "/checkout", "/my-account", "wc-ajax"],
        "cookies": ["woocommerce_items_in_cart", "woocommerce_cart_hash", "wp_woocommerce_session"],
    },
    "generic": {"paths": ["/admin", "/login", "/account", "/api"], "cookies": ["session"]},
}


def _caches(rule: dict) -> bool:
    ap = rule.get("action_parameters") or {}
    return (
        rule.get("enabled", True)
        and rule.get("action", "set_cache_settings") == "set_cache_settings"
        and ap.get("cache") is True
    )


def _ttl(rule: dict):
    et = (rule.get("action_parameters") or {}).get("edge_ttl") or {}
    if et.get("mode") == "override_origin":
        return et.get("default")
    return None


def review(rules: list[dict], profiles: list[str], max_html_ttl: int = 7200) -> list[dict]:
    f = []
    needed_paths = [p for name in profiles for p in PROFILES[name]["paths"]]
    needed_cookies = [c for name in profiles for c in PROFILES[name]["cookies"]]
    for i, rule in enumerate(rules):
        name = rule.get("description") or f"rule {i + 1}"
        expr = rule.get("expression", "")
        if not _caches(rule):
            continue
        broad = expr.strip() in ("true", "") or re.search(r"http\.host\s+(eq|in)\b", expr) and "uri.path" not in expr
        if not broad and "extension" in expr and "html" not in expr:
            continue  # static assets only
        low = expr.lower()
        for p in needed_paths:
            if p.lower() not in low:
                f.append(
                    {
                        "rule": name,
                        "severity": "high",
                        "check": "path-not-excluded",
                        "message": f"{p} is not excluded from HTML caching",
                    }
                )
        for c in needed_cookies:
            if c.lower() not in low:
                f.append(
                    {
                        "rule": name,
                        "severity": "high",
                        "check": "cookie-bypass",
                        "message": f"no bypass for cookie {c}: logged-in or cart pages may be cached",
                    }
                )
        if "http.request.method" not in low:
            f.append(
                {
                    "rule": name,
                    "severity": "medium",
                    "check": "method",
                    "message": "restrict to GET/HEAD so POST responses are never cached",
                }
            )
        if re.search(r"\bs=|search", low) is None and "wordpress" in profiles:
            f.append(
                {
                    "rule": name,
                    "severity": "low",
                    "check": "search",
                    "message": "consider excluding search queries (?s=)",
                }
            )
        ttl = _ttl(rule)
        if ttl and ttl > max_html_ttl:
            f.append(
                {
                    "rule": name,
                    "severity": "medium",
                    "check": "ttl",
                    "message": f"HTML edge TTL {ttl}s; purge on publish or lower it",
                }
            )
        sc = ((rule.get("action_parameters") or {}).get("edge_ttl") or {}).get("status_code_ttl") or []
        if ttl and not any(
            str(x.get("status_code_range", {}).get("from", x.get("status_code", ""))).startswith(("3", "4", "5"))
            for x in sc
        ):
            f.append(
                {
                    "rule": name,
                    "severity": "low",
                    "check": "status-ttl",
                    "message": "set no-store or a short TTL for 3xx/4xx/5xx so errors are not cached",
                }
            )
    order = {"high": 0, "medium": 1, "low": 2}
    return sorted(f, key=lambda x: order[x["severity"]])


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("rules", help="JSON export of cache rules")
    ap.add_argument(
        "--profile", action="append", choices=sorted(PROFILES), help="site type (repeatable); default wordpress"
    )
    ap.add_argument("--max-html-ttl", type=int, default=7200)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    try:
        data = json.loads(Path(a.rules).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    rules = data.get("rules", data.get("result", {}).get("rules", [])) if isinstance(data, dict) else data
    findings = review(rules, a.profile or ["wordpress"], a.max_html_ttl)
    if a.json:
        print(json.dumps(findings, indent=2))
    else:
        for x in findings:
            print(f"{x['severity']:<6} {x['rule']}: {x['message']} [{x['check']}]")
        print(f"{len(rules)} rule(s), {len(findings)} finding(s)")
    return 1 if any(x["severity"] == "high" for x in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
