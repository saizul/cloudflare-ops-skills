#!/usr/bin/env python3
"""Lint Cloudflare Rules language expressions (WAF custom rules, redirects, cache rules).

Catches the mistakes that make a rule silently miss: unbalanced parentheses or quotes,
unknown or deprecated fields, case-sensitive matches on paths and hosts, mixing `and`
and `or` without parentheses, `eq` on a full path where `starts_with` was meant, and
regex `matches` that some plans do not allow. Reads one expression per argument or a
JSON array of rules with "expression" keys.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

FIELDS = {
    "http.host",
    "http.request.uri",
    "http.request.uri.path",
    "http.request.uri.query",
    "http.request.full_uri",
    "http.request.method",
    "http.request.version",
    "http.cookie",
    "http.user_agent",
    "http.referer",
    "http.x_forwarded_for",
    "http.request.uri.path.extension",
    "http.request.uri.args",
    "http.request.headers",
    "http.request.cookies",
    "http.request.timestamp.sec",
    "ip.src",
    "ip.src.country",
    "ip.src.continent",
    "ip.src.asnum",
    "ip.src.city",
    "ip.src.region_code",
    "ip.src.is_in_european_union",
    "cf.client.bot",
    "cf.verified_bot_category",
    "cf.threat_score",
    "cf.edge.server_port",
    "cf.tls_version",
    "ssl",
    "cf.bot_management.score",
    "cf.bot_management.verified_bot",
    "http.request.body.raw",
    "raw.http.request.uri.path",
    "http.response.code",
    "cf.waf.score",
}
DEPRECATED = {
    "ip.geoip.country": "ip.src.country",
    "ip.geoip.asnum": "ip.src.asnum",
    "ip.geoip.continent": "ip.src.continent",
    "ip.geoip.is_in_european_union": "ip.src.is_in_european_union",
}
CASE_FIELDS = {
    "http.request.uri.path",
    "http.request.uri",
    "http.host",
    "http.request.full_uri",
    "http.request.uri.query",
}
FIELD_RE = re.compile(r"(?<![\w.])((?:raw\.)?(?:http|ip|cf|ssl)(?:\.[a-z_0-9]+)*)(?:\[[^\]]*\])*")


def strip_strings(expr: str) -> tuple[str, bool]:
    out, i, ok = [], 0, True
    while i < len(expr):
        c = expr[i]
        if c == '"':
            j = i + 1
            while j < len(expr) and expr[j] != '"':
                j += 2 if expr[j] == "\\" else 1
            if j >= len(expr):
                return "".join(out), False
            out.append('""')
            i = j + 1
        else:
            out.append(c)
            i += 1
    return "".join(out), ok


def lint(expr: str) -> list[dict]:
    f = []
    bare, quotes_ok = strip_strings(expr)
    if not quotes_ok:
        f.append({"severity": "error", "check": "quotes", "message": "unclosed string literal"})
    depth = 0
    for ch in bare:
        depth += ch == "("
        depth -= ch == ")"
        if depth < 0:
            break
    if depth != 0:
        f.append({"severity": "error", "check": "parens", "message": "unbalanced parentheses"})
    for field in sorted(set(FIELD_RE.findall(bare))):
        base = field.split("[")[0]
        if base in DEPRECATED:
            f.append(
                {
                    "severity": "warning",
                    "check": "deprecated-field",
                    "message": f"{base} is deprecated; use {DEPRECATED[base]}",
                }
            )
        elif base not in FIELDS and not base.startswith(
            ("http.request.headers", "http.request.cookies", "http.request.uri.args", "cf.")
        ):
            f.append(
                {
                    "severity": "warning",
                    "check": "unknown-field",
                    "message": f"unknown field {base}; check the spelling",
                }
            )
    for m in re.finditer(
        r"(?<!lower\()(?<![\w.])(http\.request\.uri\.path|http\.host|http\.request\.uri|http\.request\.full_uri)\s+(eq|contains|wildcard|in)\b",
        bare,
    ):
        f.append(
            {
                "severity": "info",
                "check": "case",
                "message": f"{m[1]} {m[2]} is case-sensitive; wrap the field with lower() if needed",
            }
        )
    for m in re.finditer(r'http\.request\.uri\.path\)?\s+eq\s+"([^"]*)"', expr):
        if m[1].endswith("/") and len(m[1]) > 1:
            f.append(
                {
                    "severity": "info",
                    "check": "path-eq",
                    "message": f'path eq "{m[1]}" misses sub-paths; use starts_with() if you meant the folder',
                }
            )
    if re.search(r"\bmatches\b|~", bare):
        f.append(
            {
                "severity": "info",
                "check": "regex",
                "message": "regex (matches) is not available on every plan; prefer wildcard or contains",
            }
        )
    # and/or mixing at the same depth without parentheses
    depth, ops = 0, {}
    for tok in re.findall(r"\(|\)|\band\b|\bor\b|&&|\|\|", bare):
        if tok == "(":
            depth += 1
        elif tok == ")":
            ops.pop(depth, None)
            depth -= 1
        else:
            kind = "and" if tok in ("and", "&&") else "or"
            ops.setdefault(depth, set()).add(kind)
            if ops[depth] == {"and", "or"}:
                f.append(
                    {
                        "severity": "warning",
                        "check": "precedence",
                        "message": "and/or mixed without parentheses: 'and' binds first; add parentheses",
                    }
                )
                ops[depth] = {"done"}
    if re.search(r"\bip\.src\s+eq\s+\{", bare):
        f.append({"severity": "error", "check": "set-operator", "message": "use 'in { ... }' for sets, not 'eq'"})
    return f


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("expressions", nargs="*", help="expressions to lint")
    ap.add_argument("--rules", help="JSON file: array of rules (or {'rules': [...]}) with 'expression'")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    items = [("arg", e) for e in a.expressions]
    if a.rules:
        try:
            data = json.loads(Path(a.rules).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        rules = data.get("rules", data.get("result", {}).get("rules", [])) if isinstance(data, dict) else data
        items += [
            (r.get("description") or r.get("id") or f"rule {i + 1}", r.get("expression", ""))
            for i, r in enumerate(rules)
        ]
    if not items:
        ap.error("give expressions or --rules")
    report = [{"rule": name, "expression": e, "findings": lint(e)} for name, e in items]
    if a.json:
        print(json.dumps(report, indent=2))
    else:
        for r in report:
            for x in r["findings"]:
                print(f"{r['rule']}: {x['severity']}: {x['message']} [{x['check']}]")
        print(f"{len(report)} expression(s) checked")
    return 1 if any(x["severity"] == "error" for r in report for x in r["findings"]) else 0


if __name__ == "__main__":
    sys.exit(main())
