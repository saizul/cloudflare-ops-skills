---
name: cf-rule-expression-lint
description: Lint Cloudflare Rules language expressions for WAF custom rules, redirect rules, transform and cache rules, with a script that catches unbalanced parentheses and quotes, unknown and deprecated fields (ip.geoip.country to ip.src.country), case-sensitive path and host matches, and/or mixed without parentheses, eq used with sets, folder paths matched with eq, and regex matches that some plans do not allow. Use when the user writes or reviews Cloudflare firewall, WAF, redirect or cache rule expressions, a rule does not match as expected, or they export rulesets for review.
license: MIT
compatibility: Python 3.8+ standard library only. Offline; does not call the Cloudflare API.
metadata:
  author: Saizul Amin
  version: "0.1.0"
---

# Cloudflare rule expression lint

Rule expressions fail quietly: a rule that never matches looks exactly like a rule that
works. Lint every expression before deploying it.

## When to use

- Writing a WAF rule to block probes, challenge logins or allow an office IP
- "My redirect rule doesn't fire", reviewing exported rulesets

## When not to use

- DNS records: `cf-dns-zone-audit`
- Whether cache rules are safe for logged-in users: `cf-cache-rule-review`

## Workflow

1. Collect the expressions (from the dashboard's expression editor or a ruleset JSON export).
2. Run `python3 scripts/expr_lint.py 'http.request.uri.path eq "/xmlrpc.php"'` or
   `python3 scripts/expr_lint.py --rules ruleset.json --json`.
3. Fix errors first, then warnings. Explain case and precedence findings with
   [the tips](references/expression-tips.md) and give the corrected expression.
4. Recommend testing in log or challenge mode, then switching to block.

## Output

- Findings per rule and a corrected expression for each rule that needs one.
- Do not change live rules yourself; the user applies them.
