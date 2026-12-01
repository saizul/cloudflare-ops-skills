---
name: cf-cache-rule-review
description: Review Cloudflare cache rules that cache HTML at the edge so logged-in pages, carts and admin screens are never served to other visitors. A script reads a ruleset JSON export and checks WordPress, WooCommerce or generic sites for missing path exclusions (wp-admin, wp-login, wp-json, preview, cart, checkout, my-account), missing session cookie bypasses, no GET/HEAD restriction, very long HTML edge TTLs and cached error responses. Use when the user wants full-page or HTML caching on Cloudflare, sees other users' sessions or carts, or asks to speed up a WordPress site with cache rules.
license: MIT
compatibility: Python 3.8+ standard library only. Reads a local JSON export; offline.
metadata:
  author: Saizul Amin
  version: "0.1.0"
---

# Cloudflare cache rule review

Caching HTML at the edge makes sites fast, and a missing cookie bypass makes them serve
one user's account page to everyone. Review the rule before it goes live.

## When to use

- "Cache everything on Cloudflare for my WordPress site"
- Visitors see someone else's cart, an admin bar, or stale pages after publishing

## When not to use

- Syntax problems in the expression itself: `cf-rule-expression-lint` (run it too)
- DNS clean-up: `cf-dns-zone-audit`

## Workflow

1. Export the cache rules (ruleset JSON from the API, or copy each rule's expression and
   settings into a JSON list).
2. Run `python3 scripts/cache_rules_review.py rules.json --profile wordpress --profile woocommerce`.
3. Rewrite the rule from [the safe template](references/html-cache-rule.md), keeping site-specific paths.
4. Ask the user to test logged out, logged in and with a cart, and to purge on publish.

## Output

- Findings per rule, the corrected expression and settings, and the test checklist.
- Do not purge or change caches yourself; the user applies changes.
