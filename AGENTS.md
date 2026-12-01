# AGENTS.md

Guidance for Codex CLI and other coding agents that use or work on this repository.

## Using the skills

The skills live in `skills/<name>/SKILL.md` and follow the Agent Skills format.

1. Pick the skill whose `description` matches the user's request:

   | Request is about | Skill |
   | --- | --- |
   | DNS cleanup, migrations, subdomain takeover, SPF/DMARC records | `cf-dns-zone-audit` |
   | WAF, firewall, redirect and transform rule expressions | `cf-rule-expression-lint` |
   | full-page HTML caching, cache rules, logged-in users seeing cached pages | `cf-cache-rule-review` |

2. Read that `SKILL.md` completely and follow its Workflow section in order.
3. Paths such as `scripts/x.py` and `references/y.md` are relative to the skill folder.
   `${CLAUDE_SKILL_DIR}` in the text means that folder.

## Safety rules (apply to every skill)

- Scripts are offline and read-only. Never delete DNS records, change rules or purge caches yourself; give the user the exact change.
- Never ask for or print Cloudflare API tokens or global API keys.
- DNS deletions can break email: always keep MX, SPF, DKIM in use, DMARC and verification records unless the user confirms otherwise.
- Recommend log or challenge mode before block for new WAF rules.

## Working on this repository

```bash
pip install -r requirements-dev.txt
python tools/validate_skills.py
ruff check . && ruff format --check .
pytest
```

- Scripts: Python 3.8+ standard library only, `#!/usr/bin/env python3`, `argparse` with
  `--help`, `--json` for structured output, exit 0/1/2 (ok / findings / error).
- Every script needs tests in `tests/`. Use `example.com`, documentation IP ranges and
  obviously fake values in fixtures.
