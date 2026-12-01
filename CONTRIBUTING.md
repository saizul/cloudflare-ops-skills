# Contributing to cloudflare-ops-skills

Thank you for helping! New checks, new skills, fixes, redacted fixtures and clearer docs are
all welcome. Comment on an issue before you start so nobody else picks the same one.

## Good first issues

1. zone_audit.py: read Cloudflare's JSON API export as well as BIND
2. zone_audit.py: detect unused DKIM selectors from a list of mail providers
3. expr_lint.py: suggest the corrected expression for case findings
4. expr_lint.py: function name checks (starts_with, ends_with, lower, any, all)
5. cache_rules_review.py: Laravel and Next.js profiles
6. cache_rules_review.py: detect rule ordering where a later rule overrides a bypass
7. New skill: cf-redirect-map (see roadmap)
8. zone_audit.py: flag TTL 1 on non-proxied records where a longer TTL is better

## Development setup

```bash
git clone https://github.com/saizul/cloudflare-ops-skills.git
cd cloudflare-ops-skills
python -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
python tools/validate_skills.py
ruff check . && ruff format --check .
pytest
```

## Write a new skill

1. Copy `templates/skill/` to `skills/<your-skill>/` and rename it in the frontmatter.
2. Write the description with a clear "Use when ..." sentence.
3. Keep `SKILL.md` under 400 lines; move detail to `references/`.
4. Add the skill to `.claude-plugin/marketplace.json` and add tests for its script.

## Quality bar

- Scripts are read-only, offline and standard-library only.
- Findings say what is wrong, where, and how to fix it.
- No real customer data, tokens or IP addresses in fixtures.

## Pull request process

Run the validator, ruff and pytest locally, update `CHANGELOG.md` under *Unreleased*, and
describe what you tested in the PR.
