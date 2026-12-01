# cloudflare-ops-skills

[![CI](https://github.com/saizul/cloudflare-ops-skills/actions/workflows/ci.yml/badge.svg)](https://github.com/saizul/cloudflare-ops-skills/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/saizul/cloudflare-ops-skills?sort=semver)](https://github.com/saizul/cloudflare-ops-skills/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Stars](https://img.shields.io/github/stars/saizul/cloudflare-ops-skills?style=social)](https://github.com/saizul/cloudflare-ops-skills/stargazers)

**Agent Skills that help Claude Code and Codex clean up DNS after a migration, write Cloudflare rules that actually match, and cache HTML without leaking logged-in pages.**

Three skills from real hosting migrations: DNS records left behind by old cPanel hosting, WAF and redirect expressions that silently never match, and full-page cache rules that serve one user's cart to everyone. Each ships a standard-library-only Python script that works on exports, never on your live account.

- **Deterministic checks.** Each skill ships a standard-library-only Python script that reads
  files you export and reports findings as text or JSON, with CI-friendly exit codes.
- **Safe by default.** Scripts are read-only and offline. They never call an API, change a
  live system or print secret values.
- **Tested.** Every script has unit tests, run on Python 3.11-3.13 in CI, plus a validator for
  the skill format and the plugin manifests.

## Skills

| Skill | What it does | Try asking |
| --- | --- | --- |
| [cf-dns-zone-audit](skills/cf-dns-zone-audit/SKILL.md) | Audits BIND zone exports for dead targets, cPanel leftovers, private IPs, takeover candidates, proxied mail and SPF/DMARC gaps | "We moved to a VPS, clean up our DNS" |
| [cf-rule-expression-lint](skills/cf-rule-expression-lint/SKILL.md) | Lints Rules language expressions: parentheses, quotes, unknown/deprecated fields, case sensitivity, and/or precedence, set operators | "Why doesn't my WAF rule block /xmlrpc.php?" |
| [cf-cache-rule-review](skills/cf-cache-rule-review/SKILL.md) | Reviews HTML cache rules for missing admin/cart path exclusions, session cookie bypasses, method limits and TTLs | "Cache everything on Cloudflare for my WordPress site safely" |

## Install

### Claude Code: plugin marketplace (recommended)

```text
/plugin marketplace add saizul/cloudflare-ops-skills
/plugin install cloudflare-ops-skills@cloudflare-ops-skills
```

Plugin skills are namespaced, e.g. `/cloudflare-ops-skills:cf-dns-zone-audit`. Claude also picks them up when your
request matches a skill's description.

### Claude Code: copy the skills

```bash
git clone https://github.com/saizul/cloudflare-ops-skills.git
mkdir -p ~/.claude/skills && cp -r cloudflare-ops-skills/skills/* ~/.claude/skills/
```

Each release has one zip per skill and an all-skills zip under
[Releases](https://github.com/saizul/cloudflare-ops-skills/releases).

### Codex CLI

```bash
git clone https://github.com/saizul/cloudflare-ops-skills.git
mkdir -p ~/.agents/skills && cp -r cloudflare-ops-skills/skills/* ~/.agents/skills/
```

[AGENTS.md](AGENTS.md) explains how Codex and other agents should use these skills.

### Any other agent

The skills follow the open [Agent Skills format](https://agentskills.io/specification): a
folder with `SKILL.md`, `scripts/` and `references/`. Every script also works on its own
with `--help`.

## How skills work

At startup the agent loads only each skill's `name` and `description`. When a request
matches, it reads that `SKILL.md` and follows its workflow; `references/` is read only when
a step points to it. Scripts run as normal commands, so their output is exact and repeatable.

## FAQ

**Does it use my Cloudflare API token?**
No. The scripts read files you export. Nothing calls the API.

**Only Cloudflare?**
The DNS audit reads any BIND zone file. The expression and cache skills are specific to Cloudflare's Rules language.

**Will it delete records or change rules?**
No. It produces lists and corrected expressions; you apply them.

## Roadmap

Ideas for new skills and checks (good first contributions):

- `cf-waf-baseline` - starter WAF rules for WordPress, Laravel and APIs
- `cf-redirect-map` - bulk redirect lists from old/new URL CSVs
- `cf-ssl-tls-review` - SSL mode, minimum TLS, HSTS and origin certificate checks
- `cf-workers-review` - Worker scripts: secrets, caching and error handling
- `cf-turnstile-integration` - server-side token verification patterns

## Contributing

New checks, fixtures from real setups (redacted) and fixes are welcome. See
[CONTRIBUTING.md](CONTRIBUTING.md):

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
python tools/validate_skills.py && ruff check . && ruff format --check . && pytest
```

Please follow the [Code of Conduct](CODE_OF_CONDUCT.md) and report security issues privately
as described in [SECURITY.md](SECURITY.md). Cloudflare is a trademark of Cloudflare, Inc.; this project is independent and not affiliated with it.

## License

[MIT](LICENSE) (c) Saizul Amin
