# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-12-01

### Added

- `cf-dns-zone-audit`: Audits BIND zone exports for dead targets, cPanel leftovers, private IPs, takeover candidates, proxied mail and SPF/DMARC gaps
- `cf-rule-expression-lint`: Lints Rules language expressions: parentheses, quotes, unknown/deprecated fields, case sensitivity, and/or precedence, set operators
- `cf-cache-rule-review`: Reviews HTML cache rules for missing admin/cart path exclusions, session cookie bypasses, method limits and TTLs
- Skill validator, plugin manifests, CI and release workflow.

[Unreleased]: https://github.com/saizul/cloudflare-ops-skills/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/saizul/cloudflare-ops-skills/releases/tag/v0.1.0
