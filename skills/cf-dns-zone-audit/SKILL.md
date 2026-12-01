---
name: cf-dns-zone-audit
description: Audit a DNS zone export (BIND format from Cloudflare or any DNS host) after a hosting migration or before a security review, with a script that finds records pointing at retired servers, leftover cPanel and WHM hostnames and SRV records, private IPs in public DNS, CNAMEs to third-party hosts that may allow subdomain takeover, proxied mail hostnames, and email authentication gaps such as missing or multiple SPF records, +all, and missing or monitoring-only DMARC. Use when the user moved hosting, asks to clean up DNS, wants a DNS security check, or has email deliverability problems tied to DNS.
license: MIT
compatibility: Python 3.8+ standard library only. Reads a local zone file; offline.
metadata:
  author: Saizul Amin
  version: "0.1.0"
---

# DNS zone audit

After a migration, old records linger: a `mail` A record to a dead server, cPanel SRV
records, a CNAME to a deleted Heroku app. Some are noise, some are security holes.

## When to use

- "We moved from shared hosting to a VPS, clean up DNS"
- Security review of a domain, subdomain takeover checks, SPF/DMARC sanity

## When not to use

- Writing firewall or redirect expressions: `cf-rule-expression-lint`
- Cache settings: `cf-cache-rule-review`

## Workflow

1. Ask the user to export the zone (BIND file) and to name any retired server IPs.
2. Run `python3 scripts/zone_audit.py zone.txt --zone example.com --dead-ip 203.0.113.10`.
3. Group findings: delete (dead targets, panel leftovers), fix (proxied mail, SPF/DMARC),
   verify (takeover candidates: does the target resource still exist?).
4. Present the exact records to delete and keep, following [the cleanup notes](references/cleanup.md).
   The user deletes them, or approves each deletion explicitly.

## Output

- Findings by severity, a delete list, a keep list (mail and verification records), and checks to run afterwards.
- Never delete DNS records without the user's explicit approval for that list.
