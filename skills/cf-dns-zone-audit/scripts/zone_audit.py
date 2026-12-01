#!/usr/bin/env python3
"""Audit a DNS zone export (BIND format, as exported by Cloudflare and most DNS hosts).

Finds leftovers and risks after a hosting move: records pointing at retired servers,
old control-panel hostnames (cpanel, whm, webmail, autodiscover...), private IPs in public
DNS, CNAMEs to services that are often abandoned (takeover candidates), proxied mail
hosts, and email authentication gaps (MX without SPF, several SPF records, missing or
monitoring-only DMARC).
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from pathlib import Path

PANEL_HOSTS = {"cpanel", "whm", "webmail", "webdisk", "autodiscover", "autoconfig", "cpcalendars", "cpcontacts", "ftp"}
TAKEOVER_SUFFIXES = (
    "herokuapp.com",
    "github.io",
    "azurewebsites.net",
    "cloudapp.net",
    "s3.amazonaws.com",
    "s3-website",
    "pantheonsite.io",
    "ghost.io",
    "netlify.app",
    "surge.sh",
    "wpengine.com",
)
RR_RE = re.compile(r"^(?P<name>\S+)\s+(?:(?P<ttl>\d+)\s+)?(?:IN\s+)?(?P<type>[A-Z]+)\s+(?P<data>.+?)\s*$")


PRIVATE = [
    ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")
]


def split_comment(line: str) -> tuple[str, str]:
    quoted = False
    for i, ch in enumerate(line):
        if ch == '"' and (i == 0 or line[i - 1] != "\\"):
            quoted = not quoted
        elif ch == ";" and not quoted:
            return line[:i].rstrip(), line[i + 1 :]
    return line, ""


def parse_zone(text: str, origin: str | None = None) -> list[dict]:
    records = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(";"):
            continue
        if line.startswith("$ORIGIN"):
            origin = line.split()[1].rstrip(".")
            continue
        if line.startswith("$"):
            continue
        line, comment = split_comment(line)
        m = RR_RE.match(line)
        if not m or m["type"] in ("SOA",):
            continue
        name = m["name"].rstrip(".")
        if name == "@" and origin:
            name = origin
        elif origin and not name.endswith(origin):
            name = f"{name}.{origin}"
        data = m["data"].strip()
        if m["type"] == "TXT":
            data = "".join(re.findall(r'"((?:[^"\\]|\\.)*)"', data)) or data
        records.append(
            {
                "name": name.lower(),
                "type": m["type"],
                "data": data.rstrip("."),
                "proxied": "cf-proxied:true" in comment,
            }
        )
    return records


def audit(records: list[dict], zone: str, dead_ips: set[str] | None = None) -> list[dict]:
    zone = zone.lower().rstrip(".")
    dead_ips = dead_ips or set()
    f = []

    def add(sev, code, rec, msg):
        f.append(
            {
                "severity": sev,
                "check": code,
                "record": f"{rec['name']} {rec['type']} {rec['data']}" if rec else zone,
                "message": msg,
            }
        )

    for r in records:
        label = r["name"][: -len(zone) - 1] if r["name"].endswith("." + zone) else ""
        if r["type"] in ("A", "AAAA"):
            if r["data"] in dead_ips:
                add("high", "dead-target", r, "points at a retired server; delete or repoint")
            try:
                ip = ipaddress.ip_address(r["data"])
                if ip.is_loopback or ip.is_link_local or any(ip in n for n in PRIVATE if n.version == ip.version):
                    add("medium", "private-ip", r, "private or loopback address in public DNS")
            except ValueError:
                add("medium", "bad-address", r, "not a valid IP address")
        if label.split(".")[0] in PANEL_HOSTS:
            add("medium", "panel-leftover", r, "control-panel hostname; remove if the panel is gone")
        if r["type"] == "SRV" and ("cpanel" in r["data"] or "web-hosting" in r["data"]):
            add("medium", "panel-leftover", r, "SRV record for old hosting mail/calendar discovery")
        if r["type"] == "CNAME" and any(s in r["data"] for s in TAKEOVER_SUFFIXES):
            add("medium", "takeover-check", r, "CNAME to a third-party host: confirm the resource still exists")
        if r["type"] == "CNAME" and r["name"] == zone:
            add("info", "apex-cname", r, "CNAME at the apex works only with CNAME flattening")
        if r["proxied"] and label.split(".")[0] in ("mail", "smtp", "imap", "pop", "mx"):
            add("high", "proxied-mail", r, "mail hostnames must be DNS-only; the proxy does not carry SMTP/IMAP")
    mx = [r for r in records if r["type"] == "MX" and r["name"] == zone]
    spf = [r for r in records if r["type"] == "TXT" and r["name"] == zone and r["data"].lower().startswith("v=spf1")]
    dmarc = [r for r in records if r["type"] == "TXT" and r["name"] == f"_dmarc.{zone}"]
    if mx and not spf:
        add("high", "no-spf", None, "domain receives mail but publishes no SPF record")
    if len(spf) > 1:
        add("high", "multiple-spf", spf[1], "more than one SPF record makes SPF fail (permerror)")
    for s in spf:
        if s["data"].rstrip().endswith("+all"):
            add("high", "spf-plus-all", s, "+all lets anyone send as this domain")
        if len(re.findall(r"\b(include|a|mx|ptr|exists|redirect)[:=]?", s["data"])) > 10:
            add("medium", "spf-lookups", s, "likely more than 10 DNS lookups")
    if mx and not dmarc:
        add("medium", "no-dmarc", None, "no DMARC record at _dmarc")
    for d in dmarc:
        if re.search(r"\bp=none\b", d["data"]):
            add("info", "dmarc-monitoring", d, "DMARC p=none only monitors; move to quarantine after reviewing reports")
    order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    return sorted(f, key=lambda x: order[x["severity"]])


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("zonefile", help="BIND zone export")
    ap.add_argument("--zone", required=True, help="zone name, e.g. example.com")
    ap.add_argument("--dead-ip", action="append", default=[], help="retired server IP (repeatable)")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    try:
        text = Path(a.zonefile).read_text(encoding="utf-8")
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    records = parse_zone(text, a.zone)
    findings = audit(records, a.zone, set(a.dead_ip))
    if a.json:
        print(json.dumps({"records": len(records), "findings": findings}, indent=2))
    else:
        for x in findings:
            print(f"{x['severity']:<6} {x['check']:<16} {x['record']}  {x['message']}")
        print(f"{len(records)} records, {len(findings)} finding(s)")
    return 1 if any(x["severity"] == "high" for x in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
