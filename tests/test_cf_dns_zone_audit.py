import json

from conftest import load_script, run_script

SKILL, SCRIPT = "cf-dns-zone-audit", "zone_audit.py"
mod = load_script(SKILL, SCRIPT)
ZONE = """;; example.com zone export
$ORIGIN example.com.
@\t3600\tIN\tA\t198.51.100.20 ; cf_tags=cf-proxied:true
www.example.com.\t1\tIN\tA\t198.51.100.20 ; cf_tags=cf-proxied:true
mail.example.com.\t1\tIN\tA\t203.0.113.10 ; cf_tags=cf-proxied:true
cpanel.example.com.\t1\tIN\tA\t203.0.113.10
intranet\t1\tIN\tA\t10.0.0.5
blog.example.com.\t1\tIN\tCNAME\told-blog.herokuapp.com.
_caldav._tcp.example.com.\t1\tIN\tSRV\t0 0 2079 server1.web-hosting.com.
example.com.\t1\tIN\tMX\t10 mx.zoho.com.
example.com.\t1\tIN\tTXT\t"v=spf1 include:zoho.com ~all"
example.com.\t1\tIN\tTXT\t"v=spf1 +all"
_dmarc.example.com.\t1\tIN\tTXT\t"v=DMARC1; p=none; rua=mailto:dmarc@example.com"
"""


def checks(zone=ZONE, dead=("203.0.113.10",)):
    return {f["check"] for f in mod.audit(mod.parse_zone(zone, "example.com"), "example.com", set(dead))}


def test_parse():
    recs = mod.parse_zone(ZONE, "example.com")
    assert recs[0]["name"] == "example.com" and recs[0]["proxied"]
    assert any(r["name"] == "intranet.example.com" for r in recs)
    assert any(r["type"] == "TXT" and r["data"] == "v=spf1 +all" for r in recs)


def test_findings():
    c = checks()
    assert {
        "dead-target",
        "panel-leftover",
        "private-ip",
        "takeover-check",
        "proxied-mail",
        "multiple-spf",
        "spf-plus-all",
        "dmarc-monitoring",
    } <= c


def test_no_spf_no_dmarc():
    zone = "$ORIGIN example.com.\nexample.com.\t1\tIN\tMX\t10 mx.example.net.\n"
    assert {"no-spf", "no-dmarc"} <= checks(zone, ())


def test_clean_zone():
    zone = (
        "$ORIGIN example.com.\n@\t1\tIN\tA\t198.51.100.20\nexample.com.\t1\tIN\tMX\t10 mx.example.net.\n"
        'example.com.\t1\tIN\tTXT\t"v=spf1 mx -all"\n_dmarc.example.com.\t1\tIN\tTXT\t"v=DMARC1; p=quarantine"\n'
    )
    assert mod.audit(mod.parse_zone(zone, "example.com"), "example.com") == []


def test_cli(tmp_path):
    f = tmp_path / "z.txt"
    f.write_text(ZONE)
    r = run_script(SKILL, SCRIPT, str(f), "--zone", "example.com", "--dead-ip", "203.0.113.10", "--json")
    assert r.returncode == 1 and json.loads(r.stdout)["records"] == 11
    assert run_script(SKILL, SCRIPT, str(tmp_path / "x"), "--zone", "example.com").returncode == 2
