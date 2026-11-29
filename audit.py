#!/usr/bin/env python3
"""audit.py — SPF / DMARC / DKIM deliverability audit for a domain.

Queries only public DNS records, via Google Public DNS over HTTPS
(https://dns.google/resolve). No mail accounts, ESP dashboards, or sending
logs are touched, and nothing is sent to the domain being audited.

Checks, in order:
  1. MX — receiving mail servers.
  2. SPF — published? exactly one record? lookup budget (the 10-lookup
     protocol limit, counted recursively one level deep)? ends in -all?
  3. DMARC — published? enforcement policy (none / quarantine / reject)?
  4. DKIM — keys published for a list of common selectors, with key size
     estimated from the public key (1024-bit vs 2048-bit).

Usage:
    python3 audit.py example.com
    python3 audit.py example.com --selectors google,s1,mandrill,klaviyo
    python3 audit.py example.com --json        # machine-readable output

Python 3.8+; standard library only — no dependencies to install.
"""
import argparse
import base64
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

DOH_URL = "https://dns.google/resolve"

# Selectors worth checking at the root domain. A "not found" result means no
# key is published under that selector name — the sender may use a different
# selector name or a branded sending subdomain, which a root-domain check
# cannot see. Add your own with --selectors.
DEFAULT_SELECTORS = [
    "google", "default", "s1", "s2", "mandrill", "k1", "k2", "k3",
    "selector1", "selector2", "klaviyo", "zmail", "sendgrid", "mailchimp",
]

SPF_MECHANISMS_THAT_COST_LOOKUPS = ("include:", "a", "mx", "ptr", "exists:", "redirect=")


def doh(name, rtype):
    """One DNS-over-HTTPS query. Returns a list of answer strings (may be empty)."""
    url = DOH_URL + "?" + urllib.parse.urlencode({"name": name, "type": rtype})
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.load(resp)
    except urllib.error.URLError as exc:
        print(f"  ! DNS query failed for {name} ({rtype}): {exc}", file=sys.stderr)
        return []
    answers = []
    for ans in data.get("Answer", []):
        # TXT answers arrive quoted and possibly split; rejoin them.
        value = ans.get("data", "")
        if rtype == "TXT":
            value = "".join(re.findall(r'"([^"]*)"', value)) or value.strip('"')
        answers.append(value)
    return answers


def spf_lookup_count(record, depth=0):
    """Rough count of DNS lookups an SPF evaluation costs.

    Counts include:/a/mx/ptr/exists: mechanisms in this record, then follows
    each include one level deep (nested records are fetched live). The real
    protocol limit is 10 lookups; this is an estimate, not a resolver's exact
    count — a record at 9+ is already a risk.
    """
    count = 0
    for mech in re.findall(r"(include:[^\s]+|redirect=[^\s]+|\ba\b|\bmx\b|\bptr\b|exists:[^\s]+)", record):
        count += 1
        if depth < 1 and mech.startswith("include:"):
            nested = doh(mech.split(":", 1)[1], "TXT")
            for txt in nested:
                if txt.startswith("v=spf1"):
                    count += spf_lookup_count(txt, depth + 1)
    return count


def _der_read_tlv(data, offset):
    """Read one DER tag-length-value element. Returns (tag, value, next_offset)."""
    tag = data[offset]
    offset += 1
    length = data[offset]
    offset += 1
    if length & 0x80:
        nbytes = length & 0x7F
        length = int.from_bytes(data[offset:offset + nbytes], "big")
        offset += nbytes
    return tag, data[offset:offset + length], offset + length


def dkim_key_bits(txt_record):
    """Exact RSA modulus size in bits from a DKIM TXT record's p= value.

    The p= value is a base64 DER SubjectPublicKeyInfo structure; the modulus
    is the first INTEGER inside the inner SEQUENCE. Falls back to an estimate
    from the raw length if the structure cannot be parsed.
    """
    match = re.search(r"p=([A-Za-z0-9+/=]+)", txt_record)
    if not match:
        return None
    try:
        raw = base64.b64decode(match.group(1))
    except Exception:
        return None
    try:
        _, outer, _ = _der_read_tlv(raw, 0)
        _, _alg, off = _der_read_tlv(outer, 0)          # algorithm identifier
        _, bitstring, _ = _der_read_tlv(outer, off)     # public key BIT STRING
        # BIT STRING value starts with an "unused bits" byte.
        _, inner, _ = _der_read_tlv(bitstring, 1)
        _, modulus, _ = _der_read_tlv(inner, 0)
        return modulus[0] == 0 and (len(modulus) - 1) * 8 or len(modulus) * 8
    except Exception:
        return len(raw) * 8


def audit(domain):
    domain = domain.strip().lower().rstrip(".")
    results = {"domain": domain, "checks": []}

    def check(name, status, detail):
        # status: "pass" | "warn" | "fail" | "info"
        results["checks"].append({"check": name, "status": status, "detail": detail})

    # 1. MX -----------------------------------------------------------------
    mx = doh(domain, "MX")
    if mx:
        check("MX", "pass", f"{len(mx)} record(s): " + "; ".join(sorted(mx)))
    else:
        check("MX", "fail", "No MX records — the domain cannot receive mail.")

    # 2. SPF ----------------------------------------------------------------
    txt_records = doh(domain, "TXT")
    spf_records = [t for t in txt_records if t.startswith("v=spf1")]
    if not spf_records:
        check("SPF published", "fail", "No SPF record published.")
    elif len(spf_records) > 1:
        check("SPF published", "fail",
              f"{len(spf_records)} SPF records published — only one is allowed; "
              "receivers may treat evaluation as a PermError.")
    else:
        record = spf_records[0]
        check("SPF published", "pass", record)
        includes = re.findall(r"include:([^\s]+)", record)
        if includes:
            check("SPF senders", "info",
                  f"{len(includes)} authorised sender(s): " + ", ".join(includes))
        lookups = spf_lookup_count(record)
        if lookups > 10:
            check("SPF lookup budget", "fail",
                  f"~{lookups} lookups estimated — over the 10-lookup protocol limit; "
                  "receivers may void the check (PermError).")
        elif lookups >= 8:
            check("SPF lookup budget", "warn",
                  f"~{lookups} lookups estimated — at/near the 10-lookup limit; "
                  "prune unused senders before adding another.")
        else:
            check("SPF lookup budget", "pass", f"~{lookups} lookups estimated (limit 10).")
        if record.rstrip().endswith("-all"):
            check("SPF ending", "pass", "Ends in -all (hardfail) — unauthorised senders fail.")
        elif record.rstrip().endswith("~all"):
            check("SPF ending", "warn",
                  "Ends in ~all (softfail) — unauthorised senders are flagged, not failed. "
                  "Tighten to -all once the sender inventory is signed off.")
        else:
            check("SPF ending", "warn", "No -all or ~all ending — record may be incomplete.")

    # 3. DMARC --------------------------------------------------------------
    dmarc = doh("_dmarc." + domain, "TXT")
    dmarc_records = [t for t in dmarc if t.startswith("v=DMARC1")]
    if not dmarc_records:
        check("DMARC", "fail", "No DMARC record published.")
    else:
        record = dmarc_records[0]
        policy = re.search(r"p=(\w+)", record)
        pct = re.search(r"pct=(\d+)", record)
        policy = policy.group(1) if policy else "?"
        pct = pct.group(1) if pct else "100"
        if policy == "reject" and pct == "100":
            check("DMARC", "pass", f"p=reject, pct=100 — maximum enforcement. {record}")
        elif policy == "quarantine":
            check("DMARC", "warn", f"p=quarantine, pct={pct} — enforced, not yet maximum. {record}")
        elif policy == "none":
            check("DMARC", "warn",
                  f"p=none (monitor-only), pct={pct} — reports flow but failing mail is "
                  f"not blocked. Stage toward quarantine, then reject. {record}")
        else:
            check("DMARC", "info", record)

    # 4. DKIM ---------------------------------------------------------------
    found_any = False
    for selector in DEFAULT_SELECTORS:
        keys = doh(f"{selector}._domainkey.{domain}", "TXT")
        for key in keys:
            if "v=DKIM1" in key or "p=" in key:
                found_any = True
                bits = dkim_key_bits(key)
                if bits and bits < 2048:
                    check(f"DKIM ({selector})", "warn",
                          f"Published, {bits}-bit key — rotate to 2048-bit. {key[:80]}...")
                elif bits:
                    check(f"DKIM ({selector})", "pass",
                          f"Published, {bits}-bit key. {key[:80]}...")
                else:
                    check(f"DKIM ({selector})", "info", f"Published. {key[:80]}...")
    if not found_any:
        check("DKIM", "info",
              "No DKIM key found under the selectors checked "
              f"({', '.join(DEFAULT_SELECTORS)}). Senders may use other selector "
              "names or branded sending subdomains — confirm inside the sending account.")

    return results


def render_text(results):
    lines = [f"Email deliverability audit — {results['domain']}", "=" * 60, ""]
    symbols = {"pass": "PASS", "warn": "WARN", "fail": "FAIL", "info": "INFO"}
    for c in results["checks"]:
        lines.append(f"[{symbols[c['status']]:>4}] {c['check']}\n      {c['detail']}")
    fails = sum(1 for c in results["checks"] if c["status"] == "fail")
    warns = sum(1 for c in results["checks"] if c["status"] == "warn")
    lines.append("")
    lines.append(f"Summary: {fails} fail, {warns} warn, "
                 f"{len(results['checks']) - fails - warns} pass/info.")
    if fails:
        lines.append("Verdict: fix the FAIL items first — authentication is broken or absent.")
    elif warns:
        lines.append("Verdict: authentication works; the WARN items are the hardening list.")
    else:
        lines.append("Verdict: clean — keep monitoring DMARC aggregate reports.")
    return "\n".join(lines)


def main(argv=None):
    global DEFAULT_SELECTORS
    parser = argparse.ArgumentParser(
        description="Audit a domain's SPF / DMARC / DKIM setup from public DNS only.")
    parser.add_argument("domain", help="Domain to audit, e.g. example.com")
    parser.add_argument("--selectors", default=",".join(DEFAULT_SELECTORS),
                        help="Comma-separated DKIM selectors to check.")
    parser.add_argument("--json", action="store_true", help="Print JSON instead of text.")
    args = parser.parse_args(argv)

    DEFAULT_SELECTORS = [s.strip() for s in args.selectors.split(",") if s.strip()]

    results = audit(args.domain)
    if args.json:
        print(json.dumps(results, indent=2))
    else:
        print(render_text(results))
    return 1 if any(c["status"] == "fail" for c in results["checks"]) else 0


if __name__ == "__main__":
    raise SystemExit(main())
