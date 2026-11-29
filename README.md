# SPF / DMARC / DKIM Deliverability Audit

A small, dependency-free Python script that audits a domain's email
authentication — SPF, DMARC and DKIM — from **public DNS records only**,
via Google Public DNS over HTTPS. No mail accounts, ESP dashboards, or
sending logs are touched, and nothing is sent to the domain being audited.

This is the same method RevOps Signal uses in its paid deliverability
audits: read the DNS the way a receiving server does, and report what is
actually published — not what the sender believes is published.

## Usage

```bash
python3 audit.py example.com
python3 audit.py example.com --selectors google,s1,mandrill,klaviyo
python3 audit.py example.com --json        # machine-readable output
```

Python 3.8+; standard library only — nothing to install.

Exit code is `1` if any check fails, `0` otherwise, so it drops straight
into a monitoring script or a cron job.

## What it checks

| # | Check | Pass | Warn / Fail |
|---|-------|------|-------------|
| 1 | MX | Receiving mail servers published | No MX records (fail) |
| 2 | SPF published | Exactly one `v=spf1` record | None, or more than one (fail — receivers may void the check) |
| 3 | SPF lookup budget | Estimated lookups well under the 10-lookup protocol limit | 8–10 (warn), over 10 (fail — PermError risk) |
| 4 | SPF ending | Ends in `-all` (hardfail) | Ends in `~all` (warn — unauthorised senders are flagged, not failed) |
| 5 | DMARC | `p=reject`, `pct=100` | `p=quarantine` (warn), `p=none` (warn — monitor-only), none published (fail) |
| 6 | DKIM | Key published, 2048-bit | 1024-bit key (warn — rotate to 2048-bit), no key under the selectors checked (info) |

Notes on the method:

- **SPF lookup count is an estimate.** The script counts `include:` / `a` /
  `mx` / `ptr` / `exists:` mechanisms and follows each `include:` one
  level deep, fetching the nested records live. A record at 9+ is already
  a risk — nested records resolve differently day to day.
- **A DKIM "not found" is not a failure.** It means no key is published
  under that selector name at the root domain. Senders may use other
  selector names or branded sending subdomains; that is confirmed inside
  the sending account, not from DNS.
- **Key sizes are exact.** The modulus is parsed out of the DER-encoded
  public key in the DKIM TXT record — 1024-bit vs 2048-bit, not a guess
  from the record length.

## Example output

See [`examples/everlane.com-audit.md`](examples/everlane.com-audit.md) —
a full written audit of everlane.com's live public DNS, produced with this
method. **Everlane is not a client;** the audit is a sample of the format
and depth delivered in a paid engagement, labelled as such in the document.

[`examples/spf-repair-revops-signal.com.md`](examples/spf-repair-revops-signal.com.md)
is the other side of the same work: a real before/after SPF repair on the
operator's own domain (revops-signal.com) — two competing SPF records
reduced to one `v=spf1 include:zohomail.com -all`, verified against live
public DNS, with DKIM passing on live mail.

## The fix plan this audit produces

An audit that only lists problems is half the job. The usual fix order,
from the everlane.com example:

1. Inventory every SPF sender against the last 90 days of DMARC aggregate
   reports; remove every include with no legitimate traffic.
2. Re-test the SPF lookup count end-to-end; target ≤ 8 lookups with
   headroom for one future sender.
3. Tighten SPF from `~all` to `-all` once the inventory is signed off.
4. Confirm the sending domain inside any account whose DKIM key was not
   found at the root; publish DKIM CNAMEs if root-domain sending is in use.
5. Rotate 1024-bit DKIM keys to 2048-bit (no downtime).
6. Standing rule: no new tool sends a single campaign until its SPF
   include + DKIM key are published and seen passing in DMARC reports.

And the audit also says what to leave alone — DMARC already at maximum,
healthy MX, a 2048-bit key already in place. A good audit protects the
parts that work.

## Licence

MIT — use it, adapt it, ship it.
