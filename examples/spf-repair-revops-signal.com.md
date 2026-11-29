# Exhibit B — Before / After: SPF Repair on revops-signal.com

**Domain:** revops-signal.com — *the operator's own domain (RevOps Signal), repaired and verified by the operator.*
**Repair completed and verified live:** 13 November 2026 (public DNS re-checked again on the day this exhibit was written — records quoted below are the live records).

---

## The problem

The domain published **two competing SPF TXT records** at the root:

| Record (before) | Source |
|---|---|
| `v=spf1 include:spf.protection.outlook.com -all` | Leftover from a previous Microsoft 365 mail setup |
| `v=spf1 include:zohomail.com ~all` | Current Zoho Mail setup |

A domain may publish only **one** SPF record. With two present, receiving servers are entitled to treat SPF evaluation as a **PermError** — in practice, mail authentication becomes unpredictable: some receivers pass it, some void the check entirely. Public DNS resolvers presented the two rows merged into a single malformed-looking string, which is how the defect surfaces in most checking tools.

Root cause: the old provider's record was never deleted when mail moved from Microsoft 365 to Zoho. Nobody notices this defect from inside the mailbox — mail still sends. It only shows up as intermittent deliverability damage.

## The repair

1. Deleted the Outlook SPF row (`include:spf.protection.outlook.com`) at the registrar (Spaceship).
2. Edited the Zoho row's ending from softfail `~all` to hardfail `-all`.
3. Re-verified against live public DNS (Google Public DNS) after propagation.

## The after state — live records, verified 13 Nov 2026

**SPF — exactly one record:**
```
v=spf1 include:zohomail.com -all
```

**DKIM — published and passing on live mail:**
```
zmail._domainkey.revops-signal.com → v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDPgI+oF3TEvbbE6ZA+…
```
Zoho signing confirmed in the wild: Google's Authentication-Results on a delivered message for this domain showed `dkim=pass (s=zmail)`, `spf=pass`, `dmarc=pass`.

**DMARC — published, hardening staged:**
```
_dmarc.revops-signal.com → v=DMARC1; p=none; pct=100; rua=mailto:admin@revops-intel.com; fo=1
```
Policy is `p=none` (monitor-only) by design at this stage: the staged plan moves to `p=quarantine` after 14 consecutive bounce-clean sending days, then to `p=reject` 7 days after quarantine is observed live. Aggregate reports (`rua`) are already flowing, and a daily automated watch checks the live policy on both of the operator's domains and flags the day each stage falls due.

## Why this exhibit exists

This is the exact class of defect the deliverability service sells a fix for: invisible from the mailbox, quietly damaging authentication, and findable only by reading the DNS the way a receiving server does. It was found, repaired, and verified on the operator's own production domain — the same record-by-record method used in the sample audit of everlane.com in this pack.

*— RevOps Signal, 13 November 2026*
