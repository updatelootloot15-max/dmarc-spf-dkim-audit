# Email Deliverability Audit — everlane.com

**Prepared:** 13 November 2026
**Prepared by:** RevOps Signal — Email Deliverability & Infrastructure
**Method:** Live public DNS records only, queried via Google Public DNS (DNS-over-HTTPS), 13 Nov 2026. No access to the domain's mail accounts, ESP dashboards, or sending logs.
**Status of this document:** *Sample audit prepared from public DNS records. Everlane is not a client; this audit was produced from publicly available data to demonstrate the audit format and depth delivered in a paid engagement.*

---

## Executive summary

Everlane's email authentication is **well built at the top level and crowded underneath**. DMARC is at maximum enforcement (p=reject) — the posture most brands never reach. The risk sits in the SPF record: **nine sending platforms are authorised on a single record**, several of them legacy or rarely used, and the record still ends in a softfail (~all). DKIM is live for the four sender systems checked at the root domain, but three of the four keys found are older 1024-bit keys.

**Overall grade: B+ — strong enforcement, sender sprawl is the exposure.**

| # | Check | Result | Severity |
|---|-------|--------|----------|
| 1 | MX (receiving mail) | Google Workspace, full redundant MX set | ✅ Healthy |
| 2 | SPF record | Published, single record, 9 includes, ends **~all** | ⚠️ Medium |
| 3 | SPF lookup budget | At/near the 10-lookup protocol limit | ⚠️ Medium |
| 4 | DMARC | **p=reject, pct=100**, reporting to two processors | ✅ Healthy |
| 5 | DKIM — Google | Published (`google` selector), 1024-bit key | ⚠️ Low |
| 6 | DKIM — SendGrid | Published (`s1` 2048-bit, `s2` 1024-bit, via CNAME) | ✅ / ⚠️ Low |
| 7 | DKIM — Mandrill | Published (`mandrill` selector), 1024-bit key | ⚠️ Low |
| 8 | DKIM — Klaviyo | Site verification present; **no DKIM key found at root** under selectors checked | ℹ️ Verify |
| 9 | Sender sprawl | 9 authorised platforms incl. legacy senders | ⚠️ Medium |

---

## Findings in detail

### 1. MX — Healthy
Mail is received by Google Workspace (`aspmx.l.google.com` priority 1, with the full alt1–alt4 / aspmx2–5 backup set). Redundant, standard, no action needed.

### 2–3. SPF — Published but crowded, and still softfail
The live record (13 Nov 2026):

```
v=spf1 include:sendgrid.net include:_spf.google.com include:aspmx.sailthru.com
include:spf.constantcontact.com include:spf.mandrillapp.com include:spf.mtasv.net
include:es._spf.adp.com include:spf.redpoints.com include:_spf.atlassian.net ~all
```

Three problems:

- **It ends in `~all` (softfail).** Mail from a server *not* on this list is flagged, not failed. DMARC p=reject (below) covers aligned spoofing of the root domain, but softfail still weakens SPF's own signal for subdomains and non-aligned senders. Once the sender inventory is confirmed, this should be `-all`.
- **Nine `include:` mechanisms is at the edge of the protocol.** SPF allows a maximum of 10 DNS lookups per check; several of these includes (SendGrid, Google) chain into further lookups of their own. Everlane is very likely at or intermittently over the limit depending on how the nested records resolve on a given day — and an SPF **PermError** means receiving servers treat the check as failed/void. This is the single most technical risk in the current setup.
- **Legacy senders are still authorised.** Constant Contact, Sailthru, ADP and RedPoints includes suggest platforms from earlier stack eras. Every authorised sender is a standing permission to send as everlane.com. Any platform the business no longer uses should be removed — it is pure attack surface.

### 4. DMARC — Maximum enforcement ✅
```
v=DMARC1; p=reject; pct=100;
rua=mailto:re+jwn1cgdujak@dmarc.postmarkapp.com, mailto:everlane-d@dmarc.report-uri.com;
adkim=r; aspf=r
```
Failing mail is **rejected**, applied to 100% of traffic, with aggregate reports flowing to two monitoring processors (Postmark DMARC and Report URI). Alignment is relaxed (r) for both SPF and DKIM — normal and appropriate for a multi-platform sender. This is the end-state most brands are still working toward; no change recommended beyond continuing to read the aggregate reports when senders are added or removed.

### 5–7. DKIM — Live for the main senders; three keys are 1024-bit
Keys confirmed live at the root domain on 13 Nov 2026:

| Selector | Platform | Key size | Note |
|----------|----------|----------|------|
| `google` | Google Workspace | 1024-bit | Rotate to 2048-bit |
| `s1` | SendGrid (CNAME → u73106.wl107.sendgrid.net) | 2048-bit | Current standard ✅ |
| `s2` | SendGrid (CNAME) | 1024-bit | Rotate to 2048-bit |
| `mandrill` | Mandrill / Mailchimp Transactional | 1024-bit | Rotate to 2048-bit |

1024-bit RSA keys are still accepted everywhere, but 2048-bit has been the recommended minimum for years and Google supports rotation in the admin console without downtime. Low severity, zero-risk fix, worth scheduling.

Selectors checked and **not found** at the root: `default`, `k1`, `k2`, `k3` (Mailchimp), `selector1`, `selector2` (Microsoft 365), `zmail`, `sendgrid`, `mailchimp`. A "not found" result means no key is published under that selector name — senders using other selector names or branded subdomains are not visible to a root-domain check.

### 8. Klaviyo — Verification present, DKIM not confirmed at root ℹ️
The root TXT set includes `klaviyo-site-verification=USb9mf`, so a Klaviyo account is connected to this domain. No DKIM key was found under the `klaviyo` selector at the root, and no SPF/DKIM records were found at the common sending subdomains checked (`send.`, `em.`). Klaviyo dedicated-domain sending usually publishes CNAMEs for its branded sending domain; if Everlane sends Klaviyo mail from the root domain without a published DKIM key, those campaigns authenticate on SPF alone and fail DMARC alignment whenever the sending IP pool changes. **Action: confirm the Klaviyo sending-domain configuration inside the account** — this is the one finding a public audit can flag but not close.

---

## Fix plan (what a paid engagement would execute)

| Priority | Action | Effort | Impact |
|----------|--------|--------|--------|
| 1 | Inventory all 9 SPF senders against the last 90 days of DMARC aggregate reports; remove every include with no legitimate traffic (Constant Contact / Sailthru / ADP / RedPoints are the first candidates to verify) | 1–2 hrs + report data | Cuts lookup count and spoofing surface |
| 2 | After pruning, re-test the SPF lookup count end-to-end; target ≤8 lookups with headroom for one future sender | 30 min | Eliminates PermError risk |
| 3 | Tighten SPF ending from `~all` to `-all` once the inventory is signed off | 5 min + monitoring | Unauthorised senders fail, not flag |
| 4 | Confirm Klaviyo's sending domain inside the account; publish DKIM CNAMEs if root-domain sending is in use | 30 min | Closes the one unauthenticated gap |
| 5 | Rotate the three 1024-bit DKIM keys (Google, SendGrid s2, Mandrill) to 2048-bit | 1 hr, no downtime | Brings keys to current standard |
| 6 | Standing rule: no new tool sends a single campaign until its SPF include + DKIM key are published and seen passing in DMARC reports | Process | Prevents recurrence — sender sprawl is a process failure, not a DNS failure |

**What is deliberately NOT in this plan:** any change to DMARC (already at maximum), MX (healthy), or the SendGrid s1 key (already 2048-bit). A good audit says what to leave alone.

---

*End of sample audit. In a paid engagement this document is delivered with the client's own domain, a live re-check after fixes are applied, and a pass/fail verification line for every record changed.*
