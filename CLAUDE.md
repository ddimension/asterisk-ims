# asterisk-ims

IMS UE (VoWiFi) for Asterisk: the SIM's number as a line. Plan in
docs/plan.md, spike results in docs/spike.md.

- Edit here only; build only under /vol/release/asterisk-ims.
- No real IMSIs, ICCIDs, numbers or serials in code, tests or docs; no
  internal addresses, host names or certificate fingerprints either (the
  repo is public): routers are "router A" / "router B", addresses from
  192.0.2.0/24.

## Credentials via sesa

| Item | Variable | Purpose |
|---|---|---|
| `Chateau rpcd asterisk (wwand.simauth)` | `RPCD_PW` | password of the rpcd login `asterisk` on router A; ubus over HTTPS, ACL `wwand-simauth` only (wwand.simauth list/identity/aka/:subscribe). Self-signed certificate: pin the SHA-256 fingerprint stored in the item |
| `NR7101 rpcd asterisk (wwand.simauth)` | `RPCD_PW` | password of the rpcd login `asterisk` on router B, ACL `wwand-simauth` only; line1 of the production host. Pin: field `tls_sha256` (uhttpd certificate valid until 2028-01-20) |
| `GitHub PAT asterisk-ims → debian_repository (DEBIAN_REPOSITORY_TOKEN)` | `GH_SECRET` | fine-grained token (ddimension/debian_repository, Contents read/write): set as the Actions secret `DEBIAN_REPOSITORY_TOKEN` of ddimension/asterisk-ims, for the release-import dispatch |

Address the item by its secret id with a mapping; through the grant id
alone sesa injected an empty value (2026-12-19). Never commit `.sesa/`.
