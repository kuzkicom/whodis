# Privacy and network safety

Whodis has no account system, telemetry, or background network activity.

## Preview a lookup

Open **Privacy preview** in the main or batch window, or add `--dry-run` to a CLI lookup.

```text
whodis inspect example.com --dry-run --save
whodis investigate example.com --dry-run --enrich ct --json
```

The preview lists configured services, possible contacts, optional services and local storage. It also explains any restrictions on snapshots. Some destinations depend on live referrals, DNS delegation or redirects.

The CLI reads your settings and target inputs. It skips lookups, credentials, resume-file access and output writes. The plan goes to standard output. Use `--redact` to hide public endpoint names.

## Optional services

- Globalping remote views require an explicit option.
- Select OTX, Certificate Transparency or RPKI with `--enrich`. Whodis reads the OTX key from the environment only when you select OTX.
- Research links stay local until you open them.
- `--cloud-ranges` reads cached ranges. Update them in Advanced or with `whodis data refresh cloud-ranges`.
- Automatically derived private-network destinations are blocked unless you allow private access.

## Sharing results

Use a privacy-redacted export or `--redact` to remove contact fields, raw responses and private resolver endpoints. Desktop privacy exports also omit resolver identities and free-form registry extras. Review the remaining names, technical records and findings before sharing.

Desktop results can expire after 30 minutes or be removed earlier to make room. Displayed results remain readable. Run a new lookup to export or retry after expiry.
