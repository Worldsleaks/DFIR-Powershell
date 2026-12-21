# Microsoft Sentinel and Defender XDR (3.15)

ArtifactHog 3.16 adds explicit, read-only hunting pivots for Microsoft Sentinel
via Azure Monitor Logs and Defender XDR via Microsoft Graph Security v1.0.
These are separate, operator-initiated operations; acquisition, desktop and MCP
remain offline unless an analyst explicitly runs this integration CLI.

## Authorization and fixed scope

Use an approved account or service principal in the intended enterprise tenant.
Obtain a short-lived access token through your organization's Entra ID workflow;
do not paste secrets into command arguments, evidence files, GitHub or AI chats.

- Sentinel: Log Analytics API audience and permissions plus workspace access
  restricted to the approved workspace and applicable table-level permissions.
  Set `ARTIFACTHOG_SENTINEL_TOKEN` in the protected process environment.
- Defender: Microsoft Graph audience and `ThreatHunting.Read.All` (delegated
  or application), with the applicable tenant and Defender permissions. Set
  `ARTIFACTHOG_DEFENDER_TOKEN` in the protected process environment.

Token acquisition, tenant selection and validation are deliberately external.
Only public-cloud endpoints are supported; government/sovereign clouds and
customer-defined endpoint URLs are not supported. Never share private IPs outside
the approved organization; `--allow-private-ip` is a separate explicit opt-in.
Remove credentials from the environment after use.

## Fixed hunting templates

| Provider | Table | Exact typed pivot |
|---|---|---|
| Sentinel | CommonSecurityLog (default) | SourceIP, DestinationIP |
| Sentinel | SigninLogs | IPAddress |
| Defender | DeviceNetworkEvents (default) | LocalIP, RemoteIP |
| Defender | DeviceFileEvents | SHA256 |
| Defender | DeviceProcessEvents | SHA256 |

All queries use a timezone-explicit half-open UTC interval (maximum seven days),
at most ten operator-approved indicators and up to 500 result rows (default
200). No arbitrary KQL, actions, response pagination, automated submissions,
proxy inheritance or redirects. Only the matching indicator values, UTC times
and original row/field positions are exported, not identities, filenames,
command lines, log messages or unrelated IPs. IPv6 text representations that
differ from the query's canonical representation may be missed. Tables and
fields depend on deployed telemetry and permissions; lack of matches is not
evidence of absence.

## Examples

From the analyst source distribution, with tokens configured outside the shell
history (illustrative values; authorize the actual workspace and indicators):

```bash
python -m artifacthog_analysis.integrations sentinel \
  --workspace aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee \
  --table CommonSecurityLog --indicator ip:8.8.8.8 \
  --start 2026-01-01T10:00:00Z --end 2026-01-01T11:00:00Z \
  --allow-network --approve-indicators --output sentinel-pivot.json
```

```bash
python -m artifacthog_analysis.integrations defender \
  --table DeviceFileEvents \
  --indicator sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa \
  --start 2026-01-01T10:00:00Z --end 2026-01-01T11:00:00Z \
  --allow-network --approve-indicators --output defender-pivot.json
```

The standalone desktop binary also accepts `integrations` followed by the same
arguments. Optional `--evidence`, `--verifier` and `--sha256` can link approved
IP observations to a verified local source; no raw acquisition is sent. SHA256
pivots are operator-approved, not automatically extracted from a case or linked
to an evidence hash. Use the existing local IOC registry for evidence matching.
The generated JSON includes fixed target, KQL, UTC interval, exact matches and
digest of each successful response; it is a derived untrusted lead, not sealed
remote evidence. Store in a protected analyst directory outside evidence.
Exit 0 = complete within scope; 2 = limited, omitted, capped, or remote failure;
1 = invalid input/authorization or local failure. Empty complete results can
only characterize the bounded query, not certify the environment.

## Validation

Automated mocked contracts verify request shape, exact field/indicator matching,
UTC limits, consent, redaction, cap/partial and HTTP failures. No live tenant has
been used. Before deployment, run the templates against a staging workspace
and authorized Defender tenant, using controlled events with known expected
results and an approved change record. Confirm credentials, table coverage,
time semantics and exit status; review least privilege and privacy.

Official references:
- [Azure Monitor Logs query API](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/api/request-format)
- [Azure Monitor API access](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/api/access-api)
- [Microsoft Graph Security runHuntingQuery v1.0](https://learn.microsoft.com/en-us/graph/api/security-security-runhuntingquery?view=graph-rest-1.0)
