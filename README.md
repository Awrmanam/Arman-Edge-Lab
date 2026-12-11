# Arman Edge Lab

Native Android network diagnostics prototype, Android 10+ (ARM64). No Termux, browser or external runtime required after APK installation.

## Build
GitHub Actions: Build Android APK. The workflow builds a debug APK and verifies its signature and bundled Xray binary. Download the artifact after a successful run. Debug signing is not a permanent release signature. Device-level validation is pending.

## Use
Turn off other VPNs. Enter the service host/path you are authorized to test. Edit the domain bank, optionally add IPs, choose a TLS profile and ALPN, then start. DNS results are restricted to official Fastly ranges, with bounded sampling rather than exhaustive enumeration. TCP timing is not ICMP ping. TLS certificate chain and hostname validation remain enabled. HTTP results are independent of TLS. For actual VLESS/XHTTP checks, enable Real Test and enter your service UUID. The app attempts up to 20 verified TLS candidates using a temporary local Xray HTTP proxy; an HTTPS 204 and a second independent HTTPS 200 with a verified response body are needed for REAL_OK. Working JSON contains your UUID and remains private until copied. No credentials are committed or sent to analytics.

## Limits
One selected TLS profile per run; IPv4/IPv6 range sampling is bounded, no exhaustive address sweep. Native Android TLS is not identical to Xray/uTLS. Browser fingerprints may override cipher settings. No system-wide VPN, persistent background service or verified ECH support. A TLS success does not prove a proxy works. Use only endpoints and services you have permission to test and respect provider limits.

## 0.2.0
Quick reference test accepts a supported original VLESS/XHTTP/TLS link, independent of the scan. Unsupported options fail explicitly. Debug logs are captured in a bounded tail, with UUIDs and common credential patterns redacted. Keep reports private and inspect before sharing. Only successful end-to-end tests export a config. Reference mode preserves supported link options and does not guarantee support for every client-specific extension. Device verification pending.

## 0.2.1 — evidence-based real test

- REAL_OK requires two non-cached HTTPS requests through the local Xray HTTP proxy, including a bounded response-body check against example.com. It verifies proxy traffic, not system-wide VPN, sustained upload throughput, or every destination. A probe-site failure is inconclusive; no working configuration is exported.
- Reports include configured ALPN, cipher settings, fingerprint, padding, mode, payload bytes, and a failure diagnosis. XHTTP_HTTP_500_HOP_UNKNOWN means an upload-related HTTP 500 was observed; it is not attribution to the CDN or origin. Compare edge and origin logs at the test time.
- Original certificate pins are preserved, not silently replaced or relaxed. Xray's explicit certificate pin mode can replace ordinary PKI validation; reports distinguish that mode from normal verification. Prefer service-owned certificate identities and do not disable certificate checks.
- No new address scanning or automatic CDN configuration mutation is introduced.

### Read-only Fastly audit

On a trusted machine, use a service-restricted read-only Fastly API token in the FASTLY_API_TOKEN environment variable (never put it in the command line, repository, or report). Run:

```sh
python3 tools/audit_fastly.py --service-id YOUR_SERVICE_ID --host YOUR_SERVICE_HOST
```

The audit inventories the active version's domains and static backends, including TLS settings, host override and timeout metadata. It emits only configuration evidence, never REAL_OK. Dynamic backend selection, custom VCL, versionless domains and WAF behavior require separate inspection. It does not retrieve backend private keys or print the API token. Treat reports as private because they contain service topology.

References: https://www.fastly.com/documentation/reference/api/services/backend/ and https://xtls.github.io/en/config/transports/tls.html


## 0.8.0 — Discovery workspace (V8)

Native Android 10+ ARM64, no Termux or remote scan server. Import a VLESS/XHTTP/TLS reference profile for a service you are authorized to test. The original profile is tested before bounded discovery. Only destination address and SNI change; existing pin, verification name, transport, encryption and fingerprint settings are preserved. No new certificate is automatically trusted. The original diagnostic screen remains accessible.

- On-device network detection; an active system VPN or network change aborts discovery.
- Tranco top-domain list (bounded reading, cached daily), rotating root families, Cert Spotter CT queries with bounded pagination and rate-limit handling, and offline root bank. Domain DNS classification is evidence, not proof of CDN ownership.
- Official Fastly DNS pools and validated range snapshot/live API. No exhaustive address sweeps. Manual IPs must be in the listed ranges.
- Independent IP and SNI axes followed by a bounded cross-check of successful axes; Domain focus fixes the reference IP while testing more names.
- Real Xray: HTTPS reachability and body verification, exit-IP observation, bounded actual download/upload, and one or three independent rounds. PASS requires all rounds and the specified exit IP; TRANSFER_OK means all rounds passed without an expected-IP comparison. Speed endpoints can fail independently of the tunnel; a failed test is not conclusive.
- Local SQLite measurement history, recent same-profile/network cache (success six hours, failures 30 minutes), explicit retest by unchecking reuse. Cache is not proof of current connectivity. Source metadata and timestamps are exported without UUIDs or full links; VLESS copy is an explicit action.
- Four bounded profiles with a payload estimate. A foreground scan stops when leaving the activity or on a network change; completed measurements remain available. No telemetry or automatic changes to CDN services.
- Android CI builds a debug APK, not a production-signed release. Physical device and live ISP validation are still required. HTTPS probes use Cloudflare speed endpoints, trace and other public test sites; direct network access to online discovery sources may be unavailable, so cached/bundled data is used. CT queries, DNS and probe destinations are public network requests. Do not use this tool on services you lack permission to test.

Sources: https://tranco-list.eu/ ; https://sslmate.com/help/reference/ct_search_api_v1 ; https://www.fastly.com/documentation/guides/concepts/routing-traffic-to-fastly/

## 0.9.0 — usability refresh

Visible VLESS input by default (optional hide), independent Scan / Results / Settings pages, inline link validation, direct reference-only traffic testing, copy all successful links, reduced view rebuilding while scanning, and fresh measurements by default. Existing Xray discovery and certificate validation behavior is preserved. The profile is not stored in preferences. Device validation remains required.
