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
