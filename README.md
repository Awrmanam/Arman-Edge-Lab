# Arman Edge Lab

Native Android network diagnostics prototype, Android 10+ (ARM64). No Termux, browser or external runtime required after APK installation.

## Build
GitHub Actions: Build Android APK. The workflow builds a debug APK and verifies its signature and bundled Xray binary. Download the artifact after a successful run. Debug signing is not a permanent release signature. Device-level validation is pending.

## Use
Turn off other VPNs. Enter the service host/path you are authorized to test. Edit the domain bank, optionally add IPs, choose a TLS profile and ALPN, then start. DNS results are restricted to official Fastly ranges, with bounded sampling rather than exhaustive enumeration. TCP timing is not ICMP ping. TLS certificate chain and hostname validation remain enabled. HTTP results are independent of TLS. For actual VLESS/XHTTP checks, enable Real Test and enter your service UUID. The app attempts up to 20 verified TLS candidates using a temporary local Xray HTTP proxy; two HTTPS 204 responses are needed for REAL_OK. Working JSON contains your UUID and remains private until copied. No credentials are committed or sent to analytics.

## Limits
One selected TLS profile per run; IPv4/IPv6 range sampling is bounded, no exhaustive address sweep. Native Android TLS is not identical to Xray/uTLS. Browser fingerprints may override cipher settings. No system-wide VPN, persistent background service or verified ECH support. A TLS success does not prove a proxy works. Use only endpoints and services you have permission to test and respect provider limits.

## 0.2.0
Quick reference test accepts a supported original VLESS/XHTTP/TLS link, independent of the scan. Unsupported options fail explicitly. Debug logs are captured in a bounded tail, with UUIDs and common credential patterns redacted. Keep reports private and inspect before sharing. Only successful end-to-end tests export a config. Reference mode preserves supported link options and does not guarantee support for every client-specific extension. Device verification pending.
