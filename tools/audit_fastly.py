#!/usr/bin/env python3
"""Read-only inventory of an authorized Fastly Delivery service; no traffic probe."""
import argparse
import datetime
import json
import os
import re
import sys
import urllib.error
import urllib.request

BASE = "https://api.fastly.com"
FIELDS = (
    "name", "address", "port", "use_ssl", "ssl_check_cert",
    "override_host", "ssl_sni_hostname", "ssl_cert_hostname", "ssl_hostname",
    "min_tls_version", "max_tls_version", "ssl_ciphers",
    "connect_timeout", "first_byte_timeout", "between_bytes_timeout",
    "request_condition", "auto_loadbalance", "shield"
)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def get_list(path, token):
    request = urllib.request.Request(
        BASE + path, headers={"Fastly-Key": token, "Accept": "application/json"},
        method="GET")
    with urllib.request.build_opener(NoRedirect()).open(request, timeout=15) as response:
        raw = response.read(4 * 1024 * 1024 + 1)
    if len(raw) > 4 * 1024 * 1024:
        raise ValueError("API response too large")
    result = json.loads(raw)
    if not isinstance(result, list) or not all(isinstance(x, dict) for x in result):
        raise ValueError("Unexpected API response")
    return result


def normalized(value):
    return str(value or "").lower().rstrip(".")


def domain_matches(pattern, host):
    pattern, host = normalized(pattern), normalized(host)
    return pattern == host or (
        pattern.startswith("*.") and host.endswith(pattern[1:])
        and host.count(".") == pattern.count("."))


def assess(domains, backends, host):
    findings = []
    if not any(domain_matches(d.get("name"), host) for d in domains):
        findings.append("REQUEST_HOST_NOT_IN_VERSIONED_DOMAIN_LIST")
    if not backends:
        findings.append("NO_STATIC_BACKEND_FOUND")
    if len(backends) > 1:
        findings.append("MULTIPLE_BACKENDS_CHECK_REQUEST_CONDITIONS")
    for item in backends:
        name = item.get("name", "(unnamed)")
        if normalized(item.get("address")) == normalized(host):
            findings.append(name + ": POSSIBLE_ORIGIN_LOOP")
        if item.get("use_ssl") is True:
            if item.get("ssl_check_cert") is False:
                findings.append(name + ": ORIGIN_CERT_VALIDATION_DISABLED")
            elif item.get("ssl_check_cert") is None:
                findings.append(name + ": ORIGIN_CERT_VALIDATION_SETTING_UNSPECIFIED")
            if not (item.get("ssl_cert_hostname") or item.get("ssl_hostname")):
                findings.append(name + ": NO_EXPLICIT_ORIGIN_CERT_NAME")
        elif item.get("use_ssl") is False:
            findings.append(name + ": ORIGIN_TRANSPORT_IS_PLAINTEXT")
    return findings


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--service-id", required=True)
    parser.add_argument("--host", required=True, help="Authorized service HTTP hostname")
    args = parser.parse_args()
    if not re.fullmatch(r"[A-Za-z0-9]{1,128}", args.service_id):
        parser.error("Invalid service ID")
    if not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", args.host):
        parser.error("Invalid hostname")
    token = os.environ.get("FASTLY_API_TOKEN")
    if not token:
        parser.error("Set FASTLY_API_TOKEN locally to a restricted read-only token")
    prefix = "/service/" + args.service_id + "/version"
    try:
        versions = get_list(prefix, token)
        active = [v for v in versions if v.get("active") is True and not v.get("deleted_at")]
        result = {
            "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "scope": "CONFIGURATION_ONLY",
            "traffic_tested": False,
            "result": "UNVERIFIED",
            "requested_host": args.host,
            "active_versions": [v.get("number") for v in active],
            "findings": []
        }
        if len(active) != 1:
            result["findings"].append("EXPECTED_ONE_ACTIVE_VERSION")
        else:
            number = active[0].get("number")
            if type(number) is not int or number < 1:
                raise ValueError("Invalid active version")
            base = prefix + "/" + str(number)
            domains = get_list(base + "/domain", token)
            backends = get_list(base + "/backend", token)
            result["domains"] = [d.get("name") for d in domains]
            result["backends"] = [{k: b[k] for k in FIELDS if k in b} for b in backends]
            result["findings"] = assess(domains, backends, args.host)
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0
    except urllib.error.HTTPError as error:
        print("Fastly API HTTP " + str(error.code) + "; audit incomplete", file=sys.stderr)
    except (OSError, ValueError):
        print("Fastly API request or response failed; audit incomplete", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
