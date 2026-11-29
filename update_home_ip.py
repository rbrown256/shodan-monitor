#!/usr/bin/env python3
"""Append the current external IPv4 address to the 'Home IP' Shodan alert."""

import ipaddress
import os
import sys
import requests
import shodan

ALERT_NAME = "Home IP"
IP_LOOKUP_URLS = [
    "https://api.ipify.org",
    "https://ifconfig.me/ip",
    "https://checkip.amazonaws.com",
]


def normalise_ip(entry: str) -> str:
    """Return a canonical network or host string for comparison."""
    return str(ipaddress.ip_network(entry.strip(), strict=False))


def get_external_ip() -> str:
    """Return the current external IPv4 address."""
    for url in IP_LOOKUP_URLS:
        try:
            response = requests.get(url, timeout=10)
            response.raise_for_status()
            ip = response.text.strip()
            if ip:
                return ip
        except requests.RequestException:
            continue
    raise RuntimeError("Could not retrieve external IP address from lookup services.")


def main() -> int:
    """Check external IP and append it to the 'Home IP' alert if missing."""
    api_key = os.environ.get("SHODAN_API_KEY")
    if not api_key:
        print("Error: SHODAN_API_KEY environment variable is not set.", file=sys.stderr)
        return 1

    external_ip = get_external_ip()
    normalised_external = normalise_ip(external_ip)

    api = shodan.Shodan(api_key)

    alerts = api.alerts(include_expired=False)
    target_alert = next((a for a in alerts if a.get("name") == ALERT_NAME), None)

    if not target_alert:
        print(f"Error: Alert named '{ALERT_NAME}' was not found.", file=sys.stderr)
        return 1

    alert_id = target_alert["id"]
    current_ips = list(target_alert.get("filters", {}).get("ip", []))
    normalised_current = {normalise_ip(ip) for ip in current_ips}

    if normalised_external in normalised_current:
        print(f"IP {external_ip} is already in '{ALERT_NAME}'. No change needed.")
        return 0

    updated_ips = current_ips + [normalised_external]
    api.edit_alert(alert_id, updated_ips)
    print(f"Added {normalised_external} to '{ALERT_NAME}' ({alert_id}). Total IPs: {len(updated_ips)}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
