#!/usr/bin/env python3
"""Track external IPv4 addresses via a Shodan alert or a local file with InternetDB."""

import argparse
import ipaddress
import os
import sys
import time
from pathlib import Path
import requests

ALERT_NAME = "Home IP"
DEFAULT_IP_FILE = Path(__file__).resolve().parent / "home_ips.txt"
INTERNETDB_URL = "https://internetdb.shodan.io/{ip}"
IP_LOOKUP_URLS = [
    "https://api.ipify.org",
    "https://ifconfig.me/ip",
    "https://checkip.amazonaws.com",
]


def normalise_ip(entry: str) -> str:
    """Return a canonical network or host string for comparison."""
    return str(ipaddress.ip_network(entry.strip(), strict=False))


def to_host_ip(entry: str) -> str | None:
    """Return a plain single IP string, or None if the entry is a multi-host subnet."""
    network = ipaddress.ip_network(entry.strip(), strict=False)
    if network.num_addresses == 1:
        return str(network.network_address)
    return None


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


def run_alert_mode(external_ip: str, alert_name: str) -> int:
    """Append the external IP to an existing Shodan Network Alert."""
    try:
        import shodan
    except ImportError:
        print("Error: The 'shodan' package is required for alert mode.", file=sys.stderr)
        return 1

    api_key = os.environ.get("SHODAN_API_KEY")
    if not api_key:
        print("Error: SHODAN_API_KEY environment variable is not set.", file=sys.stderr)
        return 1

    normalised_external = normalise_ip(external_ip)
    api = shodan.Shodan(api_key)

    alerts = api.alerts(include_expired=False)
    target_alert = next((a for a in alerts if a.get("name") == alert_name), None)

    if not target_alert:
        print(f"Error: Alert named '{alert_name}' was not found.", file=sys.stderr)
        return 1

    alert_id = target_alert["id"]
    current_ips = list(target_alert.get("filters", {}).get("ip", []))
    normalised_current = {normalise_ip(ip) for ip in current_ips}

    if normalised_external in normalised_current:
        print(f"IP {external_ip} is already in '{alert_name}'. No change needed.")
        return 0

    updated_ips = current_ips + [normalised_external]
    api.edit_alert(alert_id, updated_ips)
    print(f"Added {normalised_external} to '{alert_name}' ({alert_id}). Total IPs: {len(updated_ips)}.")
    return 0


def load_local_ips(ip_file: Path) -> list[str]:
    """Load saved IP entries from a local text file."""
    if not ip_file.exists():
        return []
    entries = []
    for raw_line in ip_file.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if line and not line.startswith("#"):
            entries.append(line)
    return entries


def append_local_ip(ip_file: Path, ip_address: str) -> None:
    """Append a single IP address to the local text file."""
    ip_file.parent.mkdir(parents=True, exist_ok=True)
    with ip_file.open("a", encoding="utf-8") as handle:
        handle.write(f"{ip_address}\n")


def query_internetdb(ip_address: str) -> dict | None:
    """Query Shodan InternetDB for a single IPv4 address."""
    url = INTERNETDB_URL.format(ip=ip_address)
    response = requests.get(url, timeout=10)
    if response.status_code == 404:
        return None
    response.raise_for_status()
    return response.json()


def run_local_mode(external_ip: str, ip_file: Path) -> int:
    """Track external IPs in a local file and check each against Shodan InternetDB."""
    normalised_external = normalise_ip(external_ip)
    saved_entries = load_local_ips(ip_file)
    normalised_saved = {normalise_ip(entry) for entry in saved_entries}

    if normalised_external not in normalised_saved:
        append_local_ip(ip_file, external_ip)
        saved_entries.append(external_ip)
        print(f"Added {external_ip} to {ip_file}. Total tracked IPs: {len(saved_entries)}.")
    else:
        print(f"IP {external_ip} is already in {ip_file}. Total tracked IPs: {len(saved_entries)}.")

    print("\nShodan InternetDB Port Report:")
    print("-" * 50)

    ips_with_open_ports = 0

    for entry in saved_entries:
        host_ip = to_host_ip(entry)
        if host_ip is None:
            print(f"{entry}: skipped (InternetDB only supports single IP addresses)")
            continue

        marker = " (current)" if normalise_ip(entry) == normalised_external else ""

        try:
            data = query_internetdb(host_ip)
        except requests.RequestException as exc:
            print(f"{host_ip}{marker}: lookup failed ({exc})", file=sys.stderr)
            continue

        if data is None:
            print(f"{host_ip}{marker}: no open ports indexed")
        else:
            ports = data.get("ports", [])
            vulns = data.get("vulns", [])
            tags = data.get("tags", [])
            hostnames = data.get("hostnames", [])

            if ports:
                ips_with_open_ports += 1
                port_list = ", ".join(str(p) for p in sorted(ports))
                print(f"{host_ip}{marker}: OPEN PORTS -> {port_list}")
            else:
                print(f"{host_ip}{marker}: no open ports indexed")

            if vulns:
                print(f"  CVEs: {', '.join(vulns)}")
            if tags:
                print(f"  Tags: {', '.join(tags)}")
            if hostnames:
                print(f"  Hostnames: {', '.join(hostnames)}")

        time.sleep(0.5)

    print("-" * 50)
    print(f"Checked {len(saved_entries)} IP(s); {ips_with_open_ports} with indexed open ports.")
    return 0


def parse_args() -> argparse.Namespace:
    """Parse command-line options."""
    parser = argparse.ArgumentParser(
        description="Track your external IP via Shodan Alerts or a local file with InternetDB."
    )
    parser.add_argument(
        "--mode",
        choices=["local", "alert"],
        default="local",
        help="Use 'local' for file tracking + InternetDB (no account needed) or 'alert' for Shodan Network Alerts.",
    )
    parser.add_argument(
        "--ip-file",
        type=Path,
        default=DEFAULT_IP_FILE,
        help=f"Path to the local IP list for local mode (default: {DEFAULT_IP_FILE}).",
    )
    parser.add_argument(
        "--alert-name",
        default=ALERT_NAME,
        help=f"Shodan alert name for alert mode (default: '{ALERT_NAME}').",
    )
    return parser.parse_args()


def main() -> int:
    """Run the selected monitoring mode."""
    args = parse_args()
    external_ip = get_external_ip()

    if args.mode == "alert":
        return run_alert_mode(external_ip, args.alert_name)
    return run_local_mode(external_ip, args.ip_file)


if __name__ == "__main__":
    sys.exit(main())
