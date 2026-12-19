#!/usr/bin/env python3
"""Track external IPv4 addresses via a Shodan alert or a local file with InternetDB."""

import argparse
from email.message import EmailMessage
import ipaddress
import os
from pathlib import Path
import shutil
import smtplib
import subprocess
import sys
import time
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


def send_email(from_email: str, to_email: str, subject: str, body: str) -> None:
    """Send an email using the local sendmail interface (Postfix/Exim/msmtp) or localhost SMTP."""
    msg = EmailMessage()
    msg["From"] = from_email
    msg["To"] = to_email
    msg["Subject"] = subject
    msg.set_content(body)

    sendmail_path = shutil.which("sendmail") or (
        "/usr/sbin/sendmail" if Path("/usr/sbin/sendmail").is_file() else None
    )

    if sendmail_path:
        subprocess.run(
            [sendmail_path, "-f", from_email, "-t", "-oi"],
            input=msg.as_bytes(),
            check=True,
            capture_output=True,
        )
        return

    with smtplib.SMTP("localhost", 25, timeout=15) as smtp:
        smtp.send_message(msg)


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


def run_local_mode(
    external_ip: str,
    ip_file: Path,
    from_email: str | None = None,
    to_email: str | None = None,
    always_email: bool = False,
) -> int:
    """Track external IPs in a local file and check each against Shodan InternetDB."""
    normalised_external = normalise_ip(external_ip)
    saved_entries = load_local_ips(ip_file)
    normalised_saved = {normalise_ip(entry) for entry in saved_entries}

    report_lines: list[str] = []
    ip_added = False

    if normalised_external not in normalised_saved:
        append_local_ip(ip_file, external_ip)
        saved_entries.append(external_ip)
        ip_added = True
        report_lines.append(
            f"Added {external_ip} to {ip_file}. Total tracked IPs: {len(saved_entries)}."
        )
    else:
        report_lines.append(
            f"IP {external_ip} is already in {ip_file}. Total tracked IPs: {len(saved_entries)}."
        )

    report_lines.append("")
    report_lines.append("Shodan InternetDB Port Report:")
    report_lines.append("-" * 50)

    ips_with_open_ports = 0

    for entry in saved_entries:
        host_ip = to_host_ip(entry)
        if host_ip is None:
            report_lines.append(
                f"{entry}: skipped (InternetDB only supports single IP addresses)"
            )
            continue

        marker = " (current)" if normalise_ip(entry) == normalised_external else ""

        try:
            data = query_internetdb(host_ip)
        except requests.RequestException as exc:
            report_lines.append(f"{host_ip}{marker}: lookup failed ({exc})")
            continue

        if data is None:
            report_lines.append(f"{host_ip}{marker}: no open ports indexed")
        else:
            ports = data.get("ports", [])
            vulns = data.get("vulns", [])
            tags = data.get("tags", [])
            hostnames = data.get("hostnames", [])

            if ports:
                ips_with_open_ports += 1
                port_list = ", ".join(str(p) for p in sorted(ports))
                report_lines.append(f"{host_ip}{marker}: OPEN PORTS -> {port_list}")
            else:
                report_lines.append(f"{host_ip}{marker}: no open ports indexed")

            if vulns:
                report_lines.append(f"  CVEs: {', '.join(vulns)}")
            if tags:
                report_lines.append(f"  Tags: {', '.join(tags)}")
            if hostnames:
                report_lines.append(f"  Hostnames: {', '.join(hostnames)}")

        time.sleep(0.5)

    report_lines.append("-" * 50)
    report_lines.append(
        f"Checked {len(saved_entries)} IP(s); {ips_with_open_ports} with indexed open ports."
    )

    report_text = "\n".join(report_lines)
    print(report_text)

    if from_email and to_email:
        should_email = always_email or ip_added or ips_with_open_ports > 0
        if should_email:
            if ips_with_open_ports > 0:
                subject = f"[Shodan Local] Open ports detected on {ips_with_open_ports} IP(s)"
            elif ip_added:
                subject = f"[Shodan Local] New external IP detected: {external_ip}"
            else:
                subject = f"[Shodan Local] IP report ({len(saved_entries)} IP(s) checked)"

            try:
                send_email(from_email, to_email, subject, report_text)
                print(f"Email alert sent from {from_email} to {to_email}.")
            except (OSError, subprocess.CalledProcessError, smtplib.SMTPException) as exc:
                print(f"Error sending email: {exc}", file=sys.stderr)
                return 1
        else:
            print("No new IP or open ports found; email not sent.")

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
    parser.add_argument(
        "--from-email",
        help="Sender email address for local mode alerts (requires --to-email).",
    )
    parser.add_argument(
        "--to-email",
        help="Recipient email address for local mode alerts (requires --from-email).",
    )
    parser.add_argument(
        "--always-email",
        action="store_true",
        help="Send the report email even when no new IP or open ports are found.",
    )
    args = parser.parse_args()

    if bool(args.from_email) != bool(args.to_email):
        parser.error("--from-email and --to-email must be provided together.")

    return args


def main() -> int:
    """Run the selected monitoring mode."""
    args = parse_args()
    external_ip = get_external_ip()

    if args.mode == "alert":
        return run_alert_mode(external_ip, args.alert_name)
    return run_local_mode(
        external_ip,
        args.ip_file,
        from_email=args.from_email,
        to_email=args.to_email,
        always_email=args.always_email,
    )


if __name__ == "__main__":
    sys.exit(main())
