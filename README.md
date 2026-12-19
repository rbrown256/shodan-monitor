# Home IP Shodan Monitor

A lightweight Python script designed to run on a Raspberry Pi to track your external IPv4 address history and check for open ports via Shodan.

It supports two modes:

* **`local` (default, no account required):** Appends new external IPs to a local text file, queries Shodan's free **InternetDB API** for indexed open ports, tags, hostnames, and CVEs, and optionally sends email alerts using your local mail transfer agent (Postfix, Exim, `msmtp-mta`, or `localhost:25`).
* **`alert` (Shodan membership/API key required):** Appends new external IPs to an existing Shodan Network Alert while preserving previously recorded IPs.

## Prerequisites

* Raspberry Pi (or any Linux host) running Python 3.10+
* `requests` Python package:

  ```bash
  pip install requests
  ```
* **Optional (for `--mode alert` only):** The `shodan` package and a Shodan API key with Network Alert support:

  ```bash
  pip install shodan
  ```
* **Optional (for email alerts in `--mode local`):** A local mail transfer agent providing `/usr/sbin/sendmail` (such as Postfix, Exim, or `msmtp-mta`) or a local SMTP listener on `localhost:25`.

## Command-Line Options

| Option | Default | Description |
| :--- | :--- | :--- |
| `--mode` | `local` | Choose `local` (file + InternetDB) or `alert` (Shodan Network Alerts). |
| `--ip-file` | `./home_ips.txt` | Path to the local IP history file used in `local` mode. |
| `--from-email` | *(none)* | Sender email address for `local` mode alerts (requires `--to-email`). |
| `--to-email` | *(none)* | Recipient email address for `local` mode alerts (requires `--from-email`). |
| `--always-email` | `False` | Send the report email even if no new IP or open ports are found (useful for testing). |
| `--alert-name` | `Home IP` | Name of the Shodan Network Alert to update in `alert` mode. |

## Usage

### Local Mode (No Shodan Account Needed)

Run a manual check and print the report to the terminal:

```bash
python3 /home/pi/update_home_ip.py --mode local --ip-file /home/pi/home_ips.txt
```

Run with local email alerts (emails only when a new IP is added or open ports are detected):

```bash
python3 /home/pi/update_home_ip.py --mode local \
  --ip-file /home/pi/home_ips.txt \
  --from-email pi@yourdomain.co.uk \
  --to-email you@yourdomain.co.uk
```

Test mail delivery immediately by forcing an email:

```bash
python3 /home/pi/update_home_ip.py --mode local \
  --from-email pi@yourdomain.co.uk \
  --to-email you@yourdomain.co.uk \
  --always-email
```

### Alert Mode (Shodan Account Required)

Export your API key and target your Shodan Network Alert:

```bash
SHODAN_API_KEY="your_api_key_here" python3 /home/pi/update_home_ip.py \
  --mode alert \
  --alert-name "Home IP"
```

## Scheduling with `cron`

1. Make the script executable:

   ```bash
   chmod +x /home/pi/update_home_ip.py
   ```

2. Open your crontab:

   ```bash
   crontab -e
   ```

3. Add a daily job (for example, 08:00 every day) in `local` mode with email alerts:

   ```cron
   0 8 * * * /usr/bin/python3 /home/pi/update_home_ip.py --mode local --ip-file /home/pi/home_ips.txt --from-email pi@yourdomain.co.uk --to-email you@yourdomain.co.uk >> /home/pi/shodan_ip.log 2>&1
   ```

## Behaviour and Notes

* **Normalised duplicate checks:** All IP entries are normalised with `ipaddress.ip_network(..., strict=False)` before comparison, so `203.0.113.10` and `203.0.113.10/32` are treated as the same address.
* **History retention:** Old IPs are kept in `home_ips.txt` (or in your Shodan alert) rather than overwritten.
* **InternetDB cadence:** Shodan's InternetDB is free for non-commercial use and updates roughly once a week. A `404` response means no open ports are currently indexed for that IP.
* **Mail dispatch:** When `--from-email` and `--to-email` are set, the script checks `PATH` and `/usr/sbin/sendmail` first, falling back to `localhost:25` via `smtplib` if no `sendmail` binary is available.
* **Lookup fallbacks:** External IP detection queries `api.ipify.org`, `ifconfig.me/ip`, and `checkip.amazonaws.com` in order.