# Home IP Shodan Monitor

A lightweight Python script designed to run on a Raspberry Pi and append your current external IPv4 address to a Shodan network alert named **Home IP**. Existing IPs are preserved and normalised using `ipaddress.ip_network` so entries such as `203.0.113.10` and `203.0.113.10/32` are treated identically.

## Prerequisites

* Raspberry Pi (or any Linux host) running Python 3
* A Shodan account with network alert support and an API key
* An existing Shodan alert named `Home IP`

Install the required Python packages:

```bash
pip install shodan requests
```

## Configuration

Set your Shodan API key in the environment:

```bash
export SHODAN_API_KEY="your_api_key_here"
```

If your alert has a different name in Shodan, update `ALERT_NAME` at the top of `update_home_ip.py`.

## Usage

Run the script manually to test:

```bash
python3 /home/pi/update_home_ip.py
```

### Schedule Hourly with `cron`

1. Make the script executable:

   ```bash
   chmod +x /home/pi/update_home_ip.py
   ```

2. Open your user crontab:

   ```bash
   crontab -e
   ```

3. Add the following entry to run at minute `0` of every hour and log output:

   ```cron
   0 * * * * SHODAN_API_KEY="your_api_key_here" /usr/bin/python3 /home/pi/update_home_ip.py >> /home/pi/shodan_ip.log 2>&1
   ```

## Behaviour and Notes

* **Normalised duplicate checks:** Both existing alert entries and the current external IP are passed through `ipaddress.ip_network(..., strict=False)` before comparing, preventing duplicate entries across plain IP and `/32` CIDR formats.
* **History retention:** New IPs are appended to `filters.ip` rather than replacing previous addresses. Keep in mind that Shodan plans may limit how many IPs can be monitored under an alert.
* **Lookup fallbacks:** The script queries `api.ipify.org`, `ifconfig.me/ip`, and `checkip.amazonaws.com` in order if a lookup endpoint is unreachable.
