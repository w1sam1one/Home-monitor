# Home Monitor

Home Monitor is a small Linux/Raspberry Pi **passive network-traffic monitor** with a local blue web dashboard. It discovers local IP/MAC addresses from packets it can see, measures per-device traffic, keeps short live history, and raises configurable alerts for unusual traffic patterns that may be consistent with DoS/DDoS activity.

> **Important:** Home Monitor does not perform ARP spoofing, man-in-the-middle interception, packet forwarding, blocking, or traffic modification. It only reads a copy of traffic. A Raspberry Pi connected to an ordinary home-router LAN port will usually see only its own traffic and broadcast/multicast packets. To monitor other devices, feed it mirrored traffic (SPAN/port mirroring), a network TAP, or supported flow data from the router/switch. A normal Python packet capture cannot bypass Wi-Fi client isolation or a router's NAT.

## Features

- Passive Ethernet capture on a configurable network interface.
- Promiscuous receive on the capture socket, so mirrored frames addressed to other devices are counted. This only affects what the sensor receives and ends when the service stops.
- IPv4/IPv6 packet parsing and ARP-based IP-to-MAC learning.
- Device names learned passively from DHCP requests and mDNS announcements, when a device sends them.
- Per-device upload/download bytes, packet counts, and live rates.
- Live traffic graph and device search in the web dashboard.
- Configurable thresholds for high upload/download, packet rate, new TCP connections, many destinations, inbound floods, and distributed traffic from multiple LAN devices.
- Alert hold time to reduce brief-spike false positives.
- Threshold values saved to `config.json` when changed in the dashboard.
- HTTP Basic Authentication generated during installation.
- systemd service with only `CAP_NET_RAW` for packet capture; it is not given `CAP_NET_ADMIN` and cannot change routes or interfaces.
- No external Python packages or cloud account required.

## Requirements

- Raspberry Pi 3/4/5 or another Linux host (64-bit Raspberry Pi OS / Debian / Ubuntu recommended).
- Python 3.9 or later.
- A managed switch/router that can mirror the relevant LAN ports/uplink to the capture port, or another passive packet-copy mechanism.
- A separate management path is recommended (Pi Wi-Fi or a second Ethernet adapter) if the Ethernet port is used as a mirror destination.

## Installation

Clone the repository on the Raspberry Pi:

```bash
git clone https://github.com/w1sam1one/home-monitor.git
cd home-monitor
```

Find interface names:

```bash
ip -br link
ip -br address
```

Install and select the interface connected to the mirror destination port (commonly `eth0` or `end0` on Raspberry Pi):

```bash
sudo ./scripts/install.sh eth0
```

If you leave out the interface name, the installer picks the first wired network card it finds. An existing `/etc/home-monitor/config.json` is kept, so to change the interface later, edit that file.

If an older, manually installed `home-monitor.service` exists, the installer replaces it and saves the old file as `/etc/systemd/system/home-monitor.service.bak`.

The installer creates a `home-monitor` system user, installs the program under `/opt/home-monitor`, stores configuration under `/etc/home-monitor`, creates a random dashboard password, and enables the systemd service. Save the username/password printed at the end of installation.

Open the dashboard from a device on the management LAN:

```text
http://<raspberry-pi-management-ip>:8080
```

The dashboard uses HTTP Basic Authentication. The initial username is `admin`; the installer prints the generated password once. Do not expose port 8080 to the public internet. HTTP Basic Authentication is not encrypted by plain HTTP, so use it only on a trusted LAN or put the dashboard behind a TLS reverse proxy/VPN.

To change the dashboard username/password, edit `/etc/home-monitor/home-monitor.env` and restart the service:

```bash
sudo nano /etc/home-monitor/home-monitor.env
sudo systemctl restart home-monitor
```

## Network layout

A typical layout is:

```text
              Internet
                 |
          Home router / AP
                 |
        Managed switch (LAN)
          |       |       |
        TV/PC   Wi-Fi AP  NAS
          \       |      /
           \-- traffic mirror --+
                                |
                         Raspberry Pi eth0
                         (capture only)
                                |
                      Raspberry Pi wlan0
                      (dashboard access)
```

Configure the switch's mirror session to copy the relevant ingress and egress traffic to the Raspberry Pi capture port. On some switches, a mirror destination port cannot also be used as a normal management connection. Use Wi-Fi or a second network adapter for management in that case.

### Wi-Fi clients

If the Wi-Fi access point is built into an all-in-one router, a mirror on an unrelated downstream switch may not include Wi-Fi client traffic. You need a router/AP that can export per-client flows or mirror the AP/router's LAN bridge/uplink before NAT. If the router cannot provide that, this sensor cannot reliably attribute all Wi-Fi traffic to individual clients. A wireless monitor-mode adapter is not equivalent to decrypted per-device IP monitoring and is not included in this project.

## Configuration

Edit:

```bash
sudo nano /etc/home-monitor/config.json
```

Important settings:

- `capture_interface`: interface receiving mirrored packets; set to `eth0`, `end0`, etc.
- `dashboard_host`: use `0.0.0.0` to listen on all local interfaces, or a specific management IP to bind only there.
- `dashboard_port`: web port (default `8080`).
- `lan_networks`: CIDRs considered local. Add your IPv4/IPv6 LAN networks if they are outside the private defaults.

Then restart:

```bash
sudo systemctl restart home-monitor
sudo systemctl status home-monitor
journalctl -u home-monitor -f
```

The dashboard can change only the DoS/DDoS thresholds. Interface and bind settings remain in the configuration file and are not changed from the web UI.

## DoS / DDoS threshold settings

Open **Inställningar** in the dashboard. You can change:

- Upload and download Mbps per device.
- Outbound packet rate per device.
- New TCP SYN connections per second.
- Number of unique destination IPs per minute.
- Inbound packet rate per local device.
- Potential inbound DDoS packet rate and minimum number of distinct external source IPs.
- Potential coordinated outbound flood rate and minimum number of internal devices targeting the same external IP.
- Measurement window and alert hold time.

These are heuristic indicators, not proof of an attack. Encrypted application traffic, NAT, incomplete mirroring, IPv6 prefix configuration, and normal high-bandwidth workloads affect what the sensor can conclude. Start with defaults, observe normal usage, and tune thresholds to the actual network.

## Commands

```bash
sudo systemctl status home-monitor
sudo systemctl restart home-monitor
sudo journalctl -u home-monitor -f
```

Update after pulling new code:

```bash
git pull
sudo ./scripts/update.sh
```

Uninstall but keep configuration:

```bash
sudo ./scripts/uninstall.sh
```

Remove everything including saved config and credentials:

```bash
sudo ./scripts/uninstall.sh --purge
```

## API

- `GET /healthz` — health check (no login).
- `GET /api/status` — current overview, devices, alerts, traffic history.
- `GET /api/devices` — discovered devices.
- `GET /api/alerts` — alert history.
- `GET /api/config` — threshold configuration.
- `POST /api/config` — update thresholds (authenticated).
- `POST /api/alerts/clear` — empty the alert list (authenticated).

## Privacy and security

This product can observe sensitive metadata (device IP/MAC addresses, timing, traffic volume, and connection patterns). Keep the sensor and dashboard on a trusted network, restrict switch mirror access, use a unique dashboard password, do not port-forward the dashboard, and get the network owner's consent before monitoring. The current version stores threshold settings only; traffic history and device counters are held in memory and reset on service restart. It does not record packet payloads.

## Development / tests

No third-party Python packages are needed:

```bash
python3 -m unittest discover -s tests -v
python3 -m py_compile src/home_monitor.py
```

## License

MIT. See [LICENSE](LICENSE).
