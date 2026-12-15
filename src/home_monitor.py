#!/usr/bin/env python3
"""Home Monitor: passive LAN traffic monitor with a local web dashboard.

The sensor only receives and counts packets. It does not spoof ARP, forward,
block, or modify network traffic. Full-network visibility requires a SPAN/mirror
port or network TAP.
"""

from __future__ import annotations

import argparse
import base64
import collections
import ipaddress
import json
import logging
import os
import signal
import socket
import struct
import threading
import time
import urllib.parse
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional, Set, Tuple

APP_VERSION = "0.1.0"
LOG = logging.getLogger("home-monitor")
ETH_P_ALL = 0x0003

DEFAULT_CONFIG: Dict[str, Any] = {
    "capture_interface": "eth0",
    "dashboard_host": "0.0.0.0",
    "dashboard_port": 8080,
    "lan_networks": [
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"
    ],
    "history_points": 90,
    "thresholds": {
        "window_seconds": 10,
        "alert_hold_seconds": 10,
        "upload_mbps": 20.0,
        "download_mbps": 100.0,
        "packets_per_second": 3000,
        "new_connections_per_second": 100,
        "unique_destinations_per_minute": 120,
        "inbound_packets_per_second": 3000,
        "ddos_inbound_packets_per_second": 3000,
        "ddos_min_external_sources": 8,
        "ddos_outbound_packets_per_second": 3000,
        "ddos_min_internal_devices": 3,
    },
}

THRESHOLD_RULES = {
    "window_seconds": (5, 60, int),
    "alert_hold_seconds": (1, 120, int),
    "upload_mbps": (0.1, 10000.0, float),
    "download_mbps": (0.1, 10000.0, float),
    "packets_per_second": (10, 2_000_000, int),
    "new_connections_per_second": (1, 1_000_000, int),
    "unique_destinations_per_minute": (1, 100_000, int),
    "inbound_packets_per_second": (10, 2_000_000, int),
    "ddos_inbound_packets_per_second": (10, 2_000_000, int),
    "ddos_min_external_sources": (2, 100_000, int),
    "ddos_outbound_packets_per_second": (10, 2_000_000, int),
    "ddos_min_internal_devices": (2, 100_000, int),
}


def deep_merge(base: Dict[str, Any], supplied: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(base)
    for key, value in supplied.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = deep_merge(out[key], value)
        else:
            out[key] = value
    return out


def load_config(path: Path) -> Dict[str, Any]:
    cfg = dict(DEFAULT_CONFIG)
    if path.exists():
        try:
            parsed = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(parsed, dict):
                raise ValueError("Config must be a JSON object")
            cfg = deep_merge(DEFAULT_CONFIG, parsed)
        except Exception as exc:
            raise RuntimeError("Could not read config %s: %s" % (path, exc)) from exc
    validate_config(cfg)
    return cfg


def validate_config(cfg: Dict[str, Any]) -> None:
    iface = cfg.get("capture_interface")
    if not isinstance(iface, str) or not iface or len(iface) > 32:
        raise ValueError("capture_interface must be a valid interface name")
    host = cfg.get("dashboard_host")
    if not isinstance(host, str) or not host:
        raise ValueError("dashboard_host cannot be empty")
    port = int(cfg.get("dashboard_port", 8080))
    if not 1 <= port <= 65535:
        raise ValueError("dashboard_port must be between 1 and 65535")
    networks = cfg.get("lan_networks")
    if not isinstance(networks, list) or not networks:
        raise ValueError("lan_networks must contain at least one CIDR")
    for network in networks:
        ipaddress.ip_network(network, strict=False)
    thresholds = cfg.get("thresholds")
    if not isinstance(thresholds, dict):
        raise ValueError("thresholds must be an object")
    for key, (low, high, cast) in THRESHOLD_RULES.items():
        value = cast(thresholds.get(key, DEFAULT_CONFIG["thresholds"][key]))
        if value < low or value > high:
            raise ValueError("%s must be between %s and %s" % (key, low, high))


def atomic_save_json(path: Path, data: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    os.replace(str(tmp), str(path))


def interface_exists(name: str) -> bool:
    return Path("/sys/class/net").joinpath(name).exists()


def interface_networks(name: str) -> List[str]:
    """Return configured interface networks using `ip`; empty if unavailable."""
    import subprocess
    try:
        result = subprocess.run(
            ["ip", "-j", "addr", "show", "dev", name],
            capture_output=True, text=True, timeout=3, check=False
        )
        data = json.loads(result.stdout or "[]")
        found: List[str] = []
        for item in data:
            for addr in item.get("addr_info", []):
                local = addr.get("local")
                prefix = addr.get("prefixlen")
                if local is None or prefix is None:
                    continue
                ip_obj = ipaddress.ip_address(local)
                if ip_obj.is_loopback or ip_obj.is_link_local:
                    continue
                found.append(str(ipaddress.ip_network("%s/%s" % (local, prefix), strict=False)))
        return found
    except Exception:
        return []


class HomeMonitor:
    def __init__(self, config: Dict[str, Any], config_path: Path):
        self.config = config
        self.config_path = config_path
        self.lock = threading.RLock()
        self.stop_event = threading.Event()
        self.started_at = time.time()
        self.capture_ok = False
        self.capture_error: Optional[str] = None
        self.packet_count = 0
        self.byte_count = 0
        self.last_packet_at: Optional[float] = None
        self.devices: Dict[str, Dict[str, Any]] = {}
        self.mac_by_ip: Dict[str, str] = {}
        # Hostnames learned passively from DHCP requests and mDNS announcements.
        self.name_by_ip: Dict[str, str] = {}
        self.name_by_mac: Dict[str, str] = {}
        self.history: Deque[Dict[str, Any]] = collections.deque(maxlen=int(config.get("history_points", 90)))
        self.alerts: Deque[Dict[str, Any]] = collections.deque(maxlen=200)
        self.active_conditions: Dict[str, float] = {}
        self.active_alert_ids: Dict[str, str] = {}
        self.external_dest_events: Dict[str, Deque[Tuple[float, str]]] = collections.defaultdict(lambda: collections.deque(maxlen=100000))
        self.external_source_events: Dict[str, Deque[Tuple[float, str]]] = collections.defaultdict(lambda: collections.deque(maxlen=100000))
        self.local_networks: List[Any] = []
        self.capture_thread: Optional[threading.Thread] = None
        self.sampler_thread: Optional[threading.Thread] = None
        self._refresh_networks()

    def _refresh_networks(self) -> None:
        nets = list(self.config.get("lan_networks", []))
        nets.extend(interface_networks(self.config["capture_interface"]))
        self.local_networks = []
        seen: Set[str] = set()
        for item in nets:
            try:
                network = ipaddress.ip_network(item, strict=False)
                key = str(network)
                if key not in seen:
                    self.local_networks.append(network)
                    seen.add(key)
            except ValueError:
                LOG.warning("Ignoring invalid LAN network: %s", item)

    def is_local(self, ip_text: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip_text)
            if addr.is_multicast or addr.is_loopback or addr.is_unspecified:
                return False
            return any(addr.version == net.version and addr in net for net in self.local_networks)
        except ValueError:
            return False

    def _device(self, ip_text: str, mac: Optional[str], now: float) -> Dict[str, Any]:
        item = self.devices.get(ip_text)
        if item is None:
            item = {
                "ip": ip_text, "mac": mac or self.mac_by_ip.get(ip_text) or "Unknown",
                "first_seen": now, "last_seen": now,
                "up_bytes": 0, "down_bytes": 0, "up_packets": 0, "down_packets": 0,
                "up_bps": 0.0, "down_bps": 0.0, "up_pps": 0.0, "down_pps": 0.0,
                "prev_up_bytes": 0, "prev_down_bytes": 0,
                "prev_up_packets": 0, "prev_down_packets": 0,
                "recent_out": collections.deque(maxlen=50000),
                "recent_in": collections.deque(maxlen=50000),
                "active": True,
            }
            self.devices[ip_text] = item
        if mac and mac != "00:00:00:00:00:00":
            item["mac"] = mac.lower()
            self.mac_by_ip[ip_text] = mac.lower()
        elif ip_text in self.mac_by_ip and item["mac"] == "Unknown":
            item["mac"] = self.mac_by_ip[ip_text]
        item["last_seen"] = now
        item["active"] = True
        return item

    def _learn_arp(self, payload: bytes, now: float) -> None:
        if len(payload) < 28:
            return
        htype, ptype, hlen, plen, oper = struct.unpack("!HHBBH", payload[:8])
        if htype != 1 or ptype != 0x0800 or hlen != 6 or plen != 4:
            return
        mac = ":".join("%02x" % b for b in payload[8:14])
        sender_ip = socket.inet_ntoa(payload[14:18])
        target_ip = socket.inet_ntoa(payload[24:28])
        with self.lock:
            if self.is_local(sender_ip):
                self.mac_by_ip[sender_ip] = mac
                self._device(sender_ip, mac, now)
            if oper == 2 and self.is_local(target_ip):
                self.mac_by_ip[target_ip] = ":".join("%02x" % b for b in payload[18:24])

    def _parse_ethernet(self, frame: bytes) -> Optional[Tuple[str, str, int, int, bool, str, str]]:
        if len(frame) < 14:
            return None
        src_mac = ":".join("%02x" % b for b in frame[6:12])
        dst_mac = ":".join("%02x" % b for b in frame[0:6])
        eth_type = struct.unpack("!H", frame[12:14])[0]
        offset = 14
        # Support common 802.1Q / QinQ VLAN tags.
        for _ in range(2):
            if eth_type in (0x8100, 0x88A8, 0x9100):
                if len(frame) < offset + 4:
                    return None
                eth_type = struct.unpack("!H", frame[offset + 2:offset + 4])[0]
                offset += 4
            else:
                break
        if eth_type == 0x0806:
            self._learn_arp(frame[offset:], time.time())
            return None
        if eth_type == 0x0800:
            parsed = self._parse_ipv4(frame, offset)
        elif eth_type == 0x86DD:
            parsed = self._parse_ipv6(frame, offset)
        else:
            return None
        if not parsed:
            return None
        src_ip, dst_ip, ip_bytes, proto, new_tcp = parsed
        return src_ip, dst_ip, ip_bytes, proto, new_tcp, src_mac, dst_mac  # type: ignore[return-value]

    def _parse_ipv4(self, frame: bytes, offset: int) -> Optional[Tuple[str, str, int, int, bool]]:
        if len(frame) < offset + 20:
            return None
        version_ihl = frame[offset]
        if version_ihl >> 4 != 4:
            return None
        ihl = (version_ihl & 0x0F) * 4
        if ihl < 20 or len(frame) < offset + ihl:
            return None
        total_len = struct.unpack("!H", frame[offset + 2:offset + 4])[0]
        proto = frame[offset + 9]
        src = socket.inet_ntoa(frame[offset + 12:offset + 16])
        dst = socket.inet_ntoa(frame[offset + 16:offset + 20])
        new_tcp = False
        # Ignore non-first fragments; their transport header is not present.
        frag = struct.unpack("!H", frame[offset + 6:offset + 8])[0]
        if proto == 6 and (frag & 0x1FFF) == 0 and len(frame) >= offset + ihl + 14:
            flags = frame[offset + ihl + 13]
            new_tcp = bool(flags & 0x02) and not bool(flags & 0x10)
        return src, dst, total_len or (len(frame) - offset), proto, new_tcp

    def _parse_ipv6(self, frame: bytes, offset: int) -> Optional[Tuple[str, str, int, int, bool]]:
        if len(frame) < offset + 40 or frame[offset] >> 4 != 6:
            return None
        payload_len = struct.unpack("!H", frame[offset + 4:offset + 6])[0]
        next_header = frame[offset + 6]
        src = str(ipaddress.IPv6Address(frame[offset + 8:offset + 24]))
        dst = str(ipaddress.IPv6Address(frame[offset + 24:offset + 40]))
        new_tcp = False
        if next_header == 6 and len(frame) >= offset + 40 + 14:
            flags = frame[offset + 40 + 13]
            new_tcp = bool(flags & 0x02) and not bool(flags & 0x10)
        return src, dst, payload_len + 40, next_header, new_tcp

    @staticmethod
    def _clean_name(raw: bytes) -> str:
        text = raw.decode("utf-8", "replace").strip().rstrip(".")
        if text.lower().endswith(".local"):
            text = text[:-6]
        text = "".join(ch for ch in text if ch.isprintable() and ch != "\ufffd")
        return text[:63]

    @staticmethod
    def _udp_payload(frame: bytes) -> Optional[Tuple[int, int, bytes]]:
        """Return (source port, destination port, payload) of an unfragmented UDP packet."""
        if len(frame) < 14:
            return None
        eth_type = struct.unpack("!H", frame[12:14])[0]
        offset = 14
        for _ in range(2):
            if eth_type in (0x8100, 0x88A8, 0x9100) and len(frame) >= offset + 4:
                eth_type = struct.unpack("!H", frame[offset + 2:offset + 4])[0]
                offset += 4
        if eth_type == 0x0800 and len(frame) >= offset + 20:
            if struct.unpack("!H", frame[offset + 6:offset + 8])[0] & 0x3FFF:
                return None
            offset += (frame[offset] & 0x0F) * 4
        elif eth_type == 0x86DD and len(frame) >= offset + 40:
            offset += 40
        else:
            return None
        if len(frame) < offset + 8:
            return None
        sport, dport = struct.unpack("!HH", frame[offset:offset + 4])
        return sport, dport, frame[offset + 8:]

    @staticmethod
    def _dns_name(data: bytes, pos: int) -> Optional[Tuple[bytes, int]]:
        labels: List[bytes] = []
        end: Optional[int] = None
        for _ in range(64):
            if pos >= len(data):
                return None
            length = data[pos]
            if length == 0:
                return b".".join(labels), (end if end is not None else pos + 1)
            if length & 0xC0 == 0xC0:
                if pos + 1 >= len(data):
                    return None
                if end is None:
                    end = pos + 2
                pos = ((length & 0x3F) << 8) | data[pos + 1]
                continue
            if length & 0xC0:
                return None
            labels.append(data[pos + 1:pos + 1 + length])
            pos += 1 + length
        return None

    def _remember_name(self, name: str, ip_text: Optional[str], mac: Optional[str]) -> None:
        if not name:
            return
        with self.lock:
            if len(self.name_by_ip) > 4096:
                self.name_by_ip.clear()
            if len(self.name_by_mac) > 4096:
                self.name_by_mac.clear()
            if ip_text and self.is_local(ip_text):
                self.name_by_ip[ip_text] = name
            if mac and mac != "00:00:00:00:00:00":
                self.name_by_mac[mac.lower()] = name

    def _learn_dhcp(self, data: bytes) -> None:
        """Hostname (option 12) a client sends in its own DHCP request."""
        if len(data) < 244 or data[0] != 1 or data[2] != 6 or data[236:240] != b"\x63\x82\x53\x63":
            return
        mac = ":".join("%02x" % b for b in data[28:34])
        ip_text: Optional[str] = None
        if data[12:16] != b"\x00\x00\x00\x00":
            ip_text = socket.inet_ntoa(data[12:16])
        name = ""
        pos = 240
        while pos < len(data):
            code = data[pos]
            if code == 255:
                break
            if code == 0:
                pos += 1
                continue
            if pos + 2 > len(data):
                break
            length = data[pos + 1]
            value = data[pos + 2:pos + 2 + length]
            if code == 12:
                name = self._clean_name(value)
            elif code == 50 and length == 4:
                ip_text = socket.inet_ntoa(value)
            pos += 2 + length
        self._remember_name(name, ip_text, mac)

    def _learn_mdns(self, data: bytes, src_ip: str, src_mac: str) -> None:
        """Hostname a device announces for its own address in an mDNS response."""
        if len(data) < 12 or not data[2] & 0x80:
            return
        qd, an, ns, ar = struct.unpack("!HHHH", data[4:12])
        pos = 12
        for _ in range(min(qd, 32)):
            parsed = self._dns_name(data, pos)
            if not parsed:
                return
            pos = parsed[1] + 4
        try:
            src_packed = ipaddress.ip_address(src_ip).packed
        except ValueError:
            return
        for _ in range(min(an + ns + ar, 64)):
            parsed = self._dns_name(data, pos)
            if not parsed or parsed[1] + 10 > len(data):
                return
            raw_name, pos = parsed
            rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", data[pos:pos + 10])
            rdata = data[pos + 10:pos + 10 + rdlen]
            pos += 10 + rdlen
            if rtype in (1, 28) and rdata == src_packed:
                self._remember_name(self._clean_name(raw_name), src_ip, src_mac)
                return

    def _learn_names(self, frame: bytes, src_ip: str, src_mac: str) -> None:
        udp = self._udp_payload(frame)
        if not udp:
            return
        sport, dport, data = udp
        if sport == 68 and dport == 67:
            self._learn_dhcp(data)
        elif sport == 5353:
            self._learn_mdns(data, src_ip, src_mac)

    def process_frame(self, frame: bytes) -> None:
        now = time.time()
        parsed = self._parse_ethernet(frame)
        if not parsed:
            return
        src_ip, dst_ip, packet_bytes, proto, new_tcp, src_mac, dst_mac = parsed
        if proto == 17:
            try:
                self._learn_names(frame, src_ip, src_mac)
            except Exception:  # never let a malformed name packet stop the capture
                LOG.debug("Could not parse name packet", exc_info=True)
        src_local = self.is_local(src_ip)
        dst_local = self.is_local(dst_ip)
        if not src_local and not dst_local:
            return
        with self.lock:
            self.packet_count += 1
            self.byte_count += packet_bytes
            self.last_packet_at = now
            if src_local:
                src = self._device(src_ip, src_mac, now)
                src["up_bytes"] += packet_bytes
                src["up_packets"] += 1
                src["recent_out"].append((now, dst_ip, packet_bytes, new_tcp))
                if not dst_local:
                    q = self.external_dest_events[dst_ip]
                    q.append((now, src_ip))
            if dst_local:
                dst = self._device(dst_ip, dst_mac, now)
                dst["down_bytes"] += packet_bytes
                dst["down_packets"] += 1
                dst["recent_in"].append((now, src_ip, packet_bytes))
                if not src_local:
                    q = self.external_source_events[dst_ip]
                    q.append((now, src_ip))

    @staticmethod
    def _enable_promiscuous(sock: socket.socket, iface: str) -> None:
        """Receive frames addressed to other MACs, as delivered by a mirror port.

        Without this the network card drops mirrored frames that are not
        addressed to it. The membership belongs to this socket, needs only
        CAP_NET_RAW, and is removed by the kernel when the socket closes.
        """
        SOL_PACKET, PACKET_ADD_MEMBERSHIP, PACKET_MR_PROMISC = 263, 1, 1
        try:
            mreq = struct.pack("iHH8s", socket.if_nametoindex(iface), PACKET_MR_PROMISC, 0, b"")
            sock.setsockopt(SOL_PACKET, PACKET_ADD_MEMBERSHIP, mreq)
        except OSError as exc:
            LOG.warning("Could not enable promiscuous mode on %s: %s", iface, exc)

    def capture_loop(self) -> None:
        iface = self.config["capture_interface"]
        sock: Optional[socket.socket] = None
        try:
            if not interface_exists(iface):
                raise RuntimeError("Network interface '%s' does not exist" % iface)
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
            sock.bind((iface, 0))
            self._enable_promiscuous(sock, iface)
            sock.settimeout(1.0)
            with self.lock:
                self.capture_ok = True
                self.capture_error = None
            LOG.info("Passive packet capture started on %s", iface)
            while not self.stop_event.is_set():
                try:
                    frame, _ = sock.recvfrom(65535)
                    self.process_frame(frame)
                except socket.timeout:
                    continue
                except OSError as exc:
                    if not self.stop_event.is_set():
                        raise
                    LOG.debug("Capture socket closed: %s", exc)
        except Exception as exc:
            with self.lock:
                self.capture_ok = False
                self.capture_error = str(exc)
            LOG.exception("Packet capture failed")
        finally:
            if sock:
                sock.close()
            with self.lock:
                self.capture_ok = False

    @staticmethod
    def _prune(q: Deque[Tuple[Any, ...]], cutoff: float) -> None:
        while q and q[0][0] < cutoff:
            q.popleft()

    def _raise_condition(self, key: str, title: str, detail: str, severity: str, now: float, hold: int, device_ip: Optional[str] = None) -> None:
        since = self.active_conditions.setdefault(key, now)
        if now - since < hold:
            return
        alert_id = self.active_alert_ids.get(key)
        if alert_id:
            for item in self.alerts:
                if item["id"] == alert_id:
                    item["last_seen"] = now
                    item["detail"] = detail
                    return
        alert_id = "%x-%04x" % (int(now * 1000), len(self.alerts) % 65536)
        alert = {
            "id": alert_id, "key": key, "title": title, "detail": detail,
            "severity": severity, "device_ip": device_ip,
            "first_seen": since, "last_seen": now, "status": "active",
        }
        self.alerts.appendleft(alert)
        self.active_alert_ids[key] = alert_id
        LOG.warning("Alert: %s - %s", title, detail)

    def _clear_condition(self, key: str, now: float) -> None:
        self.active_conditions.pop(key, None)
        alert_id = self.active_alert_ids.pop(key, None)
        if alert_id:
            for item in self.alerts:
                if item["id"] == alert_id:
                    item["status"] = "resolved"
                    item["resolved_at"] = now
                    break

    def sampler_loop(self) -> None:
        last_sample = time.time()
        while not self.stop_event.wait(1.0):
            now = time.time()
            elapsed = max(0.25, now - last_sample)
            last_sample = now
            thresholds = self.config["thresholds"]
            window = int(thresholds["window_seconds"])
            cutoff = now - window
            cutoff_minute = now - 60
            hold = int(thresholds["alert_hold_seconds"])
            total_up_bps = 0.0
            total_down_bps = 0.0
            with self.lock:
                for ip, d in list(self.devices.items()):
                    up_b = d["up_bytes"] - d["prev_up_bytes"]
                    down_b = d["down_bytes"] - d["prev_down_bytes"]
                    up_p = d["up_packets"] - d["prev_up_packets"]
                    down_p = d["down_packets"] - d["prev_down_packets"]
                    d["up_bps"] = max(0.0, up_b / elapsed)
                    d["down_bps"] = max(0.0, down_b / elapsed)
                    d["up_pps"] = max(0.0, up_p / elapsed)
                    d["down_pps"] = max(0.0, down_p / elapsed)
                    d["prev_up_bytes"] = d["up_bytes"]
                    d["prev_down_bytes"] = d["down_bytes"]
                    d["prev_up_packets"] = d["up_packets"]
                    d["prev_down_packets"] = d["down_packets"]
                    total_up_bps += d["up_bps"]
                    total_down_bps += d["down_bps"]
                    outq = d["recent_out"]
                    inq = d["recent_in"]
                    self._prune(outq, cutoff_minute)
                    self._prune(inq, cutoff)
                    out_window = [e for e in outq if e[0] >= cutoff]
                    in_window = list(inq)
                    out_pps = len(out_window) / float(window)
                    in_pps = len(in_window) / float(window)
                    out_mbps = (sum(e[2] for e in out_window) * 8.0) / (window * 1_000_000)
                    in_sources = {e[1] for e in in_window if not self.is_local(e[1])}
                    new_conns = sum(1 for e in out_window if e[3])
                    unique_destinations = {e[1] for e in outq}

                    checks = {
                        "upload": out_mbps >= float(thresholds["upload_mbps"]),
                        "download": (sum(e[2] for e in in_window) * 8.0) / (window * 1_000_000) >= float(thresholds["download_mbps"]),
                        "pps": out_pps >= int(thresholds["packets_per_second"]),
                        "connections": new_conns / float(window) >= int(thresholds["new_connections_per_second"]),
                        "destinations": len(unique_destinations) >= int(thresholds["unique_destinations_per_minute"]),
                        "inbound": in_pps >= int(thresholds["inbound_packets_per_second"]),
                        "inbound_ddos": in_pps >= int(thresholds["ddos_inbound_packets_per_second"]) and len(in_sources) >= int(thresholds["ddos_min_external_sources"]),
                    }
                    messages = {
                        "upload": ("High outbound traffic", "Upload from %s is %.1f Mbps (limit %.1f Mbps)" % (ip, out_mbps, thresholds["upload_mbps"])),
                        "download": ("High inbound traffic", "Download to %s exceeds %.1f Mbps" % (ip, thresholds["download_mbps"])),
                        "pps": ("High packet rate", "%s sends %.0f packets/s" % (ip, out_pps)),
                        "connections": ("Connection burst", "%s initiates %.1f TCP connections/s" % (ip, new_conns / float(window))),
                        "destinations": ("Many destinations", "%s contacted %d destinations in 60 seconds" % (ip, len(unique_destinations))),
                        "inbound": ("High inbound packet rate", "%s receives %.0f packets/s" % (ip, in_pps)),
                        "inbound_ddos": ("Possible inbound DDoS", "%s receives %.0f packets/s from %d external source IPs" % (ip, in_pps, len(in_sources))),
                    }
                    for kind, active in checks.items():
                        key = "device:%s:%s" % (ip, kind)
                        if active:
                            title, detail = messages[kind]
                            self._raise_condition(key, title, detail, "critical" if "ddos" in kind else "warning", now, hold, ip)
                        else:
                            self._clear_condition(key, now)

                # Possible distributed outbound flood: several LAN devices target one remote IP.
                min_devices = int(thresholds["ddos_min_internal_devices"])
                ddos_pps = int(thresholds["ddos_outbound_packets_per_second"])
                for remote_ip, q in list(self.external_dest_events.items()):
                    self._prune(q, cutoff)
                    distinct_senders = {sender for _, sender in q}
                    pps = len(q) / float(window)
                    key = "aggregate:outbound:%s" % remote_ip
                    if pps >= ddos_pps and len(distinct_senders) >= min_devices:
                        detail = "%d LAN devices send %.0f packets/s to %s" % (len(distinct_senders), pps, remote_ip)
                        self._raise_condition(key, "Possible coordinated outbound DDoS", detail, "critical", now, hold)
                    else:
                        self._clear_condition(key, now)
                    if not q:
                        self.external_dest_events.pop(remote_ip, None)

                for local_ip, q in list(self.external_source_events.items()):
                    self._prune(q, cutoff)
                    if not q:
                        self.external_source_events.pop(local_ip, None)
                # Drop stale devices from the live table after 30 minutes.
                for ip, d in list(self.devices.items()):
                    if now - d["last_seen"] > 1800:
                        self.devices.pop(ip, None)
                self.history.append({
                    "ts": now, "upload_bps": total_up_bps,
                    "download_bps": total_down_bps,
                })

    def start(self) -> None:
        self.capture_thread = threading.Thread(target=self.capture_loop, name="capture", daemon=True)
        self.sampler_thread = threading.Thread(target=self.sampler_loop, name="sampler", daemon=True)
        self.capture_thread.start()
        self.sampler_thread.start()

    def stop(self) -> None:
        self.stop_event.set()
        if self.capture_thread:
            self.capture_thread.join(timeout=2)
        if self.sampler_thread:
            self.sampler_thread.join(timeout=2)

    def clear_alerts(self) -> int:
        """Empty the alert list. A condition that is still ongoing raises a new alert."""
        with self.lock:
            count = len(self.alerts)
            self.alerts.clear()
            self.active_alert_ids.clear()
        return count

    def get_thresholds(self) -> Dict[str, Any]:
        with self.lock:
            return dict(self.config["thresholds"])

    def update_thresholds(self, submitted: Dict[str, Any]) -> Dict[str, Any]:
        if not isinstance(submitted, dict):
            raise ValueError("Request must be a JSON object")
        updated = dict(self.config["thresholds"])
        for key, value in submitted.items():
            if key not in THRESHOLD_RULES:
                continue
            low, high, cast = THRESHOLD_RULES[key]
            try:
                parsed = cast(value)
            except (TypeError, ValueError):
                raise ValueError("Invalid value for %s" % key)
            if parsed < low or parsed > high:
                raise ValueError("%s must be between %s and %s" % (key, low, high))
            updated[key] = parsed
        new_config = dict(self.config)
        new_config["thresholds"] = updated
        validate_config(new_config)
        with self.lock:
            atomic_save_json(self.config_path, new_config)
            self.config = new_config
        return updated

    def snapshot(self) -> Dict[str, Any]:
        now = time.time()
        with self.lock:
            devices = []
            for d in self.devices.values():
                devices.append({
                    "ip": d["ip"], "mac": d["mac"],
                    "hostname": self.name_by_ip.get(d["ip"]) or self.name_by_mac.get(d["mac"], ""),
                    "first_seen": d["first_seen"], "last_seen": d["last_seen"],
                    "up_bytes": d["up_bytes"], "down_bytes": d["down_bytes"],
                    "up_bps": d["up_bps"], "down_bps": d["down_bps"],
                    "up_pps": d["up_pps"], "down_pps": d["down_pps"],
                })
            devices.sort(key=lambda d: d["up_bps"] + d["down_bps"], reverse=True)
            active_alerts = sum(1 for a in self.alerts if a["status"] == "active")
            history = list(self.history)
            alerts = list(self.alerts)
            return {
                "version": APP_VERSION,
                "timestamp": now,
                "uptime_seconds": int(now - self.started_at),
                "interface": self.config["capture_interface"],
                "dashboard_port": self.config["dashboard_port"],
                "capture_ok": self.capture_ok,
                "capture_error": self.capture_error,
                "last_packet_at": self.last_packet_at,
                "packet_count": self.packet_count,
                "byte_count": self.byte_count,
                "device_count": len(devices),
                "active_alerts": active_alerts,
                "upload_bps": sum(d["up_bps"] for d in devices),
                "download_bps": sum(d["down_bps"] for d in devices),
                "devices": devices,
                "alerts": alerts,
                "history": history,
                "thresholds": dict(self.config["thresholds"]),
            }


class DashboardServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class RequestHandler(BaseHTTPRequestHandler):
    monitor: HomeMonitor
    dashboard_file: Path
    username: str
    password: str

    def log_message(self, fmt: str, *args: Any) -> None:
        # Debug level: the dashboard polls every 2 seconds and would flood the journal.
        LOG.debug("%s - %s", self.client_address[0], fmt % args)

    def _authorized(self) -> bool:
        if not self.username or not self.password:
            return True
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Basic "):
            return False
        try:
            decoded = base64.b64decode(auth[6:], validate=True).decode("utf-8")
            user, password = decoded.split(":", 1)
            import hmac
            return hmac.compare_digest(user, self.username) and hmac.compare_digest(password, self.password)
        except Exception:
            return False

    def _send_json(self, status: int, value: Dict[str, Any]) -> None:
        body = json.dumps(value, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _require_auth(self) -> bool:
        if self._authorized():
            return True
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="Home Monitor", charset="UTF-8"')
        self.send_header("Content-Length", "0")
        self.end_headers()
        return False

    def do_GET(self) -> None:
        path = urllib.parse.urlparse(self.path).path
        if path == "/healthz":
            self._send_json(200, {"ok": True, "version": APP_VERSION})
            return
        if not self._require_auth():
            return
        if path == "/" or path == "/index.html":
            try:
                body = self.dashboard_file.read_bytes()
            except OSError:
                self.send_error(500, "Dashboard file missing")
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-cache")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)
        elif path == "/api/status":
            self._send_json(200, self.monitor.snapshot())
        elif path == "/api/devices":
            snap = self.monitor.snapshot()
            self._send_json(200, {"devices": snap["devices"], "count": snap["device_count"]})
        elif path == "/api/alerts":
            snap = self.monitor.snapshot()
            self._send_json(200, {"alerts": snap["alerts"], "active": snap["active_alerts"]})
        elif path == "/api/config":
            self._send_json(200, {"thresholds": self.monitor.get_thresholds()})
        else:
            self._send_json(404, {"error": "Not found"})

    def do_POST(self) -> None:
        if not self._require_auth():
            return
        path = urllib.parse.urlparse(self.path).path
        if path == "/api/alerts/clear":
            self._send_json(200, {"ok": True, "cleared": self.monitor.clear_alerts()})
            return
        if path != "/api/config":
            self._send_json(404, {"error": "Not found"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > 16_384:
                raise ValueError("Invalid request size")
            body = self.rfile.read(length)
            payload = json.loads(body.decode("utf-8"))
            thresholds = payload.get("thresholds", payload)
            updated = self.monitor.update_thresholds(thresholds)
            self._send_json(200, {"ok": True, "thresholds": updated})
        except Exception as exc:
            self._send_json(400, {"ok": False, "error": str(exc)})


def main() -> int:
    parser = argparse.ArgumentParser(description="Passive Home Monitor")
    parser.add_argument("--config", default="/etc/home-monitor/config.json")
    parser.add_argument("--dashboard", default="")
    parser.add_argument("--check-config", action="store_true")
    args = parser.parse_args()

    config_path = Path(args.config)
    try:
        config = load_config(config_path)
        validate_config(config)
    except Exception as exc:
        print("Configuration error: %s" % exc, file=os.sys.stderr)
        return 2
    if args.check_config:
        print("Configuration OK")
        print("Capture interface: %s" % config["capture_interface"])
        print("Dashboard bind: %s:%s" % (config["dashboard_host"], config["dashboard_port"]))
        return 0

    dashboard_file = Path(args.dashboard) if args.dashboard else Path(__file__).resolve().parent.parent / "dashboard" / "index.html"
    if not dashboard_file.exists():
        print("Dashboard file not found: %s" % dashboard_file, file=os.sys.stderr)
        return 2

    logging.basicConfig(level=os.environ.get("HM_LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(message)s")
    username = os.environ.get("HM_DASHBOARD_USER", "admin")
    password = os.environ.get("HM_DASHBOARD_PASSWORD", "")
    if not password:
        LOG.warning("Dashboard password is not configured. Set HM_DASHBOARD_PASSWORD in the service environment file.")

    monitor = HomeMonitor(config, config_path)
    handler_type = type("BoundRequestHandler", (RequestHandler,), {
        "monitor": monitor, "dashboard_file": dashboard_file,
        "username": username, "password": password,
    })

    try:
        server = DashboardServer((config["dashboard_host"], int(config["dashboard_port"])), handler_type)
    except OSError as exc:
        LOG.error("Could not bind dashboard server: %s", exc)
        return 1

    stop = threading.Event()
    def request_stop(_signum: int, _frame: Any) -> None:
        stop.set()
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, request_stop)
    signal.signal(signal.SIGINT, request_stop)
    monitor.start()
    LOG.info("Home Monitor %s starting", APP_VERSION)
    LOG.info("Passive capture interface: %s", config["capture_interface"])
    LOG.info("Dashboard listening on %s:%s", config["dashboard_host"], config["dashboard_port"])
    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        server.server_close()
        monitor.stop()
        LOG.info("Home Monitor stopped")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
