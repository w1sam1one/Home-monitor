import json
import socket
import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

import home_monitor as hm  # noqa: E402


def make_monitor(tmpdir: str) -> "hm.HomeMonitor":
    config = hm.deep_merge(hm.DEFAULT_CONFIG, {"capture_interface": "hm-test0"})
    return hm.HomeMonitor(config, Path(tmpdir) / "config.json")


def ipv4_frame(src: str, dst: str, payload_len: int = 100, tcp_flags=None,
               src_mac: str = "aabbccddee01", dst_mac: str = "aabbccddee02") -> bytes:
    eth = bytes.fromhex(dst_mac) + bytes.fromhex(src_mac) + struct.pack("!H", 0x0800)
    proto = 6 if tcp_flags is not None else 17
    transport = b""
    if tcp_flags is not None:
        transport = struct.pack("!HHIIBBHHH", 40000, 443, 0, 0, 5 << 4, tcp_flags, 1024, 0, 0)
    total = 20 + len(transport) + payload_len
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 0, 0, 64, proto, 0,
                     socket.inet_aton(src), socket.inet_aton(dst))
    return eth + ip + transport + bytes(payload_len)


def udp_frame(src: str, dst: str, udp: bytes, src_mac: str = "aabbccddee01") -> bytes:
    eth = b"\xff" * 6 + bytes.fromhex(src_mac) + struct.pack("!H", 0x0800)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0,
                     socket.inet_aton(src), socket.inet_aton(dst))
    return eth + ip + udp


def arp_frame(sender_mac: str, sender_ip: str, target_ip: str) -> bytes:
    mac = bytes.fromhex(sender_mac.replace(":", ""))
    eth = b"\xff" * 6 + mac + struct.pack("!H", 0x0806)
    arp = struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1) + mac + socket.inet_aton(sender_ip) \
        + b"\x00" * 6 + socket.inet_aton(target_ip)
    return eth + arp


class ConfigTests(unittest.TestCase):
    def test_deep_merge_keeps_defaults(self):
        merged = hm.deep_merge(hm.DEFAULT_CONFIG, {"thresholds": {"upload_mbps": 5}})
        self.assertEqual(merged["thresholds"]["upload_mbps"], 5)
        self.assertEqual(merged["thresholds"]["download_mbps"], 100.0)
        self.assertEqual(hm.DEFAULT_CONFIG["thresholds"]["upload_mbps"], 20.0)

    def test_validate_rejects_bad_values(self):
        bad_port = hm.deep_merge(hm.DEFAULT_CONFIG, {"dashboard_port": 70000})
        with self.assertRaises(ValueError):
            hm.validate_config(bad_port)
        bad_threshold = hm.deep_merge(hm.DEFAULT_CONFIG, {"thresholds": {"window_seconds": 1}})
        with self.assertRaises(ValueError):
            hm.validate_config(bad_threshold)

    def test_example_config_is_valid_and_matches_defaults(self):
        example = json.loads((ROOT / "config" / "config.example.json").read_text(encoding="utf-8"))
        hm.validate_config(example)
        self.assertEqual(example, hm.DEFAULT_CONFIG)


class MonitorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.monitor = make_monitor(self.tmp.name)

    def test_is_local(self):
        self.assertTrue(self.monitor.is_local("192.168.1.20"))
        self.assertFalse(self.monitor.is_local("8.8.8.8"))
        self.assertFalse(self.monitor.is_local("224.0.0.251"))
        self.assertFalse(self.monitor.is_local("not-an-ip"))

    def test_counts_upload_and_download(self):
        self.monitor.process_frame(ipv4_frame("192.168.1.20", "8.8.8.8", 100))
        self.monitor.process_frame(ipv4_frame("8.8.8.8", "192.168.1.20", 300,
                                              src_mac="aabbccddee02", dst_mac="aabbccddee01"))
        device = self.monitor.devices["192.168.1.20"]
        self.assertEqual(device["up_bytes"], 120)
        self.assertEqual(device["down_bytes"], 320)
        self.assertEqual(device["up_packets"], 1)
        self.assertEqual(device["mac"], "aa:bb:cc:dd:ee:01")
        self.assertNotIn("8.8.8.8", self.monitor.devices)
        self.assertEqual(self.monitor.packet_count, 2)

    def test_ignores_traffic_between_external_hosts(self):
        self.monitor.process_frame(ipv4_frame("8.8.8.8", "1.1.1.1"))
        self.assertEqual(self.monitor.packet_count, 0)
        self.assertEqual(self.monitor.devices, {})

    def test_detects_new_tcp_connection(self):
        self.monitor.process_frame(ipv4_frame("192.168.1.20", "8.8.8.8", 0, tcp_flags=0x02))  # SYN
        self.monitor.process_frame(ipv4_frame("192.168.1.20", "8.8.8.8", 0, tcp_flags=0x12))  # SYN+ACK
        self.monitor.process_frame(ipv4_frame("192.168.1.20", "8.8.8.8", 0, tcp_flags=0x10))  # ACK
        flags = [event[3] for event in self.monitor.devices["192.168.1.20"]["recent_out"]]
        self.assertEqual(flags, [True, False, False])

    def test_learns_mac_from_arp(self):
        self.monitor.process_frame(arp_frame("de:ad:be:ef:00:01", "192.168.1.50", "192.168.1.1"))
        self.assertEqual(self.monitor.devices["192.168.1.50"]["mac"], "de:ad:be:ef:00:01")

    def test_short_or_unknown_frames_are_ignored(self):
        self.monitor.process_frame(b"\x00" * 10)
        self.monitor.process_frame(b"\x00" * 12 + struct.pack("!H", 0x88CC) + b"\x00" * 40)
        self.assertEqual(self.monitor.packet_count, 0)

    def test_update_thresholds_saves_and_validates(self):
        updated = self.monitor.update_thresholds({"upload_mbps": "7.5", "unknown_key": 1})
        self.assertEqual(updated["upload_mbps"], 7.5)
        saved = json.loads((Path(self.tmp.name) / "config.json").read_text(encoding="utf-8"))
        self.assertEqual(saved["thresholds"]["upload_mbps"], 7.5)
        self.assertNotIn("unknown_key", saved["thresholds"])
        with self.assertRaises(ValueError):
            self.monitor.update_thresholds({"window_seconds": 9999})
        with self.assertRaises(ValueError):
            self.monitor.update_thresholds({"upload_mbps": "abc"})
        self.assertEqual(self.monitor.get_thresholds()["window_seconds"], 10)

    def test_learns_hostname_from_dhcp(self):
        mac = bytes.fromhex("aabbccddee01")
        bootp = struct.pack("!BBBBIHH4s4s4s4s", 1, 1, 6, 0, 1, 0, 0, b"\0" * 4, b"\0" * 4, b"\0" * 4, b"\0" * 4)
        bootp += mac + b"\0" * 10 + b"\0" * 192 + b"\x63\x82\x53\x63"
        bootp += bytes([53, 1, 3]) + bytes([50, 4]) + socket.inet_aton("192.168.1.20")
        bootp += bytes([12, 9]) + b"wisams-pc" + bytes([255])
        udp = struct.pack("!HHHH", 68, 67, 8 + len(bootp), 0) + bootp
        self.monitor.process_frame(udp_frame("0.0.0.0", "255.255.255.255", udp))
        self.monitor.process_frame(ipv4_frame("192.168.1.20", "8.8.8.8"))
        self.assertEqual(self.monitor.snapshot()["devices"][0]["hostname"], "wisams-pc")

    def test_learns_hostname_from_mdns(self):
        name = b"\x06laptop\x05local\x00"
        dns = struct.pack("!HHHHHH", 0, 0x8400, 0, 1, 0, 0)
        dns += name + struct.pack("!HHIH", 1, 0x8001, 120, 4) + socket.inet_aton("192.168.1.20")
        udp = struct.pack("!HHHH", 5353, 5353, 8 + len(dns), 0) + dns
        self.monitor.process_frame(udp_frame("192.168.1.20", "224.0.0.251", udp))
        self.assertEqual(self.monitor.snapshot()["devices"][0]["hostname"], "laptop")
        # A name claimed for someone else's address is ignored.
        other = dns[:-4] + socket.inet_aton("192.168.1.99")
        udp = struct.pack("!HHHH", 5353, 5353, 8 + len(other), 0) + other
        self.monitor.process_frame(udp_frame("192.168.1.20", "224.0.0.251", udp))
        self.assertNotIn("192.168.1.99", self.monitor.name_by_ip)

    def test_garbage_name_packets_do_not_crash(self):
        for junk in (b"", b"\xff" * 30, b"\x00\x00\x84\x00\x00\x00\x00\x05\x00\x00\x00\x00\xc0\x0c" * 3):
            udp = struct.pack("!HHHH", 5353, 5353, 8 + len(junk), 0) + junk
            self.monitor.process_frame(udp_frame("192.168.1.20", "224.0.0.251", udp))
            udp = struct.pack("!HHHH", 68, 67, 8 + len(junk), 0) + junk
            self.monitor.process_frame(udp_frame("192.168.1.20", "255.255.255.255", udp))
        self.assertEqual(self.monitor.snapshot()["devices"][0]["hostname"], "")

    def test_clear_alerts(self):
        m = self.monitor
        m._raise_condition("device:192.168.1.20:upload", "High outbound traffic", "detail", "warning", 100.0, 0, "192.168.1.20")
        m._raise_condition("device:192.168.1.21:pps", "High packet rate", "detail", "warning", 100.0, 0, "192.168.1.21")
        m._clear_condition("device:192.168.1.21:pps", 101.0)
        self.assertEqual(len(m.alerts), 2)
        self.assertEqual(m.clear_alerts(), 2)
        self.assertEqual(m.snapshot()["alerts"], [])
        self.assertEqual(m.snapshot()["active_alerts"], 0)
        # Still ongoing: the alert comes back on the next check.
        m._raise_condition("device:192.168.1.20:upload", "High outbound traffic", "detail", "warning", 102.0, 0, "192.168.1.20")
        self.assertEqual(m.snapshot()["active_alerts"], 1)

    def test_snapshot_shape(self):
        self.monitor.process_frame(ipv4_frame("192.168.1.20", "8.8.8.8"))
        snap = self.monitor.snapshot()
        self.assertEqual(snap["device_count"], 1)
        self.assertEqual(snap["devices"][0]["ip"], "192.168.1.20")
        json.dumps(snap)


if __name__ == "__main__":
    unittest.main()
