import queue
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from scapy.all import Dot11, Dot11Beacon, Dot11Deauth, Dot11Elt, RadioTap

import wnids


class DetectionTests(unittest.TestCase):
    def setUp(self):
        wnids.alert_queue = queue.Queue()
        wnids.trusted_aps.clear()
        wnids.seen_alerts.clear()

    def build_beacon(self, ssid="LabNet", bssid="02:00:00:00:00:01"):
        return (
            RadioTap()
            / Dot11(type=0, subtype=8, addr1="ff:ff:ff:ff:ff:ff",
                    addr2=bssid, addr3=bssid)
            / Dot11Beacon()
            / Dot11Elt(ID="SSID", info=ssid.encode())
        )

    def queued_alerts(self):
        messages = []
        while not wnids.alert_queue.empty():
            messages.append(wnids.alert_queue.get_nowait())
        return messages

    def test_unknown_access_point_is_reported(self):
        wnids.detect_attack(self.build_beacon())
        alerts = self.queued_alerts()
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0][0], "alert")
        self.assertIn("Unknown AP", alerts[0][1])
        self.assertIn("LabNet", alerts[0][1])

    def test_bssid_mismatch_is_reported(self):
        wnids.trusted_aps["LabNet"] = "02:00:00:00:00:99"
        wnids.detect_attack(self.build_beacon())
        alerts = self.queued_alerts()
        self.assertEqual(len(alerts), 1)
        self.assertIn("Possible rogue AP", alerts[0][1])

    def test_matching_trusted_access_point_is_not_reported(self):
        wnids.trusted_aps["LabNet"] = "02:00:00:00:00:01"
        wnids.detect_attack(self.build_beacon())
        self.assertEqual(self.queued_alerts(), [])

    def test_deauthentication_frame_is_reported(self):
        packet = (
            RadioTap()
            / Dot11(type=0, subtype=12, addr1="ff:ff:ff:ff:ff:ff",
                    addr2="02:00:00:00:00:02", addr3="02:00:00:00:00:02")
            / Dot11Deauth()
        )
        wnids.detect_attack(packet)
        alerts = self.queued_alerts()
        self.assertEqual(len(alerts), 1)
        self.assertIn("Deauthentication frame observed", alerts[0][1])

    def test_interface_discovery_uses_scapy_interfaces_without_undefined_fallback(self):
        fake_conf = SimpleNamespace(ifaces={
            "wlan0": SimpleNamespace(name="wlan0", flags=0),
            "wlan0mon": SimpleNamespace(name="wlan0mon", flags=0),
            "eth0": SimpleNamespace(name="eth0", flags=0),
        })
        with patch("wnids.conf", fake_conf):
            self.assertEqual(
                wnids.get_available_interfaces(),
                ["wlan0", "wlan0mon"],
            )

    def test_empty_interface_list_returns_empty_list(self):
        fake_conf = SimpleNamespace(ifaces={})
        with patch("wnids.conf", fake_conf):
            self.assertEqual(wnids.get_available_interfaces(), [])

    def test_monitor_mode_check_uses_argument_list_without_shell(self):
        completed = type("Completed", (), {
            "stdout": "Mode:Monitor", "stderr": "", "returncode": 0
        })()
        with patch("wnids.subprocess.run", return_value=completed) as run:
            self.assertTrue(wnids.check_monitor_mode("wlan0mon"))
        args, kwargs = run.call_args
        self.assertEqual(args[0], ["iwconfig", "wlan0mon"])
        self.assertNotIn("shell", kwargs)
        self.assertEqual(kwargs["timeout"], 3)

    def test_monitor_mode_check_handles_missing_command(self):
        with patch("wnids.subprocess.run", side_effect=FileNotFoundError):
            self.assertFalse(wnids.check_monitor_mode("wlan0mon"))


if __name__ == "__main__":
    unittest.main()
