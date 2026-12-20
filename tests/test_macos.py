"""Lettura dei comandi di macOS: esempi di uscita (indirizzi di documentazione)."""
import unittest

from netradar import macos

IFCONFIG = """lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tether 02:00:00:aa:bb:cc
\tinet6 fe80::1%en0 prefixlen 64 secured scopeid 0x6
\tinet 192.168.1.5 netmask 0xffffff00 broadcast 192.168.1.255
en1: flags=8822<BROADCAST,SMART,SIMPLEX,MULTICAST> mtu 1500
\tinet 192.168.9.9 netmask 0xffffff00
utun3: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1380
\tinet 10.8.0.2 --> 10.8.0.1 netmask 0xffffffff
"""

ROUTES = """Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
default            192.168.1.1        UGScg                 en0
default            link#22            UCSIg               utun3
"""

NETSTAT = """Active Internet connections (including servers)
Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)
tcp4       0      0  *.22                   *.*                    LISTEN
tcp4       0      0  192.168.1.5.22         192.168.1.200.51000     ESTABLISHED
tcp4       0      0  192.168.1.5.52000      203.0.113.7.443        ESTABLISHED
"""


class MacTests(unittest.TestCase):
    def test_adapters(self):
        found = macos.parse_ifconfig(IFCONFIG, macos.parse_default_routes(ROUTES))
        self.assertEqual(found, [
            {"ip": "192.168.1.5", "prefix": 24, "gateway": "192.168.1.1", "mac": "02:00:00:AA:BB:CC", "name": "en0"},
            {"ip": "10.8.0.2", "prefix": 32, "gateway": "", "mac": "", "name": "utun3"}])

    def test_arp(self):
        self.assertEqual(macos.parse_arp("? (192.168.1.1) at 2:0:5e:a:b:c on en0 ifscope [ethernet]\n"), "02:00:5E:0A:0B:0C")
        self.assertEqual(macos.parse_arp("? (192.168.1.9) at (incomplete) on en0 ifscope [ethernet]\n"), "")

    def test_connections(self):
        rows, listening = macos.parse_netstat(NETSTAT)
        self.assertEqual(listening, {"22"})
        self.assertEqual(rows[0]["local"], "192.168.1.5:22")
        self.assertEqual(rows[1]["remote"], "203.0.113.7:443")

    def test_wifi(self):
        item = {"_name": "Casa-Esempio", "spairport_signal_noise": "-52 dBm / -90 dBm",
                "spairport_network_channel": "36 (5GHz, 80MHz)", "spairport_security_mode": "spairport_security_mode_wpa3_transition"}
        self.assertEqual(macos.parse_network(item), ("Casa-Esempio", -52, 36, 5180, "WPA3"))
        item.update(spairport_network_channel="6 (2GHz, 20MHz)", spairport_security_mode="spairport_security_mode_none")
        self.assertEqual(macos.parse_network(item), ("Casa-Esempio", -52, 6, 2437, "Aperta"))
        self.assertIsNone(macos.parse_network({"_name": "senza segnale"}))


if __name__ == "__main__":
    unittest.main()
