import socket
import struct
import unittest

from backend.packet_inspector import inspect_frame


def internet_checksum(data):
    if len(data) % 2:
        data += b"\x00"

    total = sum(
        (data[i] << 8) | data[i + 1]
        for i in range(0, len(data), 2)
    )

    while total >> 16:
        total = (total & 0xffff) + (total >> 16)

    return (~total) & 0xffff


def create_ipv4_frame(protocol, transport):
    destination_mac = bytes.fromhex("123456789abc")
    source_mac = bytes.fromhex("02aabbccddee")

    source_ip = socket.inet_aton("192.168.1.2")
    destination_ip = socket.inet_aton("192.168.1.1")

    total_length = 20 + len(transport)

    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, total_length, 1, 0,
        64, protocol, 0, source_ip, destination_ip
    )

    checksum = internet_checksum(header)

    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, total_length, 1, 0,
        64, protocol, checksum, source_ip, destination_ip
    )

    return (
        destination_mac
        + source_mac
        + bytes.fromhex("0800")
        + header
        + transport
    )


class PacketInspectorTests(unittest.TestCase):

    def setUp(self):
        self.arp_frame = bytes.fromhex(
            "123456789abc"
            "02aabbccddee"
            "0806"
            "0001"
            "0800"
            "0604"
            "0001"
            "02aabbccddee"
            "c0a80102"
            "000000000000"
            "c0a80101"
        )

    def test_ethernet_header(self):
        result = inspect_frame(self.arp_frame)

        self.assertEqual(
            result["ethernet"]["source_mac"],
            "02:aa:bb:cc:dd:ee"
        )
        self.assertEqual(
            result["ethernet"]["destination_mac"],
            "12:34:56:78:9a:bc"
        )

    def test_arp_request(self):
        result = inspect_frame(self.arp_frame)

        self.assertEqual(result["arp"]["operation_name"], "Request")
        self.assertEqual(result["arp"]["sender_ip"], "192.168.1.2")
        self.assertEqual(result["arp"]["target_ip"], "192.168.1.1")

    def test_tcp_syn_packet(self):
        tcp = struct.pack(
            "!HHIIHHHH",
            5000, 8080, 1, 0,
            (5 << 12) | 0x02,
            65535, 0, 0
        )

        result = inspect_frame(create_ipv4_frame(6, tcp))

        self.assertEqual(result["ipv4"]["protocol"], "TCP")
        self.assertEqual(result["tcp"]["source_port"], 5000)
        self.assertEqual(result["tcp"]["destination_port"], 8080)
        self.assertIn("SYN", result["tcp"]["flags"])

    def test_icmp_echo_request(self):
        icmp = struct.pack("!BBHHH", 8, 0, 0, 1, 1)
        icmp += b"TEST"

        checksum = internet_checksum(icmp)
        icmp = struct.pack("!BBHHH", 8, 0, checksum, 1, 1) + b"TEST"

        result = inspect_frame(create_ipv4_frame(1, icmp))

        self.assertEqual(result["ipv4"]["protocol"], "ICMP")
        self.assertEqual(result["icmp"]["type"], 8)
        self.assertEqual(result["icmp"]["code"], 0)

    def test_reject_short_ethernet_frame(self):
        with self.assertRaises(ValueError):
            inspect_frame(b"\x00" * 10)

    def test_reject_incomplete_arp_header(self):
        frame = self.arp_frame[:30]

        with self.assertRaises(ValueError):
            inspect_frame(frame)


if __name__ == "__main__":
    unittest.main(verbosity=2)
