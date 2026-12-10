import struct
import socket


PROTOCOL_NAMES = {
    1: "ICMP",
    6: "TCP",
    17: "UDP",
}

TCP_FLAGS = {
    0x01: "FIN",
    0x02: "SYN",
    0x04: "RST",
    0x08: "PSH",
    0x10: "ACK",
    0x20: "URG",
    0x40: "ECE",
    0x80: "CWR",
}


def format_mac(data):
    return ":".join(f"{byte:02x}" for byte in data)


def format_ip(data):
    return socket.inet_ntoa(data)


def inspect_frame(frame):
    if not isinstance(frame, bytes):
        raise TypeError("Frame must be bytes.")

    if len(frame) < 14:
        raise ValueError("Incomplete Ethernet header.")

    destination_mac = format_mac(frame[0:6])
    source_mac = format_mac(frame[6:12])
    ethertype = struct.unpack("!H", frame[12:14])[0]

    result = {
        "frame_length": len(frame),
        "ethernet": {
            "destination_mac": destination_mac,
            "source_mac": source_mac,
            "ethertype": f"0x{ethertype:04x}",
        },
    }

    payload = frame[14:]

    if ethertype == 0x0806:
        if len(payload) < 28:
            raise ValueError("Incomplete standard Ethernet/IPv4 ARP header.")

        htype, ptype, hlen, plen, operation = struct.unpack(
            "!HHBBH", payload[:8]
        )

        if hlen != 6 or plen != 4:
            raise ValueError("Unsupported ARP address length.")

        result["arp"] = {
            "hardware_type": htype,
            "protocol_type": f"0x{ptype:04x}",
            "operation": operation,
            "operation_name": {
                1: "Request",
                2: "Reply",
            }.get(operation, "Unknown"),
            "sender_mac": format_mac(payload[8:14]),
            "sender_ip": format_ip(payload[14:18]),
            "target_mac": format_mac(payload[18:24]),
            "target_ip": format_ip(payload[24:28]),
        }

    elif ethertype == 0x0800:
        if len(payload) < 20:
            raise ValueError("Incomplete IPv4 header.")

        version = payload[0] >> 4
        ihl = (payload[0] & 0x0F) * 4

        if version != 4:
            raise ValueError("Invalid IPv4 version.")

        if ihl < 20 or len(payload) < ihl:
            raise ValueError("Invalid or incomplete IPv4 header length.")

        total_length = struct.unpack("!H", payload[2:4])[0]

        if total_length < ihl:
            raise ValueError("IPv4 total length is smaller than its header.")

        if total_length > len(payload):
            raise ValueError("IPv4 total length exceeds available frame data.")

        identification, flags_offset = struct.unpack(
            "!HH", payload[4:8]
        )

        ttl = payload[8]
        protocol_number = payload[9]
        source_ip = format_ip(payload[12:16])
        destination_ip = format_ip(payload[16:20])

        fragment_offset = flags_offset & 0x1FFF
        more_fragments = bool(flags_offset & 0x2000)

        result["ipv4"] = {
            "version": version,
            "header_length": ihl,
            "total_length": total_length,
            "identification": identification,
            "ttl": ttl,
            "protocol_number": protocol_number,
            "protocol": PROTOCOL_NAMES.get(
                protocol_number, "Unknown"
            ),
            "source_ip": source_ip,
            "destination_ip": destination_ip,
            "fragment_offset": fragment_offset,
            "more_fragments": more_fragments,
        }

        if fragment_offset == 0:
            transport = payload[ihl:total_length]

            if protocol_number == 1:
                if len(transport) < 4:
                    raise ValueError("Incomplete ICMP header.")

                icmp_type, icmp_code, checksum = struct.unpack(
                    "!BBH", transport[:4]
                )

                icmp = {
                    "type": icmp_type,
                    "code": icmp_code,
                    "checksum": f"0x{checksum:04x}",
                }

                if len(transport) >= 8:
                    identifier, sequence = struct.unpack(
                        "!HH", transport[4:8]
                    )
                    icmp["identifier"] = identifier
                    icmp["sequence"] = sequence

                result["icmp"] = icmp

            elif protocol_number == 6:
                if len(transport) < 20:
                    raise ValueError("Incomplete TCP header.")

                source_port, destination_port = struct.unpack(
                    "!HH", transport[:4]
                )

                sequence_number, acknowledgement_number = struct.unpack(
                    "!II", transport[4:12]
                )

                tcp_header_length = (transport[12] >> 4) * 4
                flags = transport[13]

                if (
                    tcp_header_length < 20
                    or tcp_header_length > len(transport)
                ):
                    raise ValueError("Invalid TCP header length.")

                result["tcp"] = {
                    "source_port": source_port,
                    "destination_port": destination_port,
                    "sequence_number": sequence_number,
                    "acknowledgement_number": acknowledgement_number,
                    "header_length": tcp_header_length,
                    "flags": [
                        name
                        for bit, name in TCP_FLAGS.items()
                        if flags & bit
                    ],
                    "window_size": struct.unpack(
                        "!H", transport[14:16]
                    )[0],
                    "payload_length": len(transport) - tcp_header_length,
                }

    return result
