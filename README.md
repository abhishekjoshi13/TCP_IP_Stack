# TCP/IP Stack Analyzer

An educational TCP/IP packet-processing project built using **C, Python ctypes, and Streamlit**.

The project implements selected Ethernet, ARP, IPv4, ICMP, and TCP packet-processing functionality in C, with a Python integration layer and an interactive dashboard for packet inspection.

This is an in-memory packet-processing simulation. It does not capture or transmit real network traffic.

## Features

### C Networking Engine

**Ethernet**
- Parses Ethernet frame headers.
- Identifies ARP and IPv4 frames.
- Filters frames using the configured local MAC address and broadcast destination.
- Uses packed structures for protocol header layouts.

**ARP**
- Parses Ethernet/IPv4 ARP messages.
- Validates hardware type, protocol type, address lengths, opcode, and sender MAC.
- Maintains an IP-to-MAC ARP cache.
- Prepares ARP replies in memory.

**IPv4**
- Validates IPv4 version and header length.
- Checks total packet length.
- Verifies IPv4 header checksum.
- Checks destination IP and TTL.
- Rejects fragmented packets.
- Dispatches supported packets to ICMP and TCP handlers.

**ICMP**
- Validates packet length and checksum.
- Handles ICMP Echo Requests.
- Prepares Echo Replies in memory.

**TCP**
- Validates minimum TCP header size and data offset.
- Extracts ports, flags, and payload.
- Displays packet information.

### Python Integration

- Integrates the C engine using Python `ctypes`.
- Loads the compiled C shared library.
- Initializes the C engine from Python.
- Submits Ethernet frames to the C processing function.
- Retrieves ARP cache entries from C.

### Packet Inspector

- Decodes Ethernet headers.
- Decodes standard Ethernet/IPv4 ARP headers.
- Decodes IPv4 headers.
- Extracts TCP ports, sequence numbers, flags, and payload length.
- Extracts ICMP type, code, checksum, identifier, and sequence number.
- Reports malformed or incomplete headers.

The Python inspector is a separate decoding layer. Its output is not a replacement for the C engine's protocol validation.

### Interactive Dashboard

- Configure the local IPv4 address.
- Submit hexadecimal Ethernet frames.
- Load a sample ARP request.
- View Ethernet, ARP, IPv4, TCP, and ICMP header details.
- View C engine submission results.
- Inspect the ARP cache.

## Architecture

```text
                 User
                  |
                  v
          Streamlit Dashboard
                app.py
                  |
          -------------------
          |                 |
          v                 v
    Python Inspector    Python Backend
  packet_inspector.py  stack_engine.py
          |                 |
          |                 v
          |            Python ctypes
          |                 |
          |                 v
          |          C Shared Library
          |          libtcpstack.dylib
          |                 |
          |                 v
          |          C Bridge Layer
          |          stack_bridge.c
          |                 |
          |                 v
          |          Original C Engine
          |       tcp_ip_stack.c / .h
          |                 |
          v                 v
       Decoded          Processing
       Headers           Results
