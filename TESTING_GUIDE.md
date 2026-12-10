
# TCP/IP Stack Testing Guide

This guide explains how to build, test, and run the educational TCP/IP packet-processing project.

The project processes supplied sample Ethernet frames in memory. It does not capture packets from a real network interface or transmit packets over a network.

## 1. Requirements

For the C engine:

- GCC or a compatible C compiler
- GNU Make
- C99 support

For the Python dashboard:

- Python 3.12 recommended
- Streamlit
- macOS for the current C shared-library integration

For sanitizer testing, the compiler must support AddressSanitizer and UndefinedBehaviorSanitizer.

## 2. Build the C Engine

From the repository root, run:

```bash
make
```

This builds the `tcp_ip_stack` executable from `main.c` and `tcp_ip_stack.c`.

To run the demonstration:

```bash
make run
```

The demonstration initializes the stack and submits sample Ethernet frames to the packet processor.

## 3. Run Automated Tests

Run the C demonstration and Python unit tests together:

```bash
make test
```

If you want to use the project's dashboard virtual environment:

```bash
make test PYTHON=./.venv_dashboard/bin/python
```

Run only the Python packet-inspector tests:

```bash
python3 -m unittest discover -s tests -v
```

The current Python test suite contains six unit tests for packet decoding. The C test executable reports its explicit assertion totals.

A passing test run verifies only the cases currently covered. It does not imply complete protocol conformance.

## 4. Build and Run Sanitizer Tests

Run:

```bash
make sanitize
```

This builds and executes the C program with:

- AddressSanitizer
- UndefinedBehaviorSanitizer

Sanitizers can help identify memory errors and certain forms of undefined behavior in the exercised code paths.

## 5. Build the Python-C Bridge (macOS)

The dashboard loads the C engine through Python `ctypes`.

Build the macOS dynamic library from the repository root:

```bash
gcc -dynamiclib -std=c99 -Wall -Wextra -Wpedantic -g tcp_ip_stack.c bridge/stack_bridge.c -o bridge/libtcpstack.dylib
```

The expected output is:

```text
bridge/libtcpstack.dylib
```

This command is for macOS. The current Python backend expects this macOS dynamic-library build; other operating systems are not currently configured.

## 6. Run the Streamlit Dashboard

Create and activate a virtual environment if you do not already have one:

```bash
python3 -m venv .venv_dashboard
source .venv_dashboard/bin/activate
python -m pip install streamlit
```

Build the C shared library using the command in Section 5, then launch the dashboard:

```bash
python -m streamlit run app.py
```

Open the local URL printed by Streamlit in your browser (normally `http://localhost:8501`).

The dashboard lets you:

- Configure a local IPv4 address.
- Submit a hexadecimal Ethernet frame.
- Load a sample ARP request.
- Inspect decoded packet headers.
- View the C engine's processing result.
- Inspect the ARP cache.

A successful submission means the frame reached the C processing function. It does not mean that a real network packet was accepted or transmitted.

## 7. Packet-Processing Coverage

The current implementation includes selected functionality for:

- Ethernet frame parsing and protocol identification.
- ARP request parsing, ARP cache updates, and in-memory ARP reply preparation.
- IPv4 header validation and header checksum verification.
- ICMP Echo Request processing and in-memory Echo Reply preparation.
- TCP header inspection, including ports, flags, data offset, and payload display.
- Python-side decoding of Ethernet, ARP, IPv4, ICMP, and TCP headers.

The Python packet inspector is a separate decoding layer. Its output does not replace the C engine's protocol validation.

## 8. Current Limitations

This is an educational packet-processing simulation, not a production network stack.

It currently does not provide:

- Real network-interface packet capture.
- Real packet transmission.
- A complete TCP connection state machine or TCP handshake.
- TCP checksum verification.
- UDP processing.
- IPv4 fragment reassembly.
- HTTP or web-server functionality.
- Cross-platform shared-library integration.

ARP and ICMP replies are prepared in memory only. TCP packets are inspected; no real TCP connection is established.

## 9. Clean Generated C Binaries

Run:

```bash
make clean
```

This removes the generated C executable, CLI executable, sanitizer executable, and object files covered by the Makefile clean target.

It does not remove the Python virtual environment or the compiled bridge library.
