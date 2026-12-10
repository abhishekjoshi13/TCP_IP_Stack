import ctypes
import platform
from pathlib import Path


class ArpEntry(ctypes.Structure):
    _fields_ = [
        ("ip", ctypes.c_uint32),
        ("mac", ctypes.c_uint8 * 6),
        ("timestamp", ctypes.c_uint32),
    ]


class StackResult(ctypes.Structure):
    _fields_ = [
        ("status", ctypes.c_int),
        ("frame_length", ctypes.c_size_t),
        ("ethertype", ctypes.c_uint16),
        ("arp_count", ctypes.c_int),
        ("arp_entries", ArpEntry * 16),
    ]


class StackEngine:
    def __init__(self):
        project_root = Path(__file__).resolve().parent.parent
        library_path = project_root / "bridge" / "libtcpstack.dylib"

        if platform.system() != "Darwin":
            raise RuntimeError(
                "This initial build currently supports macOS only."
            )

        if not library_path.exists():
            raise FileNotFoundError(
                f"C shared library not found: {library_path}"
            )

        self.lib = ctypes.CDLL(str(library_path))

        self.lib.stack_bridge_initialize.argtypes = [
            ctypes.c_char_p
        ]
        self.lib.stack_bridge_initialize.restype = ctypes.c_int

        self.lib.stack_bridge_process_frame.argtypes = [
            ctypes.POINTER(ctypes.c_uint8),
            ctypes.c_size_t,
            ctypes.POINTER(StackResult),
        ]
        self.lib.stack_bridge_process_frame.restype = ctypes.c_int

        self.lib.stack_bridge_get_arp_table.argtypes = [
            ctypes.POINTER(ArpEntry),
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_size_t),
        ]
        self.lib.stack_bridge_get_arp_table.restype = ctypes.c_int

        self.initialized = False

    def initialize(self, ip_address="192.168.1.1"):
        result = self.lib.stack_bridge_initialize(
            ip_address.encode("ascii")
        )

        if result != 0:
            raise ValueError(
                f"C engine initialization failed with code {result}"
            )

        self.initialized = True
        return {
            "status": "initialized",
            "local_ip": ip_address,
        }

    def process_frame(self, frame):
        if not self.initialized:
            raise RuntimeError("Initialize the C engine first.")

        if not isinstance(frame, bytes):
            raise TypeError("Frame must be provided as bytes.")

        if len(frame) < 14:
            raise ValueError("Ethernet frame must be at least 14 bytes.")

        buffer = (ctypes.c_uint8 * len(frame)).from_buffer_copy(frame)
        result = StackResult()

        status = self.lib.stack_bridge_process_frame(
            buffer,
            len(frame),
            ctypes.byref(result),
        )

        if status != 0:
            raise RuntimeError(
                f"C frame processing failed with code {status}"
            )

        return {
            "status": "submitted",
            "frame_length": result.frame_length,
            "ethertype": f"0x{result.ethertype:04x}",
            "arp_count": result.arp_count,
            "arp_entries": [
                {
                    "ip": ".".join(
                        str((entry.ip >> shift) & 0xFF)
                        for shift in (24, 16, 8, 0)
                    ),
                    "mac": ":".join(
                        f"{byte:02x}" for byte in entry.mac
                    ),
                    "timestamp": entry.timestamp,
                }
                for entry in result.arp_entries[:result.arp_count]
            ],
        }

    def get_arp_table(self):
        if not self.initialized:
            raise RuntimeError("Initialize the C engine first.")

        entries = (ArpEntry * 16)()
        count = ctypes.c_size_t()

        status = self.lib.stack_bridge_get_arp_table(
            entries,
            16,
            ctypes.byref(count),
        )

        if status != 0:
            raise RuntimeError(
                f"ARP cache retrieval failed with code {status}"
            )

        return [
            {
                "ip": ".".join(
                    str((entry.ip >> shift) & 0xFF)
                    for shift in (24, 16, 8, 0)
                ),
                "mac": ":".join(
                    f"{byte:02x}" for byte in entry.mac
                ),
                "timestamp": entry.timestamp,
            }
            for entry in entries[:count.value]
        ]
