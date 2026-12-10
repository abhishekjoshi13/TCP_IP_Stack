import streamlit as st

from backend.stack_engine import StackEngine
from backend.packet_inspector import inspect_frame


st.set_page_config(
    page_title="TCP/IP Stack Analyzer",
    page_icon="🌐",
    layout="wide",
)

SAMPLE_ARP_FRAME = (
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


@st.cache_resource
def get_engine():
    return StackEngine()


engine = get_engine()

defaults = {
    "engine_initialized": False,
    "last_result": None,
    "last_inspection": None,
    "last_inspection_error": None,
    "arp_entries": [],
    "frame_hex": SAMPLE_ARP_FRAME,
}

for key, value in defaults.items():
    if key not in st.session_state:
        st.session_state[key] = value


st.title("🌐 TCP/IP Stack Analyzer")
st.caption(
    "Interactive Ethernet frame processing powered by a C networking engine."
)

st.info(
    "Educational in-memory packet processing. "
    "Frames are analyzed locally; no real network transmission or capture occurs."
)

with st.sidebar:
    st.header("Network Configuration")

    local_ip = st.text_input(
        "Local IPv4 Address",
        value="192.168.1.1",
    )

    if st.button(
        "Initialize Network",
        type="primary",
        width="stretch",
    ):
        try:
            result = engine.initialize(local_ip)
            st.session_state.engine_initialized = True
            st.session_state.configured_ip = local_ip
            st.session_state.last_result = None
            st.session_state.last_inspection = None
            st.session_state.last_inspection_error = None
            st.session_state.arp_entries = []
            st.success(f"Initialized: {result['local_ip']}")
        except (ValueError, RuntimeError, UnicodeError) as error:
            st.session_state.engine_initialized = False
            st.error(str(error))

    st.divider()

    if st.session_state.engine_initialized:
        st.success("C engine initialized")
        st.write("Local IP:", st.session_state.configured_ip)
    else:
        st.warning("Initialize the network first.")

    st.caption("V1 uses one shared in-memory C engine.")


st.header("Packet Analyzer")

if st.button("Load Sample ARP Frame", width="stretch"):
    st.session_state.frame_hex = SAMPLE_ARP_FRAME

frame_hex = st.text_area(
    "Ethernet Frame (Hexadecimal)",
    height=150,
    key="frame_hex",
    help="Enter hexadecimal bytes. Spaces and newlines are allowed.",
    placeholder="123456789abc02aabbccddee0806...",
)

process_clicked = st.button(
    "⚡ Process Ethernet Frame",
    type="primary",
    width="stretch",
)

if process_clicked:
    if not st.session_state.engine_initialized:
        st.error("Initialize the network before processing packets.")
    else:
        try:
            frame = bytes.fromhex(frame_hex)

            # Submit the frame to the original C engine.
            result = engine.process_frame(frame)

            st.session_state.last_result = result
            st.session_state.arp_entries = engine.get_arp_table()

            # Decode headers separately for dashboard display.
            try:
                st.session_state.last_inspection = inspect_frame(frame)
                st.session_state.last_inspection_error = None
            except (ValueError, TypeError) as error:
                st.session_state.last_inspection = None
                st.session_state.last_inspection_error = str(error)

            st.success("Frame successfully submitted to the C engine.")

        except ValueError as error:
            st.error(f"Invalid frame input: {error}")
        except (RuntimeError, TypeError) as error:
            st.error(f"Processing error: {error}")


if st.session_state.last_result is not None:
    result = st.session_state.last_result
    inspection = st.session_state.last_inspection

    st.divider()
    st.header("Processing Results")

    metric1, metric2, metric3 = st.columns(3)

    metric1.metric("Frame Size", f"{result['frame_length']} bytes")
    metric2.metric("EtherType", result["ethertype"])
    metric3.metric("ARP Cache Entries", result["arp_count"])

    st.subheader("C Engine Result")
    st.write("**Submission status:**", result["status"])

    st.caption(
        "Submission success means the frame reached the C processing function. "
        "It does not guarantee protocol validation or acceptance."
    )

    if inspection is not None:
        st.divider()
        st.header("Decoded Packet Headers")

        st.subheader("Ethernet Header")
        st.json(inspection["ethernet"])

        if "arp" in inspection:
            st.subheader("ARP Header")
            st.json(inspection["arp"])

        if "ipv4" in inspection:
            st.subheader("IPv4 Header")
            st.json(inspection["ipv4"])

        if "icmp" in inspection:
            st.subheader("ICMP Header")
            st.json(inspection["icmp"])

        if "tcp" in inspection:
            st.subheader("TCP Header")
            st.json(inspection["tcp"])

        if (
            "arp" not in inspection
            and "ipv4" not in inspection
        ):
            st.info(
                "No additional decoder is available for this EtherType."
            )

    elif st.session_state.last_inspection_error:
        st.warning(
            "The frame reached the C engine, but the separate header "
            "inspector could not decode it: "
            + st.session_state.last_inspection_error
        )

    st.divider()
    st.subheader("ARP Cache")

    if st.session_state.arp_entries:
        st.dataframe(
            st.session_state.arp_entries,
            width="stretch",
            hide_index=True,
        )
    else:
        st.info("No ARP entries currently stored.")

    with st.expander("Raw C Engine Result"):
        st.json(result)


st.divider()
st.header("Project Scope")

scope1, scope2, scope3 = st.columns(3)

scope1.markdown(
    "**Implemented engine**\n\n"
    "- Ethernet filtering\n"
    "- ARP processing\n"
    "- IPv4 validation"
)

scope2.markdown(
    "**Packet handlers**\n\n"
    "- ICMP Echo Request inspection\n"
    "- TCP header inspection\n"
    "- TCP flags and payload display"
)

scope3.markdown(
    "**Not implemented**\n\n"
    "- Real packet capture\n"
    "- Network transmission\n"
    "- Full TCP connections"
)

st.caption("TCP/IP Stack V1 | C engine + Python ctypes + Streamlit")
