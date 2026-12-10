#include "stack_bridge.h"

#include <arpa/inet.h>
#include <string.h>

static int bridge_initialized = 0;

int stack_bridge_initialize(const char *ip_str) {
    if (ip_str == NULL || ip_str[0] == '\0') {
        return STACK_BRIDGE_ERROR_INVALID_ARGUMENT;
    }

    uint32_t parsed_ip = parse_ipv4(ip_str);

    if (parsed_ip == 0) {
        return STACK_BRIDGE_ERROR_INVALID_IP;
    }

    network_init(ip_str);
    bridge_initialized = 1;

    return STACK_BRIDGE_OK;
}

int stack_bridge_process_frame(
    const uint8_t *frame,
    size_t length,
    stack_bridge_result *result
) {
    if (frame == NULL || result == NULL || length < sizeof(struct eth_header)) {
        return STACK_BRIDGE_ERROR_INVALID_ARGUMENT;
    }

    if (!bridge_initialized) {
        return STACK_BRIDGE_ERROR_NOT_INITIALIZED;
    }

    memset(result, 0, sizeof(*result));

    uint16_t raw_ethertype;
    memcpy(&raw_ethertype, frame + 12, sizeof(raw_ethertype));

    result->status = STACK_BRIDGE_OK;
    result->frame_length = length;
    result->ethertype = ntohs(raw_ethertype);

    process_frame(frame, length);

    int count = arp_count;

    if (count < 0) {
        count = 0;
    }

    if (count > MAX_ARP_ENTRIES) {
        count = MAX_ARP_ENTRIES;
    }

    result->arp_count = count;

    for (int i = 0; i < count; i++) {
        result->arp_entries[i].ip = arp_table[i].ip;
        memcpy(
            result->arp_entries[i].mac,
            arp_table[i].mac,
            ETH_ALEN
        );
        result->arp_entries[i].timestamp = arp_table[i].timestamp;
    }

    return STACK_BRIDGE_OK;
}

int stack_bridge_get_arp_table(
    stack_bridge_arp_entry *entries,
    size_t capacity,
    size_t *entry_count
) {
    if (entry_count == NULL || (entries == NULL && capacity != 0)) {
        return STACK_BRIDGE_ERROR_INVALID_ARGUMENT;
    }

    if (!bridge_initialized) {
        return STACK_BRIDGE_ERROR_NOT_INITIALIZED;
    }

    size_t count = (size_t)arp_count;

    if (count > MAX_ARP_ENTRIES) {
        count = MAX_ARP_ENTRIES;
    }

    *entry_count = count;

    if (capacity < count) {
        return STACK_BRIDGE_ERROR_INVALID_ARGUMENT;
    }

    for (size_t i = 0; i < count; i++) {
        entries[i].ip = arp_table[i].ip;
        memcpy(entries[i].mac, arp_table[i].mac, ETH_ALEN);
        entries[i].timestamp = arp_table[i].timestamp;
    }

    return STACK_BRIDGE_OK;
}
