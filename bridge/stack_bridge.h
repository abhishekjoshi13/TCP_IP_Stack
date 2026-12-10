#ifndef STACK_BRIDGE_H
#define STACK_BRIDGE_H

#include <stddef.h>
#include <stdint.h>

#include "../tcp_ip_stack.h"

#define STACK_BRIDGE_OK 0
#define STACK_BRIDGE_ERROR_INVALID_ARGUMENT -1
#define STACK_BRIDGE_ERROR_NOT_INITIALIZED -2
#define STACK_BRIDGE_ERROR_INVALID_IP -3

typedef struct {
    uint32_t ip;
    uint8_t mac[ETH_ALEN];
    uint32_t timestamp;
} stack_bridge_arp_entry;

typedef struct {
    int status;
    size_t frame_length;
    uint16_t ethertype;
    int arp_count;
    stack_bridge_arp_entry arp_entries[MAX_ARP_ENTRIES];
} stack_bridge_result;

int stack_bridge_initialize(
    const char *ip_str
);

int stack_bridge_process_frame(
    const uint8_t *frame,
    size_t length,
    stack_bridge_result *result
);

int stack_bridge_get_arp_table(
    stack_bridge_arp_entry *entries,
    size_t capacity,
    size_t *entry_count
);

#endif
