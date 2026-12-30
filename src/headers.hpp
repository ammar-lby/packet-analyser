#pragma once

#include <cstdint>

// Headers exactly as they appear on the wire. Multi-byte fields are big-endian.
// packed: no padding, any alignment. may_alias: safe to lay over a byte buffer.
#define WIRE [[gnu::packed, gnu::may_alias]]

struct WIRE EthernetHeader {
    std::uint8_t dst[6];
    std::uint8_t src[6];
    std::uint16_t type;
};

struct WIRE Ipv4Header {
    std::uint8_t version_length; // version, then header length in 32-bit words, 4 bits each
    std::uint8_t tos;
    std::uint16_t total_length;
    std::uint16_t id;
    std::uint16_t flags_fragment;
    std::uint8_t ttl;
    std::uint8_t protocol;
    std::uint16_t checksum;
    std::uint8_t src[4];
    std::uint8_t dst[4];
};

struct WIRE TcpHeader {
    std::uint16_t src_port;
    std::uint16_t dst_port;
    std::uint32_t seq;
    std::uint32_t ack;
    std::uint8_t data_offset; // header length in 32-bit words, in the top 4 bits
    std::uint8_t flags;
    std::uint16_t window;
    std::uint16_t checksum;
    std::uint16_t urgent;
};

struct WIRE UdpHeader {
    std::uint16_t src_port;
    std::uint16_t dst_port;
    std::uint16_t length;
    std::uint16_t checksum;
};

static_assert(sizeof(EthernetHeader) == 14);
static_assert(sizeof(Ipv4Header) == 20);
static_assert(sizeof(TcpHeader) == 20);
static_assert(sizeof(UdpHeader) == 8);

constexpr std::uint16_t ethertype_ipv4 = 0x0800;
constexpr std::uint8_t protocol_tcp = 6;
constexpr std::uint8_t protocol_udp = 17;
constexpr std::uint16_t ip_more_fragments = 0x2000;
constexpr std::uint16_t ip_fragment_offset = 0x1fff;
