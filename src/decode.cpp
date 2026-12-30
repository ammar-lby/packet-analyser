#include "decode.hpp"

#include <arpa/inet.h>

namespace {

void decode_ipv4(const std::uint8_t *data, std::size_t length, Packet &packet)
{
    const auto *ip = reinterpret_cast<const Ipv4Header *>(data);

    if (length < sizeof(Ipv4Header)) {
        packet.note = "truncated IPv4 header";
        return;
    }

    const std::size_t header_length = (ip->version_length & 0x0f) * 4u;
    const std::size_t total_length = ntohs(ip->total_length);

    if (ip->version_length >> 4 != 4 || header_length < sizeof(Ipv4Header) ||
        total_length < header_length) {
        packet.note = "invalid IPv4 header";
        return;
    }
    packet.ip = ip;
    packet.payload = total_length - header_length;

    if (length < header_length) {
        packet.note = "truncated IPv4 options";
        return;
    }
    // Only the first fragment carries the TCP or UDP header.
    if (ntohs(ip->flags_fragment) & ip_fragment_offset) {
        packet.note = "IPv4 fragment";
        return;
    }
}

} // namespace

Packet decode(const std::uint8_t *data, std::size_t length)
{
    Packet packet;

    if (length < sizeof(EthernetHeader)) {
        packet.note = "truncated Ethernet header";
        return packet;
    }
    packet.eth = reinterpret_cast<const EthernetHeader *>(data);

    if (ntohs(packet.eth->type) == ethertype_ipv4)
        decode_ipv4(data + sizeof(EthernetHeader), length - sizeof(EthernetHeader), packet);
    return packet;
}
