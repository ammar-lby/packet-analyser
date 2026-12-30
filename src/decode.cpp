#include "decode.hpp"

#include <algorithm>
#include <arpa/inet.h>

namespace {

void decode_tcp(const std::uint8_t *data, std::size_t length, Packet &packet)
{
    const auto *tcp = reinterpret_cast<const TcpHeader *>(data);

    if (length < sizeof(TcpHeader)) {
        packet.note = "truncated TCP header";
        return;
    }

    const std::size_t header_length = (tcp->data_offset >> 4) * 4u;

    if (header_length < sizeof(TcpHeader) || header_length > packet.payload) {
        packet.note = "invalid TCP header";
        return;
    }
    packet.tcp = tcp;
    packet.payload -= header_length;
}

void decode_udp(const std::uint8_t *data, std::size_t length, Packet &packet)
{
    const auto *udp = reinterpret_cast<const UdpHeader *>(data);

    if (length < sizeof(UdpHeader)) {
        packet.note = "truncated UDP header";
        return;
    }

    // The first fragment of a datagram has a UDP length covering the fragments to come.
    const std::size_t udp_length = ntohs(udp->length);
    const bool more_fragments = ntohs(packet.ip->flags_fragment) & ip_more_fragments;

    if (udp_length < sizeof(UdpHeader) || (udp_length > packet.payload && !more_fragments)) {
        packet.note = "invalid UDP header";
        return;
    }
    packet.udp = udp;
    packet.payload = udp_length - sizeof(UdpHeader);
}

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

    // Short frames are padded to 60 bytes, so trust the IP length over the frame length.
    length = std::min(length, total_length) - header_length;
    data += header_length;

    if (ip->protocol == protocol_tcp)
        decode_tcp(data, length, packet);
    else if (ip->protocol == protocol_udp)
        decode_udp(data, length, packet);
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
