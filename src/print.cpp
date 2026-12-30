#include "print.hpp"

#include <arpa/inet.h>
#include <format>
#include <iostream>

namespace {

std::string mac(const std::uint8_t (&a)[6])
{
    return std::format("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", a[0], a[1], a[2], a[3], a[4],
                       a[5]);
}

std::string ip_address(const std::uint8_t (&a)[4])
{
    return std::format("{}.{}.{}.{}", a[0], a[1], a[2], a[3]);
}

std::string flag_names(unsigned flags)
{
    std::string names;

    for (const char *name : {"FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR"}) {
        if (flags & 1)
            names += (names.empty() ? "" : ", ") + std::string(name);
        flags >>= 1;
    }
    return names;
}

} // namespace

void print_packet(long number, const Frame &frame, const Packet &packet)
{
    std::cout << std::format("#{}  {:%H:%M:%S}  {} bytes\n", number, frame.time, frame.wire_length);

    if (const auto *eth = packet.eth)
        std::cout << std::format("  Ethernet  {} -> {}  type 0x{:04x}\n", mac(eth->src),
                                 mac(eth->dst), ntohs(eth->type));
    if (const auto *ip = packet.ip)
        std::cout << std::format("  IPv4      {} -> {}  proto {}  ttl {}  len {}\n",
                                 ip_address(ip->src), ip_address(ip->dst), ip->protocol, ip->ttl,
                                 ntohs(ip->total_length));
    if (const auto *tcp = packet.tcp)
        std::cout << std::format("  TCP       {} -> {}  [{}]  seq {}  ack {}  win {}  payload {}\n",
                                 ntohs(tcp->src_port), ntohs(tcp->dst_port), flag_names(tcp->flags),
                                 ntohl(tcp->seq), ntohl(tcp->ack), ntohs(tcp->window),
                                 packet.payload);
    if (const auto *udp = packet.udp)
        std::cout << std::format("  UDP       {} -> {}  payload {}\n", ntohs(udp->src_port),
                                 ntohs(udp->dst_port), packet.payload);
    if (packet.note)
        std::cout << std::format("  [{}]\n", packet.note);
    std::cout << std::endl;
}
