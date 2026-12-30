#include "filter.hpp"

#include <arpa/inet.h>

bool Filter::matches(const Packet &packet) const
{
    if (protocol && (!packet.ip || packet.ip->protocol != protocol))
        return false;
    if (!port)
        return true;

    if (packet.tcp)
        return ntohs(packet.tcp->src_port) == port || ntohs(packet.tcp->dst_port) == port;
    if (packet.udp)
        return ntohs(packet.udp->src_port) == port || ntohs(packet.udp->dst_port) == port;
    return false;
}
