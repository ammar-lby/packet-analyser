#pragma once

#include <cstddef>

#include "headers.hpp"

// The headers found in one frame. The pointers refer into the captured bytes;
// a layer that is missing or malformed is nullptr.
struct Packet {
    const EthernetHeader *eth = nullptr;
    const Ipv4Header *ip = nullptr;
    const TcpHeader *tcp = nullptr;
    const UdpHeader *udp = nullptr;
    std::size_t payload = 0;    // data bytes after the last header
    const char *note = nullptr; // why decoding stopped early
};

Packet decode(const std::uint8_t *data, std::size_t length);
