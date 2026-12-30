#pragma once

#include "decode.hpp"

// A zero field matches anything.
struct Filter {
    std::uint8_t protocol = 0;
    std::uint16_t port = 0; // source or destination

    bool matches(const Packet &packet) const;
};
