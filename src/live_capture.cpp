#include <algorithm>
#include <arpa/inet.h>
#include <cerrno>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <sys/socket.h>
#include <system_error>
#include <unistd.h>

#include "capture.hpp"

namespace {

[[noreturn]] void fail(const std::string &what)
{
    throw std::system_error(errno, std::generic_category(), what);
}

// Closes itself, even if LiveCapture's constructor throws.
class RawSocket {
public:
    // Protocol 0 receives nothing until bind, so no frame from another interface slips in.
    RawSocket() : fd(socket(AF_PACKET, SOCK_RAW, 0))
    {
        if (fd < 0)
            fail("raw socket");
    }
    ~RawSocket() { close(fd); }
    RawSocket(const RawSocket &) = delete;
    RawSocket &operator=(const RawSocket &) = delete;

    const int fd;
};

class LiveCapture : public Capture {
public:
    explicit LiveCapture(const std::string &interface) : buffer_(262144)
    {
        sockaddr_ll address{};
        address.sll_family = AF_PACKET;
        address.sll_protocol = htons(ETH_P_ALL);

        if (!interface.empty()) {
            address.sll_ifindex = static_cast<int>(if_nametoindex(interface.c_str()));
            if (address.sll_ifindex == 0)
                fail(interface);
        }
        if (bind(socket_.fd, reinterpret_cast<sockaddr *>(&address), sizeof(address)) < 0)
            fail("bind");
    }

    std::optional<Frame> next() override
    {
        for (;;) {
            sockaddr_ll from{};
            socklen_t from_size = sizeof(from);
            // MSG_TRUNC returns the real length even if the frame did not fit.
            const ssize_t received = recvfrom(socket_.fd, buffer_.data(), buffer_.size(), MSG_TRUNC,
                                              reinterpret_cast<sockaddr *>(&from), &from_size);
            if (received < 0) {
                if (errno == EINTR)
                    return std::nullopt;
                fail("recvfrom");
            }

            const bool loopback = from.sll_hatype == ARPHRD_LOOPBACK;
            if (from.sll_hatype != ARPHRD_ETHER && !loopback)
                continue;
            // Loopback shows every frame twice: once leaving, once arriving.
            if (loopback && from.sll_pkttype == PACKET_OUTGOING)
                continue;

            const auto length = static_cast<std::size_t>(received);
            const std::uint8_t *data = buffer_.data();
            const auto now = std::chrono::system_clock::now();
            return Frame{
                .bytes = {data, data + std::min(length, buffer_.size())},
                .wire_length = length,
                .time = std::chrono::floor<std::chrono::microseconds>(now),
            };
        }
    }

private:
    RawSocket socket_;
    std::vector<std::uint8_t> buffer_;
};

} // namespace

std::unique_ptr<Capture> open_live(const std::string &interface)
{
    return std::make_unique<LiveCapture>(interface);
}
