#include <charconv>
#include <csignal>
#include <iostream>
#include <unistd.h>

#include "filter.hpp"
#include "print.hpp"

namespace {

volatile std::sig_atomic_t stop;

[[noreturn]] void usage()
{
    std::cerr << "usage: analyser [-i interface | -r file.pcap] [-p tcp|udp] [-P port]\n";
    std::exit(2);
}

std::uint8_t parse_protocol(const std::string &text)
{
    if (text == "tcp")
        return protocol_tcp;
    if (text == "udp")
        return protocol_udp;
    usage();
}

std::uint16_t parse_port(const std::string &text)
{
    const char *end = text.data() + text.size();
    std::uint16_t port = 0;

    if (std::from_chars(text.data(), end, port).ptr != end || port == 0)
        usage();
    return port;
}

} // namespace

int main(int argc, char **argv)
{
    std::string path, interface;
    Filter filter;

    for (int option; (option = getopt(argc, argv, "i:r:p:P:")) != -1;) {
        switch (option) {
        case 'i': interface = optarg; break;
        case 'r': path = optarg; break;
        case 'p': filter.protocol = parse_protocol(optarg); break;
        case 'P': filter.port = parse_port(optarg); break;
        default: usage();
        }
    }
    if ((!path.empty() && !interface.empty()) || optind != argc)
        usage();

    // No SA_RESTART, so Ctrl+C also wakes a blocked recvfrom.
    struct sigaction action{};
    action.sa_handler = [](int) { stop = 1; };
    sigaction(SIGINT, &action, nullptr);
    sigaction(SIGTERM, &action, nullptr);

    try {
        const auto capture = path.empty() ? open_live(interface) : open_file(path);
        long count = 0;

        while (!stop) {
            const auto frame = capture->next();
            if (!frame)
                break;

            const Packet packet = decode(frame->bytes.data(), frame->bytes.size());
            ++count;
            if (filter.matches(packet))
                print_packet(count, *frame, packet);
        }
        std::cerr << count << " packets\n";
    } catch (const std::exception &error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
