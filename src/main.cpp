#include <csignal>
#include <iostream>
#include <unistd.h>

#include "print.hpp"

namespace {

volatile std::sig_atomic_t stop;

[[noreturn]] void usage()
{
    std::cerr << "usage: analyser [-i interface | -r file.pcap]\n";
    std::exit(2);
}

} // namespace

int main(int argc, char **argv)
{
    std::string path, interface;

    for (int option; (option = getopt(argc, argv, "i:r:")) != -1;) {
        switch (option) {
        case 'i': interface = optarg; break;
        case 'r': path = optarg; break;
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
            print_packet(count, *frame, packet);
        }
        std::cerr << count << " packets\n";
    } catch (const std::exception &error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
