#include <iostream>
#include <unistd.h>

#include "print.hpp"

namespace {

[[noreturn]] void usage()
{
    std::cerr << "usage: analyser -r file.pcap\n";
    std::exit(2);
}

} // namespace

int main(int argc, char **argv)
{
    std::string path;

    for (int option; (option = getopt(argc, argv, "r:")) != -1;) {
        switch (option) {
        case 'r': path = optarg; break;
        default: usage();
        }
    }
    if (path.empty() || optind != argc)
        usage();

    try {
        const auto capture = open_file(path);
        long count = 0;

        while (const auto frame = capture->next())
            print_packet(++count, *frame, decode(frame->bytes.data(), frame->bytes.size()));
        std::cerr << count << " packets\n";
    } catch (const std::exception &error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
