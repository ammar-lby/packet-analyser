#include <fstream>
#include <stdexcept>

#include "capture.hpp"

namespace {

constexpr std::uint32_t pcap_magic = 0xa1b2c3d4;
constexpr std::uint32_t linktype_ethernet = 1;
constexpr std::uint32_t max_frame = 262144; // tcpdump's default limit

struct FileHeader {
    std::uint32_t magic;
    std::uint16_t version_major, version_minor;
    std::uint32_t reserved[2];
    std::uint32_t max_length;
    std::uint32_t linktype;
};

struct RecordHeader {
    std::uint32_t seconds, microseconds;
    std::uint32_t captured_length, wire_length;
};

class FileCapture : public Capture {
public:
    explicit FileCapture(const std::string &path) : file_(path, std::ios::binary)
    {
        FileHeader header;

        if (!file_)
            throw std::runtime_error(path + ": cannot open");
        if (!read(&header, sizeof(header)) || header.magic != pcap_magic)
            throw std::runtime_error(path + ": not a supported pcap file");
        if (header.linktype != linktype_ethernet)
            throw std::runtime_error(path + ": not an Ethernet capture");
    }

    std::optional<Frame> next() override
    {
        RecordHeader header;

        if (!read(&header, sizeof(header))) {
            if (file_.gcount() == 0)
                return std::nullopt;
            throw std::runtime_error("pcap file is truncated");
        }
        if (header.captured_length > max_frame)
            throw std::runtime_error("pcap file is corrupt");

        Frame frame;
        frame.bytes.resize(header.captured_length);
        frame.wire_length = header.wire_length;
        frame.time += std::chrono::seconds(header.seconds);
        frame.time += std::chrono::microseconds(header.microseconds);

        if (!read(frame.bytes.data(), frame.bytes.size()))
            throw std::runtime_error("pcap file is truncated");
        return frame;
    }

private:
    bool read(void *out, std::size_t size)
    {
        return static_cast<bool>(
            file_.read(static_cast<char *>(out), static_cast<std::streamsize>(size)));
    }

    std::ifstream file_;
};

} // namespace

std::unique_ptr<Capture> open_file(const std::string &path)
{
    return std::make_unique<FileCapture>(path);
}
