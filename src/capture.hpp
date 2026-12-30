#pragma once

#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

struct Frame {
    std::vector<std::uint8_t> bytes;
    std::size_t wire_length; // can exceed bytes.size() if the capture was cut short
    std::chrono::sys_time<std::chrono::microseconds> time;
};

// Where frames come from. Failures throw.
class Capture {
public:
    virtual ~Capture() = default;

    // Empty at the end of a file, or when Ctrl+C interrupts a live capture.
    virtual std::optional<Frame> next() = 0;
};

std::unique_ptr<Capture> open_file(const std::string &path);
std::unique_ptr<Capture> open_live(const std::string &interface); // empty: every interface
