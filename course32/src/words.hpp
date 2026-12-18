#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>

namespace course32::detail {

inline std::uint32_t load32(std::span<const std::byte> input) {
    std::uint32_t word = 0;
    for (unsigned i = 0; i < 4; ++i) {
        word |= std::to_integer<std::uint32_t>(input[i]) << (8 * i);
    }
    return word;
}

inline void store32(std::uint32_t word, std::span<std::byte> output) {
    for (unsigned i = 0; i < 4; ++i) {
        output[i] = static_cast<std::byte>((word >> (8 * i)) & 0xffu);
    }
}

inline void check_block(std::span<const std::byte> input,
                        std::span<std::byte> output, std::size_t size) {
    if (input.size() != size || output.size() != size) {
        throw std::invalid_argument("Invalid block length");
    }
}

} // namespace course32::detail
