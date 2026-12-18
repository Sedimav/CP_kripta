#pragma once

#include <cstddef>
#include <span>

namespace course32 {

// A cipher instance holds the expanded key. Each call processes one full block.
// Exact in-place operation is supported.
class BlockCipher {
public:
    virtual ~BlockCipher() = default;
    [[nodiscard]] virtual std::size_t block_size() const noexcept = 0;
    virtual void encrypt(std::span<const std::byte> input,
                         std::span<std::byte> output) const = 0;
    virtual void decrypt(std::span<const std::byte> input,
                         std::span<std::byte> output) const = 0;
};

} // namespace course32
