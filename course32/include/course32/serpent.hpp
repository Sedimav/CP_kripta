#pragma once

#include "course32/block_cipher.hpp"

#include <array>
#include <cstdint>

namespace course32 {

class Serpent final : public BlockCipher {
public:
    explicit Serpent(std::span<const std::byte> key);
    [[nodiscard]] std::size_t block_size() const noexcept override { return 16; }
    void encrypt(std::span<const std::byte> input,
                 std::span<std::byte> output) const override;
    void decrypt(std::span<const std::byte> input,
                 std::span<std::byte> output) const override;

private:
    std::array<std::array<std::uint32_t, 4>, 33> subkeys_{};
};

} // namespace course32
