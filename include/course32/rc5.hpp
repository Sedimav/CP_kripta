#pragma once

#include "course32/block_cipher.hpp"

#include <array>
#include <cstdint>

namespace course32 {

// RC5-32/12 with a key of 1 to 255 bytes.
class Rc5 final : public BlockCipher {
public:
    explicit Rc5(std::span<const std::byte> key);
    [[nodiscard]] std::size_t block_size() const noexcept override { return 8; }
    void encrypt(std::span<const std::byte> input,
                 std::span<std::byte> output) const override;
    void decrypt(std::span<const std::byte> input,
                 std::span<std::byte> output) const override;

private:
    static constexpr std::size_t rounds = 12;
    std::array<std::uint32_t, 2 * (rounds + 1)> subkeys_{};
};

} // namespace course32
