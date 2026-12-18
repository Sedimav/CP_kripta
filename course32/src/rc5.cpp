#include "course32/rc5.hpp"
#include "words.hpp"

#include <algorithm>
#include <bit>
#include <vector>

namespace course32 {

Rc5::Rc5(std::span<const std::byte> key) {
    if (key.empty() || key.size() > 255) {
        throw std::invalid_argument("RC5 requires a key of 1 to 255 bytes");
    }
    std::vector<std::uint32_t> words((key.size() + 3) / 4);
    for (std::size_t i = 0; i < key.size(); ++i) {
        words[i / 4] |= std::to_integer<std::uint32_t>(key[i]) << (8 * (i % 4));
    }

    subkeys_[0] = 0xb7e15163;
    for (std::size_t i = 1; i < subkeys_.size(); ++i) {
        subkeys_[i] = subkeys_[i - 1] + 0x9e3779b9u;
    }
    std::uint32_t a = 0;
    std::uint32_t b = 0;
    std::size_t i = 0;
    std::size_t j = 0;
    for (std::size_t k = 0; k < 3 * std::max(words.size(), subkeys_.size()); ++k) {
        a = subkeys_[i] = std::rotl(subkeys_[i] + a + b, 3);
        b = words[j] = std::rotl(words[j] + a + b, static_cast<int>((a + b) & 31u));
        i = (i + 1) % subkeys_.size();
        j = (j + 1) % words.size();
    }
}

void Rc5::encrypt(std::span<const std::byte> input, std::span<std::byte> output) const {
    detail::check_block(input, output, block_size());
    auto a = detail::load32(input) + subkeys_[0];
    auto b = detail::load32(input.subspan(4)) + subkeys_[1];
    for (std::size_t i = 1; i <= rounds; ++i) {
        a = std::rotl(a ^ b, static_cast<int>(b & 31u)) + subkeys_[2 * i];
        b = std::rotl(b ^ a, static_cast<int>(a & 31u)) + subkeys_[2 * i + 1];
    }
    detail::store32(a, output);
    detail::store32(b, output.subspan(4));
}

void Rc5::decrypt(std::span<const std::byte> input, std::span<std::byte> output) const {
    detail::check_block(input, output, block_size());
    auto a = detail::load32(input);
    auto b = detail::load32(input.subspan(4));
    for (std::size_t i = rounds; i > 0; --i) {
        b = std::rotr(b - subkeys_[2 * i + 1], static_cast<int>(a & 31u)) ^ a;
        a = std::rotr(a - subkeys_[2 * i], static_cast<int>(b & 31u)) ^ b;
    }
    detail::store32(a - subkeys_[0], output);
    detail::store32(b - subkeys_[1], output.subspan(4));
}

} // namespace course32
