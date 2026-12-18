#include "course32/serpent.hpp"
#include "words.hpp"

#include <algorithm>
#include <bit>

namespace course32 {
namespace {

using State = std::array<std::uint32_t, 4>;
using SBox = std::array<std::uint8_t, 16>;

constexpr std::array<SBox, 8> boxes{{
    {3,8,15,1,10,6,5,11,14,13,4,2,7,0,9,12},
    {15,12,2,7,9,0,5,10,1,11,14,8,6,13,3,4},
    {8,6,7,9,3,12,10,15,13,1,14,4,0,11,5,2},
    {0,15,11,8,12,9,6,3,13,1,2,4,10,7,5,14},
    {1,15,8,3,12,0,11,6,2,5,4,10,9,14,7,13},
    {15,5,2,11,4,10,9,12,0,3,14,8,13,6,7,1},
    {7,2,12,5,8,4,6,11,14,9,1,15,13,3,10,0},
    {1,13,15,0,14,8,2,11,7,4,12,10,9,3,5,6},
}};

constexpr auto inverse_boxes = [] {
    std::array<SBox, 8> inverse{};
    for (std::size_t box = 0; box < boxes.size(); ++box) {
        for (std::uint8_t value = 0; value < 16; ++value) {
            inverse[box][boxes[box][value]] = value;
        }
    }
    return inverse;
}();

State substitute(const State& input, const SBox& box) {
    State output{};
    // Each mask selects the bit positions where the four input words
    // represent the same S-box input. All table indices are public.
    for (unsigned value = 0; value < 16; ++value) {
        std::uint32_t mask = ~std::uint32_t{0};
        for (unsigned bit = 0; bit < 4; ++bit) {
            mask &= (value & (1u << bit)) ? input[bit] : ~input[bit];
        }
        for (unsigned bit = 0; bit < 4; ++bit) {
            if (box[value] & (1u << bit)) {
                output[bit] |= mask;
            }
        }
    }
    return output;
}

void mix_key(State& state, const State& key) {
    for (std::size_t i = 0; i < state.size(); ++i) {
        state[i] ^= key[i];
    }
}

void linear(State& state) {
    auto& [x0, x1, x2, x3] = state;
    x0 = std::rotl(x0, 13);
    x2 = std::rotl(x2, 3);
    x1 ^= x0 ^ x2;
    x3 ^= x2 ^ (x0 << 3);
    x1 = std::rotl(x1, 1);
    x3 = std::rotl(x3, 7);
    x0 ^= x1 ^ x3;
    x2 ^= x3 ^ (x1 << 7);
    x0 = std::rotl(x0, 5);
    x2 = std::rotl(x2, 22);
}

void inverse_linear(State& state) {
    auto& [x0, x1, x2, x3] = state;
    x2 = std::rotr(x2, 22);
    x0 = std::rotr(x0, 5);
    x2 ^= x3 ^ (x1 << 7);
    x0 ^= x1 ^ x3;
    x3 = std::rotr(x3, 7);
    x1 = std::rotr(x1, 1);
    x3 ^= x2 ^ (x0 << 3);
    x1 ^= x0 ^ x2;
    x2 = std::rotr(x2, 3);
    x0 = std::rotr(x0, 13);
}

State load_block(std::span<const std::byte> input) {
    State state{};
    for (std::size_t i = 0; i < state.size(); ++i) {
        state[i] = detail::load32(input.subspan(4 * i));
    }
    return state;
}

void store_block(const State& state, std::span<std::byte> output) {
    for (std::size_t i = 0; i < state.size(); ++i) {
        detail::store32(state[i], output.subspan(4 * i));
    }
}

} // namespace

Serpent::Serpent(std::span<const std::byte> key) {
    if (key.size() != 16 && key.size() != 24 && key.size() != 32) {
        throw std::invalid_argument("Serpent requires a 16-, 24-, or 32-byte key");
    }
    std::array<std::byte, 32> padded{};
    std::copy(key.begin(), key.end(), padded.begin());
    if (key.size() < padded.size()) {
        padded[key.size()] = std::byte{1};
    }

    // The first eight words represent w[-8] through w[-1].
    std::array<std::uint32_t, 140> words{};
    for (std::size_t i = 0; i < 8; ++i) {
        words[i] = detail::load32(std::span{padded}.subspan(4 * i));
    }
    for (std::size_t i = 8; i < words.size(); ++i) {
        const auto mixed = words[i - 8] ^ words[i - 5] ^ words[i - 3] ^ words[i - 1];
        words[i] = std::rotl(mixed ^ 0x9e3779b9u ^ static_cast<std::uint32_t>(i - 8), 11);
    }
    for (std::size_t i = 0; i < subkeys_.size(); ++i) {
        State key_words{};
        std::copy_n(words.begin() + 8 + 4 * i, 4, key_words.begin());
        subkeys_[i] = substitute(key_words, boxes[(3 + 8 - (i % 8)) % 8]);
    }
}

void Serpent::encrypt(std::span<const std::byte> input, std::span<std::byte> output) const {
    detail::check_block(input, output, block_size());
    auto state = load_block(input);
    for (std::size_t i = 0; i < 32; ++i) {
        mix_key(state, subkeys_[i]);
        state = substitute(state, boxes[i % 8]);
        if (i != 31) {
            linear(state);
        }
    }
    mix_key(state, subkeys_[32]);
    store_block(state, output);
}

void Serpent::decrypt(std::span<const std::byte> input, std::span<std::byte> output) const {
    detail::check_block(input, output, block_size());
    auto state = load_block(input);
    mix_key(state, subkeys_[32]);
    for (std::size_t round = 32; round > 0; --round) {
        const auto i = round - 1;
        if (i != 31) {
            inverse_linear(state);
        }
        state = substitute(state, inverse_boxes[i % 8]);
        mix_key(state, subkeys_[i]);
    }
    store_block(state, output);
}

} // namespace course32
