#include "file_modes.hpp"
#include "course32/rc5.hpp"
#include "course32/serpent.hpp"

#include <algorithm>
#include <istream>
#include <memory>
#include <ostream>
#include <random>
#include <stdexcept>
#include <string>

namespace course32 {
namespace {

using Bytes = std::span<std::byte>;

std::size_t read(std::istream& input, Bytes bytes)
{
    input.read(reinterpret_cast<char*>(bytes.data()), bytes.size());
    if (input.bad() || (input.fail() && !input.eof())) {
        throw std::runtime_error("cannot read input");
    }
    return static_cast<std::size_t>(input.gcount());
}

void write(std::ostream& output, std::span<const std::byte> bytes)
{
    output.write(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    if (!output) {
        throw std::runtime_error("cannot write output");
    }
}

void xor_block(Bytes output, std::span<const std::byte> previous)
{
    for (std::size_t i = 0; i < output.size(); ++i) {
        output[i] ^= previous[i];
    }
}

class Transform {
public:
    Transform(const course32::BlockCipher& cipher, Bytes state, Mode mode, bool forward)
        : cipher_(cipher), state_(state), mode_(mode), forward_(forward),
          step_(Bytes(step_storage_).first(state.size()))
    {
        if (mode_ == Mode::random_delta) {
            const auto half = state.size() / 2;
            std::copy(state.begin() + half, state.end(), step_.begin() + half);
            step_.back() |= std::byte{1};
            std::fill(state.begin() + half, state.end(), std::byte{0});
        } else {
            step_.back() = std::byte{1};
        }
    }

    void block(Bytes input, Bytes output)
    {
        switch (mode_) {
        case Mode::ecb:
            if (forward_) cipher_.encrypt(input, output);
            else cipher_.decrypt(input, output);
            return;
        case Mode::cbc:
        case Mode::pcbc:
            chained(input, output);
            return;
        case Mode::cfb:
        case Mode::ofb:
        case Mode::ctr:
        case Mode::random_delta:
            cipher_.encrypt(state_, output);
            if (mode_ == Mode::ofb) copy(output, state_);
            xor_block(output, input);
            if (mode_ == Mode::cfb) copy(forward_ ? output : input, state_);
            if (mode_ == Mode::ctr || mode_ == Mode::random_delta) advance();
            return;
        }
    }

private:
    static void copy(Bytes from, Bytes to)
    {
        std::copy(from.begin(), from.end(), to.begin());
    }

    void chained(Bytes input, Bytes output)
    {
        if (forward_) {
            copy(input, output);
            xor_block(output, state_);
            cipher_.encrypt(output, output);
            copy(output, state_);
            if (mode_ == Mode::pcbc) xor_block(state_, input);
        } else {
            cipher_.decrypt(input, output);
            xor_block(output, state_);
            copy(input, state_);
            if (mode_ == Mode::pcbc) xor_block(state_, output);
        }
    }

    void advance()
    {
        unsigned carry = 0;
        for (auto i = state_.size(); i > 0; --i) {
            const auto sum = std::to_integer<unsigned>(state_[i - 1]) +
                             std::to_integer<unsigned>(step_[i - 1]) + carry;
            state_[i - 1] = static_cast<std::byte>(sum & 255);
            carry = sum >> 8;
        }
    }

    const course32::BlockCipher& cipher_;
    Bytes state_;
    Mode mode_;
    bool forward_;
    std::array<std::byte, 16> step_storage_{};
    Bytes step_;
};

void add_padding(Bytes block, std::size_t count, Padding padding)
{
    const auto length = static_cast<std::byte>(block.size() - count);
    auto tail = block.subspan(count);
    if (padding == Padding::iso10126 && tail.size() > 1) {
        std::random_device random;
        for (auto& byte : tail.first(tail.size() - 1)) {
            byte = static_cast<std::byte>(random() & 255);
        }
    } else {
        std::fill(tail.begin(), tail.end(), padding == Padding::pkcs7 ? length : std::byte{0});
    }
    tail.back() = length;
}

std::size_t unpadded_size(Bytes block, Padding padding)
{
    const auto length = std::to_integer<std::size_t>(block.back());
    if (length == 0 || length > block.size()) {
        throw std::runtime_error("invalid block padding");
    }
    const auto data_size = block.size() - length;
    if (padding != Padding::iso10126) {
        const auto expected = padding == Padding::pkcs7 ? block.back() : std::byte{0};
        if (!std::all_of(block.begin() + data_size, block.end() - 1,
                         [expected](std::byte value) { return value == expected; })) {
            throw std::runtime_error("invalid block padding");
        }
    }
    return data_size;
}

void encrypt(std::istream& source, std::ostream& target, Transform& transform,
             std::size_t block_size, Padding padding)
{
    std::array<std::byte, 16> input{}, output{};
    const auto plain = Bytes(input).first(block_size);
    const auto cipher = Bytes(output).first(block_size);
    for (;;) {
        const auto count = read(source, plain);
        const bool finished = count != block_size;
        if (finished) add_padding(plain, count, padding);
        transform.block(plain, cipher);
        write(target, cipher);
        if (finished) return;
    }
}

void decrypt(std::istream& source, std::ostream& target, Transform& transform,
             std::size_t block_size, Padding padding, std::optional<std::size_t> left)
{
    std::array<std::byte, 16> encrypted_storage{}, plain_storage{}, next_storage{};
    auto current = Bytes(encrypted_storage).first(block_size);
    const auto plain = Bytes(plain_storage).first(block_size);
    auto next = Bytes(next_storage).first(block_size);
    const auto next_block = [&](Bytes bytes) {
        const auto limit = left ? std::min(*left, bytes.size()) : bytes.size();
        if (limit == 0) return std::size_t{0};
        const auto count = read(source, bytes.first(limit));
        if (left) {
            if (count != limit) throw std::runtime_error("truncated cipher block");
            *left -= count;
        }
        return count;
    };
    if (next_block(current) != current.size()) {
        throw std::runtime_error("missing or truncated cipher block");
    }
    for (;;) {
        transform.block(current, plain);
        const auto count = next_block(next);
        if (count == 0) {
            write(target, plain.first(unpadded_size(plain, padding)));
            return;
        }
        if (count != next.size()) {
            throw std::runtime_error("truncated cipher block");
        }
        write(target, plain);
        std::swap(current, next);
    }
}

} // namespace

Algorithm parse_algorithm(std::string_view value)
{
    if (value == "rc5") return Algorithm::rc5;
    if (value == "serpent") return Algorithm::serpent;
    throw std::runtime_error("Выберите алгоритм rc5 или serpent");
}

Mode parse_mode(std::string_view value)
{
    const auto it = std::find(mode_names.begin(), mode_names.end(), value);
    if (it == mode_names.end()) throw std::runtime_error("Неизвестный режим: " + std::string(value));
    return static_cast<Mode>(it - mode_names.begin());
}

Padding parse_padding(std::string_view value)
{
    const auto it = std::find(padding_names.begin(), padding_names.end(), value);
    if (it == padding_names.end()) throw std::runtime_error("Неизвестное дополнение: " + std::string(value));
    return static_cast<Padding>(it - padding_names.begin());
}

std::size_t key_size(Algorithm algorithm) { return algorithm == Algorithm::rc5 ? 16 : 32; }
std::size_t block_size(Algorithm algorithm) { return algorithm == Algorithm::rc5 ? 8 : 16; }

void transform_stream(std::istream& input, std::ostream& output, Algorithm algorithm,
                      std::span<const std::byte> key, std::span<const std::byte> iv,
                      Mode mode, Padding padding, bool forward, std::optional<std::size_t> ciphertext_size)
{
    const auto size = block_size(algorithm);
    if (key.size() != key_size(algorithm) || iv.size() != size) {
        throw std::runtime_error("Некорректная длина ключа или IV");
    }
    std::unique_ptr<BlockCipher> cipher;
    if (algorithm == Algorithm::rc5) cipher = std::make_unique<Rc5>(key);
    else cipher = std::make_unique<Serpent>(key);

    std::array<std::byte, 16> storage{};
    std::copy(iv.begin(), iv.end(), storage.begin());
    Transform transform(*cipher, Bytes(storage).first(size), mode, forward);
    if (forward) encrypt(input, output, transform, size, padding);
    else decrypt(input, output, transform, size, padding, ciphertext_size);
}
} // namespace course32
