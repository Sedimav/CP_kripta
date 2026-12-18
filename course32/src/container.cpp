#include "container.hpp"

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>

#include <algorithm>
#include <array>
#include <fstream>
#include <memory>
#include <stdexcept>

namespace course32 {
namespace {
constexpr std::array magic{std::byte{'C'}, std::byte{'3'}, std::byte{'2'}, std::byte{'F'}};
using Tag = std::array<std::byte, 32>;

void read_exact(std::istream& source, std::span<std::byte> data)
{
    if (!source.read(reinterpret_cast<char*>(data.data()), data.size())) {
        throw std::runtime_error("Контейнер неполный");
    }
}

void write_bytes(std::ostream& out, std::span<const std::byte> data)
{
    if (!out.write(reinterpret_cast<const char*>(data.data()), data.size())) {
        throw std::runtime_error("Ошибка записи контейнера");
    }
}

Tag hmac(std::span<const std::byte> key, std::span<const std::byte> data)
{
    Tag result{};
    std::size_t written = 0;
    if (!EVP_Q_mac(nullptr, "HMAC", nullptr, "SHA256", nullptr, key.data(), key.size(),
                   reinterpret_cast<const unsigned char*>(data.data()), data.size(),
                   reinterpret_cast<unsigned char*>(result.data()), result.size(), &written) ||
        written != result.size()) {
        throw std::runtime_error("Ошибка HMAC");
    }
    return result;
}

Tag authenticate(std::istream& input, std::uintmax_t length, std::span<const std::byte> file_key)
{
    constexpr std::string_view label = "course32 file tag v1\x01";
    const Tag empty_salt{};
    const auto key = hmac(hmac(empty_salt, file_key), std::as_bytes(std::span(label)));
    std::unique_ptr<EVP_MAC, decltype(&EVP_MAC_free)> mac(EVP_MAC_fetch(nullptr, "HMAC", nullptr), EVP_MAC_free);
    if (!mac) throw std::runtime_error("HMAC недоступен");
    std::unique_ptr<EVP_MAC_CTX, decltype(&EVP_MAC_CTX_free)> context(EVP_MAC_CTX_new(mac.get()), EVP_MAC_CTX_free);
    char digest[] = "SHA256";
    const OSSL_PARAM params[] = {OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, digest, 0),
                                 OSSL_PARAM_construct_end()};
    if (!context || EVP_MAC_init(context.get(), reinterpret_cast<const unsigned char*>(key.data()),
                                 key.size(), params) != 1) {
        throw std::runtime_error("Ошибка инициализации HMAC");
    }
    std::array<unsigned char, 65536> buffer{};
    while (length) {
        const auto count = static_cast<std::size_t>(std::min<std::uintmax_t>(length, buffer.size()));
        if (!input.read(reinterpret_cast<char*>(buffer.data()), count) ||
            EVP_MAC_update(context.get(), buffer.data(), count) != 1) {
            throw std::runtime_error("Ошибка чтения или вычисления HMAC");
        }
        length -= count;
    }
    Tag tag{};
    std::size_t written = 0;
    if (EVP_MAC_final(context.get(), reinterpret_cast<unsigned char*>(tag.data()), &written, tag.size()) != 1 ||
        written != tag.size()) {
        throw std::runtime_error("Ошибка завершения HMAC");
    }
    return tag;
}

struct Header {
    Algorithm algorithm;
    Mode mode;
    Padding padding;
    Bytes iv;
    std::size_t length;
};

Header read_header(std::istream& source)
{
    std::array<std::byte, 6> prefix{};
    read_exact(source, prefix);
    if (!std::equal(magic.begin(), magic.end(), prefix.begin()) ||
        (prefix[4] != std::byte{1} && prefix[4] != std::byte{2}) ||
        (prefix[5] != std::byte{1} && prefix[5] != std::byte{2})) {
        throw std::runtime_error("Неизвестный формат или алгоритм контейнера");
    }
    const auto algorithm = static_cast<Algorithm>(prefix[5]);
    std::array<std::byte, 2> params{};
    const bool extended = prefix[4] == std::byte{2};
    if (extended) read_exact(source, params);
    const auto mode = std::to_integer<unsigned>(params[0]);
    const auto padding = std::to_integer<unsigned>(params[1]);
    if (mode >= mode_names.size() || padding >= padding_names.size()) {
        throw std::runtime_error("Неизвестный режим или набивка в контейнере");
    }
    Bytes iv(block_size(algorithm));
    read_exact(source, iv);
    const auto size = prefix.size() + (extended ? params.size() : 0) + iv.size();
    return {algorithm, static_cast<Mode>(mode), static_cast<Padding>(padding), std::move(iv), size};
}
} // namespace

void encrypt_file(const fs::path& source, const fs::path& target, Algorithm algorithm,
                  std::span<const std::byte> key, Mode mode, Padding padding)
{
    std::ifstream input(source, std::ios::binary);
    if (!input) throw std::runtime_error("Не удалось открыть исходный файл");
    const auto iv = random_bytes(block_size(algorithm));
    const bool extended = mode != Mode::cbc || padding != Padding::pkcs7;
    const std::array parameters{static_cast<std::byte>(extended ? 2 : 1),
                                static_cast<std::byte>(algorithm), static_cast<std::byte>(mode),
                                static_cast<std::byte>(padding)};
    std::ofstream output(target, std::ios::binary);
    write_bytes(output, magic);
    write_bytes(output, std::span(parameters).first(extended ? 4 : 2));
    write_bytes(output, iv);
    transform_stream(input, output, algorithm, key, iv, mode, padding, true);
    output.close();
    if (!output) throw std::runtime_error("Ошибка записи контейнера");
    std::ifstream encrypted(target, std::ios::binary);
    const auto tag = authenticate(encrypted, fs::file_size(target), key);
    output.open(target, std::ios::binary | std::ios::app);
    write_bytes(output, tag);
    output.close();
    if (!output) throw std::runtime_error("Ошибка записи метки");
}

Algorithm container_algorithm(const fs::path& source)
{
    std::ifstream input(source, std::ios::binary);
    return read_header(input).algorithm;
}

void decrypt_file(const fs::path& source, const fs::path& target, Algorithm algorithm,
                  std::span<const std::byte> key)
{
    std::ifstream input(source, std::ios::binary);
    const auto header = read_header(input);
    if (header.algorithm != algorithm) throw std::runtime_error("В контейнере указан другой алгоритм");
    const auto size = fs::file_size(source);
    if (size < header.length + header.iv.size() + Tag{}.size()) {
        throw std::runtime_error("Некорректный размер контейнера");
    }
    const auto authenticated_size = size - Tag{}.size();
    const auto ciphertext_size = authenticated_size - header.length;
    if (ciphertext_size % header.iv.size() != 0) throw std::runtime_error("Некорректный размер шифротекста");

    input.seekg(0);
    const auto received = authenticate(input, authenticated_size, key);
    Tag expected{};
    read_exact(input, expected);
    if (!constant_equal(received, expected)) throw std::runtime_error("Неверный ключ или файл повреждён");

    input.seekg(header.length);
    std::ofstream output(target, std::ios::binary);
    if (!output) throw std::runtime_error("Не удалось создать файл");
    transform_stream(input, output, algorithm, key, header.iv, header.mode, header.padding, false, ciphertext_size);
    output.close();
    if (!output) throw std::runtime_error("Не удалось сохранить файл");
}
} // namespace course32
