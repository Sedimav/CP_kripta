#include "common.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstdlib>
#include <fstream>
#include <stdexcept>
#include <system_error>
#include <unistd.h>

namespace course32 {
namespace {
constexpr std::string_view digits = "0123456789abcdef";

unsigned nibble(unsigned char ch)
{
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    throw std::invalid_argument("Некорректное шестнадцатеричное значение");
}

bool ascii_alphanumeric(unsigned char ch)
{
    return (ch >= '0' && ch <= '9') || (ch >= 'A' && ch <= 'Z') ||
           (ch >= 'a' && ch <= 'z');
}
} // namespace

Bytes random_bytes(std::size_t size)
{
    Bytes result(size);
    if (RAND_bytes(reinterpret_cast<unsigned char*>(result.data()), static_cast<int>(size)) != 1) {
        throw std::runtime_error("Не удалось получить случайные байты");
    }
    return result;
}

std::string to_hex(std::span<const std::byte> data)
{
    std::string result;
    result.reserve(data.size() * 2);
    for (auto byte : data) {
        const auto value = std::to_integer<unsigned>(byte);
        result += digits[value >> 4];
        result += digits[value & 15];
    }
    return result;
}

Bytes from_hex(std::string_view text)
{
    if (text.size() % 2) throw std::invalid_argument("Неполная пара шестнадцатеричных цифр");
    Bytes result;
    result.reserve(text.size() / 2);
    for (std::size_t i = 0; i < text.size(); i += 2) {
        result.push_back(static_cast<std::byte>((nibble(text[i]) << 4) | nibble(text[i + 1])));
    }
    return result;
}

Bytes password_hash(std::string_view password, std::span<const std::byte> salt)
{
    Bytes hash(64);
    if (EVP_PBE_scrypt(password.data(), password.size(),
            reinterpret_cast<const unsigned char*>(salt.data()), salt.size(),
            16384, 8, 1, 32 * 1024 * 1024,
            reinterpret_cast<unsigned char*>(hash.data()), hash.size()) != 1) {
        throw std::runtime_error("Ошибка вычисления scrypt");
    }
    return hash;
}

bool constant_equal(std::span<const std::byte> left, std::span<const std::byte> right)
{
    return left.size() == right.size() && CRYPTO_memcmp(left.data(), right.data(), left.size()) == 0;
}

std::string environment(const char* name, std::string fallback)
{
    if (const char* value = std::getenv(name)) return value;
    return fallback;
}

std::string read_text(const fs::path& path, std::size_t limit)
{
    std::ifstream input(path, std::ios::binary);
    if (!input) throw std::runtime_error("Не удалось открыть: " + path.string());
    std::string text(limit + 1, '\0');
    input.read(text.data(), static_cast<std::streamsize>(text.size()));
    const auto count = static_cast<std::size_t>(input.gcount());
    if (input.bad() || count > limit) throw std::runtime_error("Ошибка чтения или файл слишком большой");
    text.resize(count);
    return text;
}

void write_text(const fs::path& path, std::string_view value)
{
    std::ofstream output(path, std::ios::binary);
    if (!output.write(value.data(), static_cast<std::streamsize>(value.size())).flush()) {
        throw std::runtime_error("Не удалось записать: " + path.string());
    }
}

std::string trim(std::string_view text)
{
    constexpr auto whitespace = " \t\r\n";
    const auto start = text.find_first_not_of(whitespace);
    if (start == text.npos) return {};
    return std::string(text.substr(start, text.find_last_not_of(whitespace) - start + 1));
}

bool valid_login(std::string_view text)
{
    return text.size() >= 3 && text.size() <= 48 &&
           std::ranges::all_of(text, [](unsigned char ch) {
               return ascii_alphanumeric(ch) || ch == '_' || ch == '-';
           });
}

bool valid_password(std::string_view text)
{
    // Match the previous client's UTF-16 length rule for UTF-8 input.
    unsigned units = 0;
    for (unsigned char ch : text) {
        if ((ch & 0xC0) != 0x80) units += ch >= 0xF0 ? 2 : 1;
    }
    return units >= 8 && text.size() <= 256;
}

bool valid_name(std::string_view text)
{
    return !text.empty() && text.size() <= 200 && text != "." && text != ".." &&
           std::ranges::none_of(text, [](unsigned char ch) {
               return ch < 32 || ch == 127 || ch == '/' || ch == '\\';
           });
}

std::string url_encode(std::string_view text)
{
    std::string result;
    for (unsigned char ch : text) {
        if (ascii_alphanumeric(ch) || ch == '-' || ch == '_' || ch == '.' || ch == '~') {
            result += static_cast<char>(ch);
        } else {
            result += '%';
            result += digits[ch >> 4];
            result += digits[ch & 15];
        }
    }
    return result;
}

std::string url_decode(std::string_view text)
{
    std::string result;
    for (std::size_t i = 0; i < text.size(); ++i) {
        if (text[i] != '%') {
            result += text[i];
            continue;
        }
        if (text.size() - i < 3) throw std::invalid_argument("Неполное кодирование URL");
        result += static_cast<char>((nibble(text[i + 1]) << 4) | nibble(text[i + 2]));
        i += 2;
    }
    return result;
}

TempDirectory::TempDirectory(const fs::path& parent)
{
    auto name = (parent / ".course32-XXXXXX").string();
    if (!mkdtemp(name.data())) throw std::system_error(errno, std::generic_category(), "mkdtemp");
    path_ = name;
}

TempDirectory::~TempDirectory()
{
    std::error_code ignored;
    fs::remove_all(path_, ignored);
}
} // namespace course32
