#pragma once

#include <cstddef>
#include <filesystem>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace course32 {
using Bytes = std::vector<std::byte>;
namespace fs = std::filesystem;

Bytes random_bytes(std::size_t size);
std::string to_hex(std::span<const std::byte> data);
Bytes from_hex(std::string_view text);
Bytes password_hash(std::string_view password, std::span<const std::byte> salt);
bool constant_equal(std::span<const std::byte> left, std::span<const std::byte> right);
std::string environment(const char* name, std::string fallback);
std::string read_text(const fs::path& path, std::size_t limit);
void write_text(const fs::path& path, std::string_view value);
std::string trim(std::string_view text);
bool valid_login(std::string_view text);
bool valid_password(std::string_view text);
bool valid_name(std::string_view text);
std::string url_encode(std::string_view text);
std::string url_decode(std::string_view text);

class TempDirectory {
public:
    explicit TempDirectory(const fs::path& parent);
    ~TempDirectory();
    TempDirectory(const TempDirectory&) = delete;
    TempDirectory& operator=(const TempDirectory&) = delete;
    fs::path file(std::string_view name) const { return path_ / name; }

private:
    fs::path path_;
};
} // namespace course32
