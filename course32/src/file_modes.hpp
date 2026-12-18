#pragma once

#include <array>
#include <cstddef>
#include <iosfwd>
#include <optional>
#include <span>
#include <string_view>

namespace course32 {

enum class Mode { cbc, ecb, pcbc, cfb, ofb, ctr, random_delta };
enum class Padding { pkcs7, x923, iso10126 };
enum class Algorithm { rc5 = 1, serpent = 2 };

inline constexpr std::array mode_names{
    std::string_view{"cbc"}, std::string_view{"ecb"}, std::string_view{"pcbc"},
    std::string_view{"cfb"}, std::string_view{"ofb"}, std::string_view{"ctr"},
    std::string_view{"random-delta"}};
inline constexpr std::array padding_names{
    std::string_view{"pkcs7"}, std::string_view{"x923"}, std::string_view{"iso10126"}};

Algorithm parse_algorithm(std::string_view value);
Mode parse_mode(std::string_view value);
Padding parse_padding(std::string_view value);
std::size_t key_size(Algorithm algorithm);
std::size_t block_size(Algorithm algorithm);

void transform_stream(std::istream& input, std::ostream& output, Algorithm algorithm,
                      std::span<const std::byte> key, std::span<const std::byte> iv,
                      Mode mode, Padding padding, bool encrypt,
                      std::optional<std::size_t> ciphertext_size = std::nullopt);
} // namespace course32
