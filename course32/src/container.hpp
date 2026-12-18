#pragma once

#include "common.hpp"
#include "file_modes.hpp"

namespace course32 {
void encrypt_file(const fs::path& source, const fs::path& target, Algorithm algorithm,
                  std::span<const std::byte> key, Mode mode, Padding padding);
Algorithm container_algorithm(const fs::path& source);
void decrypt_file(const fs::path& source, const fs::path& target, Algorithm algorithm,
                  std::span<const std::byte> key);
} // namespace course32
