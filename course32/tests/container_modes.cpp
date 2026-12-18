#include "container.hpp"

#include <array>
#include <filesystem>
#include <fstream>
#include <iostream>

using namespace course32;

int main()
{
    try {
        TempDirectory temporary(fs::temp_directory_path());
        const auto plain = temporary.file("plain");
        const auto encrypted = temporary.file("encrypted");
        const auto decoded = temporary.file("decoded");
        for (const auto algorithm : {Algorithm::rc5, Algorithm::serpent}) {
            const auto key = random_bytes(key_size(algorithm));
            const auto block = block_size(algorithm);
            for (std::size_t mode_id = 0; mode_id < mode_names.size(); ++mode_id) {
                for (std::size_t padding_id = 0; padding_id < padding_names.size(); ++padding_id) {
                    for (const auto size : std::array<std::size_t, 4>{0, 1, block, block * 3 + 5}) {
                        const auto random = random_bytes(size);
                        const std::string source(reinterpret_cast<const char*>(random.data()), random.size());
                        write_text(plain, source);
                        encrypt_file(plain, encrypted, algorithm, key, static_cast<Mode>(mode_id),
                                     static_cast<Padding>(padding_id));
                        if (container_algorithm(encrypted) != algorithm) return 1;
                        decrypt_file(encrypted, decoded, algorithm, key);
                        if (read_text(decoded, 100) != source) {
                            std::cerr << "Несовпадение: " << mode_names[mode_id] << '/'
                                      << padding_names[padding_id] << '/' << size << '\n';
                            return 1;
                        }
                    }
                }
            }

            encrypt_file(plain, encrypted, algorithm, key, Mode::cfb, Padding::x923);
            auto text = read_text(encrypted, 1024);
            text[6] = static_cast<char>(Mode::ofb);
            write_text(encrypted, text);
            fs::remove(decoded);
            bool rejected = false;
            try {
                decrypt_file(encrypted, decoded, algorithm, key);
            } catch (const std::runtime_error&) {
                rejected = true;
            }
            if (!rejected || fs::exists(decoded)) return 1;
        }
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
