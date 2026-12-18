#include "file_modes.hpp"

#include <array>
#include <iostream>
#include <stdexcept>

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif

int main(int argc, char** argv)
{
#ifdef _WIN32
    _setmode(_fileno(stdin), _O_BINARY);
    _setmode(_fileno(stdout), _O_BINARY);
#endif
    std::ios::sync_with_stdio(false);
    std::cin.tie(nullptr);
    using namespace course32;
    try {
        if (argc != 3 && argc != 5) {
            throw std::runtime_error("usage: file_cipher encrypt|decrypt rc5|serpent [mode padding]");
        }
        const std::string_view operation = argv[1];
        if (operation != "encrypt" && operation != "decrypt") {
            throw std::runtime_error("invalid operation");
        }
        const auto algorithm = parse_algorithm(argv[2]);
        const auto mode = argc == 5 ? parse_mode(argv[3]) : Mode::cbc;
        const auto padding = argc == 5 ? parse_padding(argv[4]) : Padding::pkcs7;
        std::array<std::byte, 48> bytes{};
        const auto key = std::span(bytes).first(key_size(algorithm));
        const auto iv = std::span(bytes).subspan(key.size(), block_size(algorithm));
        if (!std::cin.read(reinterpret_cast<char*>(bytes.data()), key.size() + iv.size())) {
            throw std::runtime_error("truncated key or IV");
        }
        transform_stream(std::cin, std::cout, algorithm, key, iv, mode, padding, operation == "encrypt");
        if (!std::cout.flush()) throw std::runtime_error("cannot flush output");
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
