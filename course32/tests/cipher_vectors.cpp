#include "course32/rc5.hpp"
#include "course32/serpent.hpp"

#include <cstddef>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace {

std::vector<std::byte> from_hex(std::string_view hex)
{
    std::vector<std::byte> result;
    result.reserve(hex.size() / 2);
    for (std::size_t i = 0; i < hex.size(); i += 2) {
        result.push_back(static_cast<std::byte>(
            std::stoul(std::string(hex.substr(i, 2)), nullptr, 16)));
    }
    return result;
}

template <class Cipher>
void check_vector(std::string_view name, std::string_view key_hex,
                  std::string_view plain_hex, std::string_view cipher_hex)
{
    const Cipher cipher(from_hex(key_hex));
    const auto plaintext = from_hex(plain_hex);
    const auto ciphertext = from_hex(cipher_hex);
    std::vector<std::byte> result(cipher.block_size());

    cipher.encrypt(plaintext, result);
    if (result != ciphertext) {
        throw std::runtime_error(std::string(name) + " encryption mismatch");
    }

    cipher.decrypt(ciphertext, result);
    if (result != plaintext) {
        throw std::runtime_error(std::string(name) + " decryption mismatch");
    }

    cipher.encrypt(result, result);
    if (result != ciphertext) {
        throw std::runtime_error(std::string(name) + " in-place encryption mismatch");
    }
    cipher.decrypt(result, result);
    if (result != plaintext) {
        throw std::runtime_error(std::string(name) + " in-place decryption mismatch");
    }
}

} // namespace

int main()
{
    using course32::Rc5;
    using course32::Serpent;
    try {
        check_vector<Rc5>("RC5 zero key",
            "00000000000000000000000000000000", "0000000000000000", "21A5DBEE154B8F6D");
        check_vector<Rc5>("RC5 nonzero key and block",
            "915F4619BE41B2516355A50110A9CE91", "21A5DBEE154B8F6D", "F7C013AC5B2B8952");
        check_vector<Serpent>("Serpent-128 zero key",
            std::string(32, '0'), std::string(32, '0'), "3620B17AE6A993D09618B8768266BAE9");
        check_vector<Serpent>("Serpent-128 nonzero key",
            "80000000000000000000000000000000", std::string(32, '0'), "264E5481EFF42A4606ABDA06C0BFDA3D");
        check_vector<Serpent>("Serpent-192 zero key",
            std::string(48, '0'), std::string(32, '0'), "A583EF976A292B406BBD5DC8256B0442");
        check_vector<Serpent>("Serpent-256 zero key",
            std::string(64, '0'), std::string(32, '0'), "49672BA898D98DF95019180445491089");
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
