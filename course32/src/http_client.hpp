#pragma once

#include <filesystem>
#include <string>
#include <string_view>

namespace course32 {
class HttpClient {
public:
    explicit HttpClient(std::string endpoint);
    const std::string& origin() const { return origin_; }
    std::string request(std::string_view verb, std::string_view path, std::string_view token = {},
                        std::string_view json = {}, const std::filesystem::path& upload = {},
                        const std::filesystem::path& download = {}) const;

private:
    std::string origin_;
};
} // namespace course32
