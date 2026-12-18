#include "http_client.hpp"
#include "common.hpp"

#include <boost/json.hpp>
#include <curl/curl.h>

#include <array>
#include <fstream>
#include <memory>
#include <stdexcept>

namespace course32 {
namespace {
struct CurlLibrary {
    CurlLibrary()
    {
        if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) {
            throw std::runtime_error("Не удалось инициализировать HTTP-клиент");
        }
    }
    ~CurlLibrary() { curl_global_cleanup(); }
};

struct Response {
    std::string text;
    std::ofstream output;
};

std::size_t receive(char* data, std::size_t size, std::size_t count, void* context) noexcept
{
    const auto length = size * count;
    auto& result = *static_cast<Response*>(context);
    try {
        if (result.output.is_open()) {
            return result.output.write(data, length) ? length : 0;
        }
        constexpr std::size_t response_limit = 16 * 1024 * 1024;
        if (length > response_limit - result.text.size()) return 0;
        result.text.append(data, length);
        return length;
    } catch (...) {
        return 0;
    }
}

std::size_t send(char* data, std::size_t size, std::size_t count, void* context) noexcept
{
    auto& input = *static_cast<std::ifstream*>(context);
    try {
        input.read(data, size * count);
        return input.bad() ? CURL_READFUNC_ABORT : static_cast<std::size_t>(input.gcount());
    } catch (...) {
        return CURL_READFUNC_ABORT;
    }
}

std::string url_part(CURLU* url, CURLUPart part, unsigned options = 0)
{
    char* value = nullptr;
    if (curl_url_get(url, part, &value, options) != CURLUE_OK) return {};
    std::unique_ptr<char, decltype(&curl_free)> item(value, curl_free);
    return item.get();
}

void ensure(CURLcode result)
{
    if (result != CURLE_OK) throw std::runtime_error(curl_easy_strerror(result));
}

CURLcode transfer(CURL* easy)
{
    std::unique_ptr<CURLM, decltype(&curl_multi_cleanup)> multi(curl_multi_init(), curl_multi_cleanup);
    if (!multi) throw std::runtime_error("Не удалось создать цикл HTTP-клиента");
    const auto check = [](CURLMcode result) {
        if (result != CURLM_OK) throw std::runtime_error(curl_multi_strerror(result));
    };
    check(curl_multi_add_handle(multi.get(), easy));
    struct Registration {
        CURLM* multi;
        CURL* easy;
        ~Registration() { curl_multi_remove_handle(multi, easy); }
    } registration{multi.get(), easy};
    int running = 0;
    do {
        check(curl_multi_perform(multi.get(), &running));
        if (running) check(curl_multi_poll(multi.get(), nullptr, 0, 1000, nullptr));
    } while (running);
    int left = 0;
    const auto* message = curl_multi_info_read(multi.get(), &left);
    if (!message || message->msg != CURLMSG_DONE) {
        throw std::runtime_error("HTTP-клиент не вернул результат");
    }
    return message->data.result;
}
} // namespace

HttpClient::HttpClient(std::string endpoint)
{
    static const CurlLibrary curl;
    std::unique_ptr<CURLU, decltype(&curl_url_cleanup)> url(curl_url(), curl_url_cleanup);
    if (!url || curl_url_set(url.get(), CURLUPART_URL, endpoint.c_str(), CURLU_DISALLOW_USER) != CURLUE_OK ||
        endpoint.find_first_of("?#") != std::string::npos || url_part(url.get(), CURLUPART_PATH) != "/") {
        throw std::runtime_error("Некорректный адрес сервера");
    }
    const auto scheme = url_part(url.get(), CURLUPART_SCHEME);
    const auto host = url_part(url.get(), CURLUPART_HOST);
    if (scheme != "https" && !(scheme == "http" && (host == "127.0.0.1" || host == "localhost" || host == "[::1]"))) {
        throw std::runtime_error("Используйте HTTPS или локальный HTTP");
    }
    origin_ = scheme + "://" + host;
    if (const auto port = url_part(url.get(), CURLUPART_PORT, CURLU_NO_DEFAULT_PORT); !port.empty()) {
        origin_ += ':' + port;
    }
}

std::string HttpClient::request(std::string_view verb, std::string_view path, std::string_view token,
                                std::string_view json, const fs::path& upload, const fs::path& download) const
{
    std::unique_ptr<CURL, decltype(&curl_easy_cleanup)> handle(curl_easy_init(), curl_easy_cleanup);
    if (!handle) throw std::runtime_error("Не удалось открыть HTTP-соединение");
    auto* curl = handle.get();
    const auto url = origin_ + std::string(path);
    const std::string method(verb);
    std::array<char, CURL_ERROR_SIZE> detail{};
    Response response;
    std::ifstream input;
    std::unique_ptr<curl_slist, decltype(&curl_slist_free_all)> headers(nullptr, curl_slist_free_all);
    const auto header = [&](const std::string& value) {
        auto* added = curl_slist_append(headers.get(), value.c_str());
        if (!added) throw std::bad_alloc();
        headers.release();
        headers.reset(added);
    };

    ensure(curl_easy_setopt(curl, CURLOPT_URL, url.c_str()));
    ensure(curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, method.c_str()));
    ensure(curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L));
    ensure(curl_easy_setopt(curl, CURLOPT_NOPROXY, "localhost,127.0.0.1,::1"));
    ensure(curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 10L));
    ensure(curl_easy_setopt(curl, CURLOPT_LOW_SPEED_LIMIT, 1L));
    ensure(curl_easy_setopt(curl, CURLOPT_LOW_SPEED_TIME, 45L));
    ensure(curl_easy_setopt(curl, CURLOPT_ERRORBUFFER, detail.data()));
    ensure(curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, receive));
    ensure(curl_easy_setopt(curl, CURLOPT_WRITEDATA, &response));

    if (!token.empty()) header("Authorization: Bearer " + std::string(token));
    if (!json.empty()) {
        header("Content-Type: application/json");
        ensure(curl_easy_setopt(curl, CURLOPT_POSTFIELDS, json.data()));
        ensure(curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE_LARGE, static_cast<curl_off_t>(json.size())));
    }
    if (!upload.empty()) {
        input.open(upload, std::ios::binary);
        if (!input) throw std::runtime_error("Не удалось открыть зашифрованный файл");
        header("Content-Type: application/octet-stream");
        header("Expect:");
        ensure(curl_easy_setopt(curl, CURLOPT_UPLOAD, 1L));
        ensure(curl_easy_setopt(curl, CURLOPT_INFILESIZE_LARGE, static_cast<curl_off_t>(fs::file_size(upload))));
        ensure(curl_easy_setopt(curl, CURLOPT_READFUNCTION, send));
        ensure(curl_easy_setopt(curl, CURLOPT_READDATA, &input));
    }
    if (!download.empty()) {
        response.output.open(download, std::ios::binary);
        if (!response.output) throw std::runtime_error("Не удалось создать временный файл");
    }
    ensure(curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers.get()));
    const auto result = transfer(curl);
    if (result != CURLE_OK) {
        throw std::runtime_error(detail[0] ? detail.data() : curl_easy_strerror(result));
    }
    if (response.output.is_open()) {
        response.output.close();
        if (!response.output) throw std::runtime_error("Ошибка записи ответа");
    }
    long status = 0;
    ensure(curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status));
    if (status < 200 || status >= 300) {
        if (!download.empty() && fs::file_size(download) <= 4096) response.text = read_text(download, 4096);
        boost::system::error_code error;
        const auto value = boost::json::parse(response.text, error);
        if (!error && value.is_object()) {
            const auto* message = value.as_object().if_contains("error");
            if (message && message->is_string()) throw std::runtime_error(std::string(message->as_string()));
        }
        throw std::runtime_error("Ошибка HTTP " + std::to_string(status));
    }
    return response.text;
}
} // namespace course32
