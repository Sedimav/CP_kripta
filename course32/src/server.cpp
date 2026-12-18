#include "common.hpp"

#include <boost/asio.hpp>
#include <boost/beast.hpp>
#include <boost/json.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <charconv>
#include <chrono>
#include <fstream>
#include <iostream>
#include <limits>
#include <mutex>
#include <thread>
#include <unordered_map>

#include <sys/stat.h>

namespace net = boost::asio;
namespace beast = boost::beast;
namespace http = beast::http;
namespace json = boost::json;
using tcp = net::ip::tcp;
using namespace course32;
using namespace std::chrono_literals;

namespace {
using Parser = http::request_parser<http::buffer_body>;
using Clock = std::chrono::steady_clock;

struct HttpError : std::runtime_error {
    http::status status;
    HttpError(http::status code, const char* text) : std::runtime_error(text), status(code) {}
};

struct Session {
    std::string login;
    Clock::time_point expires;
};

struct Storage {
    explicit Storage(const fs::path& root)
        : accounts(root / "accounts"), scratch(root / "uploads"), files(root / "files")
    {
        fs::create_directories(accounts);
        fs::create_directories(scratch);
        fs::create_directories(files);
    }

    std::string login(std::string name, std::string_view password, bool create)
    {
        std::ranges::transform(name, name.begin(), [](unsigned char ch) {
            return static_cast<char>(std::tolower(ch));
        });
        const auto account = accounts / name;
        if (create) {
            const auto salt = random_bytes(16);
            const auto hash = password_hash(password, salt);
            TempDirectory temp(scratch);
            const auto record = temp.file("account");
            write_text(record, json::serialize(json::object{{"salt", to_hex(salt)}, {"hash", to_hex(hash)}}));
            std::error_code ec;
            fs::create_hard_link(record, account, ec);
            if (ec == std::errc::file_exists) throw HttpError(http::status::conflict, "Логин уже занят");
            if (ec) throw std::system_error(ec);
            return {};
        }

        const bool exists = fs::is_regular_file(fs::symlink_status(account));
        auto salt = dummy_salt;
        auto expected = dummy_hash;
        if (exists) {
            auto record = json::parse(read_text(account, 4096)).as_object();
            salt = from_hex(record.at("salt").as_string());
            expected = from_hex(record.at("hash").as_string());
        }
        const bool valid = constant_equal(expected, password_hash(password, salt));
        if (!exists || !valid) {
            throw HttpError(http::status::unauthorized, "Неверный логин или пароль");
        }

        const auto token = to_hex(random_bytes(32));
        const auto now = Clock::now();
        const std::lock_guard lock(mutex);
        std::erase_if(tokens, [now](const auto& entry) { return entry.second.expires <= now; });
        tokens.emplace(token, Session{std::move(name), now + 8h});
        return token;
    }

    std::string authenticate(std::string_view header)
    {
        if (header.starts_with("Bearer ") && header.size() == 71) {
            const std::lock_guard lock(mutex);
            const auto it = tokens.find(std::string(header.substr(7)));
            if (it != tokens.end()) {
                if (it->second.expires > Clock::now()) return it->second.login;
                tokens.erase(it);
            }
        }
        throw HttpError(http::status::unauthorized, "Войдите в систему");
    }

    fs::path accounts, scratch, files;
    const Bytes dummy_salt = random_bytes(16);
    const Bytes dummy_hash = random_bytes(64);
    std::mutex mutex;
    std::unordered_map<std::string, Session> tokens;
    std::atomic_uint connections = 0;
};

net::awaitable<void> read_body(beast::tcp_stream& stream, beast::flat_buffer& buffer, Parser& parser,
                               std::ostream& out, std::size_t limit)
{
    std::array<char, 65536> block{};
    std::size_t total = 0;
    while (!parser.is_done()) {
        auto& body = parser.get().body();
        body.data = block.data();
        body.size = block.size();
        boost::system::error_code error;
        stream.expires_after(30s);
        co_await http::async_read_some(stream, buffer, parser, net::redirect_error(net::use_awaitable, error));
        if (error && error != http::error::need_buffer) throw boost::system::system_error(error);
        const auto count = block.size() - body.size;
        if (count > limit - total) throw HttpError(http::status::payload_too_large, "Слишком большой запрос");
        total += count;
        if (!out.write(block.data(), count)) throw std::runtime_error("Не удалось записать запрос");
    }
}

net::awaitable<void> send_json(beast::tcp_stream& stream, http::status status,
                               json::value value, bool& started)
{
    http::response<http::string_body> result{status, 11};
    result.keep_alive(false);
    result.set(http::field::content_type, "application/json; charset=utf-8");
    if (status != http::status::no_content) result.body() = json::serialize(value);
    result.prepare_payload();
    stream.expires_after(30s);
    started = true;
    co_await http::async_write(stream, result, net::use_awaitable);
}

std::pair<std::string, std::string> credentials(std::string_view text)
{
    boost::system::error_code error;
    const auto value = json::parse(text, error);
    const auto* object = value.if_object();
    if (!error && object) {
        const auto* login = object->if_contains("login");
        const auto* password = object->if_contains("password");
        if (login && password && login->is_string() && password->is_string() &&
            valid_login(login->as_string()) && valid_password(password->as_string())) {
            return {std::string(login->as_string()), std::string(password->as_string())};
        }
    }
    throw HttpError(http::status::bad_request, "Некорректный логин или пароль");
}

net::awaitable<void> route(beast::tcp_stream& stream, beast::flat_buffer& buffer, Parser& parser,
                            Storage& storage, bool& started)
{
    const auto& request = parser.get();
    const auto target = request.target();
    const auto path = target.substr(0, target.find('?'));
    constexpr std::string_view prefix = "/api/files/";
    const auto method = request.method();
    if (method == http::verb::post && (path == "/api/register" || path == "/api/login")) {
        std::ostringstream body;
        co_await read_body(stream, buffer, parser, body, 4096);
        const auto [login, password] = credentials(body.str());
        if (path == "/api/register") {
            storage.login(login, password, true);
            co_await send_json(stream, http::status::created, json::object{}, started);
        } else {
            auto token = storage.login(login, password, false);
            co_await send_json(stream, http::status::ok, json::object{{"token", token}}, started);
        }
        co_return;
    }

    if (path != "/api/files" && !path.starts_with(prefix)) {
        throw HttpError(http::status::not_found, "Маршрут не найден");
    }

    const auto directory = storage.files / storage.authenticate(request[http::field::authorization]);
    if (path == "/api/files" && method == http::verb::get) {
        fs::create_directories(directory);
        json::array files;
        for (const auto& entry : fs::directory_iterator(directory)) {
            std::error_code error;
            if (!fs::is_regular_file(entry.symlink_status(error))) continue;
            const auto size = entry.file_size(error);
            if (!error) files.emplace_back(json::object{{"path", "/" + entry.path().filename().string()}, {"size", size}});
        }
        co_await send_json(stream, http::status::ok, std::move(files), started);
        co_return;
    }

    std::string name;
    if (path.starts_with(prefix)) {
        try {
            name = url_decode(path.substr(prefix.size()));
        } catch (const std::invalid_argument&) {
            throw HttpError(http::status::bad_request, "Некорректное имя файла");
        }
    }
    if (!valid_name(name)) throw HttpError(http::status::bad_request, "Некорректное имя файла");
    const auto file = directory / name;
    switch (method) {
    case http::verb::put: {
        fs::create_directories(directory);
        if (fs::exists(fs::symlink_status(file))) {
            throw HttpError(http::status::conflict, "Файл с таким именем уже существует");
        }
        if (request[http::field::expect] == "100-continue") {
            http::response<http::empty_body> admitted{http::status::continue_, 11};
            co_await http::async_write(stream, admitted, net::use_awaitable);
        }
        TempDirectory temporary(storage.scratch);
        const auto staged = temporary.file("body");
        std::ofstream out(staged, std::ios::binary);
        if (!out) throw std::runtime_error("Не удалось открыть временный файл");
        co_await read_body(stream, buffer, parser, out, std::numeric_limits<std::size_t>::max());
        out.close();
        if (!out) throw std::runtime_error("Не удалось сохранить файл");
        std::error_code error;
        fs::create_hard_link(staged, file, error);
        if (error == std::errc::file_exists) throw HttpError(http::status::conflict, "Файл с таким именем уже существует");
        if (error) throw std::system_error(error);
        co_await send_json(stream, http::status::created, json::object{}, started);
        co_return;
    }
    case http::verb::get: {
        if (!fs::is_regular_file(fs::symlink_status(file))) {
            throw HttpError(http::status::not_found, "Файл не найден");
        }
        http::response<http::file_body> result{http::status::ok, 11};
        boost::system::error_code error;
        result.body().open(file.c_str(), beast::file_mode::scan, error);
        if (error == boost::system::errc::no_such_file_or_directory) {
            throw HttpError(http::status::not_found, "Файл не найден");
        }
        if (error) throw boost::system::system_error(error);
        result.set(http::field::content_type, "application/octet-stream");
        result.keep_alive(false);
        result.prepare_payload();
        started = true;
        stream.expires_after(5min);
        co_await http::async_write(stream, result, net::use_awaitable);
        co_return;
    }
    case http::verb::delete_:
        if (!fs::is_regular_file(fs::symlink_status(file)) || !fs::remove(file)) {
            throw HttpError(http::status::not_found, "Файл не найден");
        }
        co_await send_json(stream, http::status::no_content, nullptr, started);
        co_return;
    default:
        throw HttpError(http::status::method_not_allowed, "Метод не поддерживается");
    }
}

net::awaitable<void> connection(beast::tcp_stream stream, Storage& storage)
{
    struct Counter {
        std::atomic_uint& active;
        ~Counter() { --active; }
    } guard{storage.connections};

    Parser parser;
    parser.body_limit(std::numeric_limits<std::uint64_t>::max());
    parser.header_limit(8192);
    beast::flat_buffer buffer;
    boost::system::error_code error;

    stream.expires_after(15s);
    co_await http::async_read_header(stream, buffer, parser, net::redirect_error(net::use_awaitable, error));
    if (error) co_return;

    bool started = false;
    auto status = http::status::internal_server_error;
    std::string message;
    try {
        co_await route(stream, buffer, parser, storage, started);
    } catch (const HttpError& e) {
        status = e.status;
        message = e.what();
    } catch (const std::exception& e) {
        std::cerr << "Ошибка запроса: " << e.what() << '\n';
        message = "Внутренняя ошибка сервера";
    }

    if (!started && !message.empty()) {
        co_await send_json(stream, status, json::object{{"error", message}}, started);
    }
    stream.socket().shutdown(tcp::socket::shutdown_send, error);
}

net::awaitable<void> serve(tcp::acceptor& acceptor, Storage& storage)
{
    for (;;) {
        auto socket = co_await acceptor.async_accept(net::use_awaitable);
        if (storage.connections.fetch_add(1) >= 128) {
            --storage.connections;
            continue;
        }
        net::co_spawn(acceptor.get_executor(), connection(beast::tcp_stream(std::move(socket)), storage), net::detached);
    }
}
} // namespace

int main()
{
    ::umask(0077);
    try {
        const auto port_text = environment("COURSE32_PORT", "8080");
        unsigned port = 0;
        const auto parsed = std::from_chars(port_text.data(), port_text.data() + port_text.size(), port);
        if (parsed.ec != std::errc{} || parsed.ptr != port_text.data() + port_text.size() || port > 65535) {
            throw std::runtime_error("COURSE32_PORT должен быть числом от 0 до 65535");
        }
        Storage storage(environment("COURSE32_DATA", "server-data"));
        net::io_context io;
        tcp::acceptor acceptor(io, {net::ip::make_address_v4("127.0.0.1"), static_cast<unsigned short>(port)});
        net::signal_set signals(io, SIGINT, SIGTERM);
        signals.async_wait([&io](auto, int) { io.stop(); });
        int result = 0;
        net::co_spawn(io, serve(acceptor, storage), [&](std::exception_ptr failure) {
            if (failure) {
                try { std::rethrow_exception(failure); }
                catch (const std::exception& e) { std::cerr << e.what() << '\n'; }
                result = 1;
            }
            io.stop();
        });
        std::cout << "Сервер запущен на http://127.0.0.1:" << acceptor.local_endpoint().port() << std::endl;
        {
            std::vector<std::jthread> workers;
            for (int i = 0; i < 3; ++i) workers.emplace_back([&io] { io.run(); });
            io.run();
        }
        return result;
    } catch (const std::exception& e) {
        std::cerr << "Ошибка запуска сервера. " << e.what() << '\n';
        return 1;
    }
}
