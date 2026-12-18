#include "common.hpp"
#include "container.hpp"
#include "http_client.hpp"

#include <boost/json.hpp>
#include <openssl/evp.h>

#include <algorithm>
#include <csignal>
#include <iostream>
#include <stdexcept>
#include <vector>

#include <sys/stat.h>
#include <termios.h>
#include <unistd.h>

namespace json = boost::json;
using namespace course32;

namespace {
using Arguments = std::vector<std::string>;

struct EndInput {};

class HiddenInput {
public:
    explicit HiddenInput(bool hide)
    {
        if (!hide || tcgetattr(STDIN_FILENO, &previous_) != 0) return;
        struct sigaction action{};
        action.sa_handler = +[](int) {};
        sigemptyset(&action.sa_mask);
        if (sigaction(SIGINT, &action, &previous_signal_) != 0) {
            throw std::runtime_error("Ошибка настройки ввода пароля");
        }
        installed_ = true;
        auto settings = previous_;
        settings.c_lflag &= ~ECHO;
        if (tcsetattr(STDIN_FILENO, TCSANOW, &settings) != 0) {
            sigaction(SIGINT, &previous_signal_, nullptr);
            throw std::runtime_error("Не удалось отключить отображение пароля");
        }
    }
    ~HiddenInput()
    {
        if (installed_) {
            tcsetattr(STDIN_FILENO, TCSANOW, &previous_);
            sigaction(SIGINT, &previous_signal_, nullptr);
        }
    }

private:
    termios previous_{};
    struct sigaction previous_signal_{};
    bool installed_ = false;
};

std::string prompt(std::string_view label, bool secret = false)
{
    std::cerr << label << ": " << std::flush;
    std::string result;
    {
        HiddenInput hide(secret);
        if (!std::getline(std::cin, result)) {
            if (secret) std::cerr << '\n';
            throw EndInput{};
        }
    }
    if (secret) std::cerr << '\n';
    return secret ? result : trim(result);
}

struct Command {
    std::string_view name, usage;
    std::size_t min, max;
};

constexpr Command commands[] = {
    {"register", "ЛОГИН", 1, 1},
    {"login", "ЛОГИН", 1, 1},
    {"logout", "", 0, 0},
    {"keygen", "АЛГОРИТМ ФАЙЛ_КЛЮЧА", 2, 2},
    {"upload", "ИСХОДНЫЙ_ФАЙЛ ИМЯ АЛГОРИТМ ФАЙЛ_КЛЮЧА [РЕЖИМ [НАБИВКА]]", 4, 6},
    {"list", "", 0, 0},
    {"download", "ИМЯ РЕЗУЛЬТАТ АЛГОРИТМ_ИЛИ_auto ФАЙЛ_КЛЮЧА", 4, 4},
    {"delete", "ИМЯ", 1, 1},
};

void help()
{
    std::cout << "Запуск без аргументов открывает меню. Доступны команды:\n";
    for (const auto& command : commands) {
        std::cout << "  course32_client " << command.name << ' ' << command.usage << '\n';
    }
    std::cout << "Режимы: cbc, ecb, pcbc, cfb, ofb, ctr, random-delta\n"
                 "Набивки: pkcs7, x923, iso10126\n";
}

std::string file_path(std::string_view name)
{
    if (name.starts_with('/')) name.remove_prefix(1);
    if (!valid_name(name)) throw std::runtime_error("Некорректное имя файла");
    return "/api/files/" + url_encode(name);
}

Bytes load_key(Algorithm algorithm, const fs::path& path)
{
    const auto value = trim(read_text(path, 1024));
    if (value.size() != 2 * key_size(algorithm)) {
        throw std::runtime_error("Некорректная длина ключа для выбранного алгоритма");
    }
    return from_hex(value);
}

std::string session_name(std::string_view origin)
{
    std::string base64(4 * ((origin.size() + 2) / 3) + 1, '\0');
    const int size = EVP_EncodeBlock(reinterpret_cast<unsigned char*>(base64.data()),
                                     reinterpret_cast<const unsigned char*>(origin.data()),
                                     static_cast<int>(origin.size()));
    base64.resize(size);
    std::replace(base64.begin(), base64.end(), '+', '-');
    std::replace(base64.begin(), base64.end(), '/', '_');
    while (base64.ends_with('=')) base64.pop_back();
    return "session-" + base64;
}

bool valid_token(std::string_view token)
{
    return token.size() == 64 && std::ranges::all_of(token, [](unsigned char ch) {
        return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f');
    });
}

void run(std::string_view command, const Arguments& args)
{
    const auto* spec = std::ranges::find(commands, command, &Command::name);
    if (spec == std::end(commands)) throw std::runtime_error("Неизвестная команда. Используйте --help");
    if (args.size() < spec->min || args.size() > spec->max) {
        throw std::runtime_error("Формат: " + std::string(spec->name) + " " + std::string(spec->usage));
    }

    if (command == "keygen") {
        const auto key = random_bytes(key_size(parse_algorithm(args[0])));
        const auto target = fs::absolute(args[1]);
        TempDirectory temporary(target.parent_path());
        const auto file = temporary.file("key");
        write_text(file, to_hex(key) + "\n");
        fs::create_hard_link(file, target);
        std::cout << "Ключ сохранён.\n";
        return;
    }

    const HttpClient http(environment("COURSE32_URL", "http://127.0.0.1:8080"));
    const fs::path config = environment("COURSE32_CONFIG", (fs::path(environment("HOME", ".")) / ".course32").string());
    const auto session = config / session_name(http.origin());
    if (command == "register" || command == "login") {
        if (!valid_login(args[0])) throw std::runtime_error("Логин: 3–48 латинских букв, цифр, _ или -");
        const auto password = prompt("Пароль", true);
        if (!valid_password(password)) throw std::runtime_error("Пароль: от 8 символов до 256 байт");
        const auto body = json::serialize(json::object{{"login", args[0]}, {"password", password}});
        const auto response = http.request("POST", "/api/" + std::string(command), {}, body);
        if (command == "login") {
            const auto data = json::parse(response).as_object();
            const auto& token = data.at("token").as_string();
            if (!valid_token(token)) throw std::runtime_error("Сервер вернул некорректный токен");
            fs::create_directories(config);
            TempDirectory temporary(config);
            const auto file = temporary.file("session");
            write_text(file, token);
            fs::rename(file, session);
            std::cout << "Вход выполнен.\n";
        } else {
            std::cout << "Пользователь зарегистрирован. Выполните вход.\n";
        }
        return;
    }
    if (command == "logout") {
        fs::remove(session);
        std::cout << "Локальный токен удалён.\n";
        return;
    }

    if (!fs::is_regular_file(session)) throw std::runtime_error("Сначала выполните вход");
    const auto token = read_text(session, 128);
    if (!valid_token(token)) throw std::runtime_error("Войдите заново");
    if (command == "list") {
        const auto rows = json::parse(http.request("GET", "/api/files", token)).as_array();
        std::cout << (rows.empty() ? "На сервере пока нет файлов.\n" : "Путь\tРазмер, байт\n");
        for (const auto& row : rows) {
            const auto& item = row.as_object();
            std::cout << std::string_view(item.at("path").as_string()) << '\t'
                      << json::serialize(item.at("size")) << '\n';
        }
    } else if (command == "delete") {
        http.request("DELETE", file_path(args[0]), token);
        std::cout << "Файл удалён.\n";
    } else if (command == "upload") {
        const auto route = file_path(args[1]);
        const auto algorithm = parse_algorithm(args[2]);
        const auto key = load_key(algorithm, args[3]);
        const auto mode = args.size() < 5 || args[4].empty() ? Mode::cbc : parse_mode(args[4]);
        const auto padding = args.size() < 6 || args[5].empty() ? Padding::pkcs7 : parse_padding(args[5]);
        if (!fs::is_regular_file(args[0])) throw std::runtime_error("Выберите обычный файл");
        TempDirectory temporary(fs::temp_directory_path());
        const auto encrypted = temporary.file("encrypted");
        encrypt_file(args[0], encrypted, algorithm, key, mode, padding);
        http.request("PUT", route, token, {}, encrypted);
        std::cout << "Зашифрованный файл отправлен.\n";
    } else if (command == "download") {
        const auto route = file_path(args[0]);
        const auto destination = fs::absolute(args[1]);
        if (fs::exists(fs::symlink_status(destination))) throw std::runtime_error("Файл уже существует");
        TempDirectory temporary(destination.parent_path());
        const auto encrypted = temporary.file("encrypted");
        const auto plain = temporary.file("plain");
        http.request("GET", route, token, {}, {}, encrypted);
        const auto algorithm = args[2] == "auto" ? container_algorithm(encrypted) : parse_algorithm(args[2]);
        decrypt_file(encrypted, plain, algorithm, load_key(algorithm, args[3]));
        fs::create_hard_link(plain, destination);
        std::cout << "Файл расшифрован и сохранён как " << destination.filename().string() << '\n';
    }
}

void menu()
{
    for (;;) {
        std::cout << "\nХранилище файлов\n1. Регистрация\n2. Вход\n3. Список файлов\n"
                     "4. Загрузить файл\n5. Скачать файл\n6. Удалить файл\n"
                     "7. Создать ключ\n8. Выйти из аккаунта\n0. Закрыть меню\n";
        const auto action = prompt("Действие");
        try {
            if (action == "0") return;
            if (action == "1") run("register", {prompt("Логин")});
            else if (action == "2") run("login", {prompt("Логин")});
            else if (action == "3") run("list", {});
            else if (action == "4") {
                run("upload", {prompt("Путь к исходному файлу"), prompt("Имя на сервере"),
                    prompt("Алгоритм (rc5 / serpent)"), prompt("Путь к ключу"),
                    prompt("Режим (cbc / ecb / pcbc / cfb / ofb / ctr / random-delta) [cbc]"),
                    prompt("Набивка (pkcs7 / x923 / iso10126) [pkcs7]")});
            } else if (action == "5") {
                run("download", {prompt("Имя на сервере"), prompt("Путь для сохранения"),
                        "auto", prompt("Путь к ключу")});
            } else if (action == "6") run("delete", {prompt("Имя на сервере")});
            else if (action == "7") run("keygen", {prompt("Алгоритм (rc5 / serpent)"), prompt("Путь к новому ключу")});
            else if (action == "8") run("logout", {});
            else std::cerr << "Введите номер действия из меню.\n";
        } catch (const std::exception& e) {
            std::cerr << "Ошибка. " << e.what() << '\n';
        }
    }
}
} // namespace

int main(int argc, char** argv)
{
    ::umask(0077);
    const std::string_view command = argc > 1 ? argv[1] : "menu";
    try {
        if (command == "menu") menu();
        else if (command == "--help" || command == "help") help();
        else run(command, Arguments(argv + 2, argv + argc));
    } catch (const EndInput&) {
        if (command != "menu") {
            std::cerr << "Ввод завершён.\n";
            return 1;
        }
    } catch (const std::exception& e) {
        std::cerr << "Ошибка. " << e.what() << '\n';
        return 1;
    }
}
