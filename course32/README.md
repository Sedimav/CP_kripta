# Курсовой проект по основам криптографии

Вариант 32 на оценку «хорошо». Консольное хранилище с клиентским шифрованием RC5 и Serpent. Клиент, сервер и шифры написаны на C++20.

## Сборка

Нужны CMake 3.20+, компилятор C++20, Boost 1.85+ с Boost.JSON, OpenSSL 3 и libcurl 7.66+. На macOS для установки недостающих библиотек через Homebrew можно использовать `brew install boost openssl@3`. libcurl входит в macOS SDK.

Выполните из каталога `course32`.

```sh
cmake -S . -B build-cpp -DCMAKE_BUILD_TYPE=Release
cmake --build build-cpp
```

`build-cpp` позволяет собрать C++-версию рядом с прежним каталогом сборки. Тесты запускаются командой `ctest --test-dir build-cpp --output-on-failure`. Для сквозного теста нужны локальный HTTP-порт, `sh`, `curl` и `xxd`. Тесты проверяют шесть контрольных векторов, все 42 сочетания шифра, режима и набивки, клиентское меню, изоляцию пользователей, сохранность данных, совместимость с прежними учётными записями и контейнерами, неверный ключ и изменение шифротекста.

## Запуск

В первом терминале, из каталога `course32`, запустите сервер.

```sh
./build-cpp/course32_server
```

Во втором терминале откройте меню клиента.

```sh
./build-cpp/course32_client
```

В меню доступны регистрация, вход, список файлов, загрузка, скачивание, удаление и создание ключа. При загрузке выбираются алгоритм, режим и набивка. При скачивании клиент читает параметры из контейнера, пользователь указывает файл ключа. После перезапуска сервера войдите заново. Текущий файловый каталог `server-data` сохраняет старые аккаунты и файлы.

## Демонстрация командами

```sh
./build-cpp/course32_client --help
./build-cpp/course32_client register demo32
./build-cpp/course32_client login demo32
./build-cpp/course32_client keygen rc5 rc5-demo.key
./build-cpp/course32_client keygen serpent serpent-demo.key
printf 'Проверка варианта 32\n' > original.txt
./build-cpp/course32_client upload original.txt demo-rc5.bin rc5 rc5-demo.key
./build-cpp/course32_client upload original.txt demo-serpent.bin serpent serpent-demo.key ctr x923
./build-cpp/course32_client list
./build-cpp/course32_client download /demo-rc5.bin restored-rc5.txt auto rc5-demo.key
./build-cpp/course32_client download /demo-serpent.bin restored-serpent.txt auto serpent-demo.key
cmp original.txt restored-rc5.txt
cmp original.txt restored-serpent.txt
./build-cpp/course32_client delete /demo-rc5.bin
./build-cpp/course32_client delete /demo-serpent.bin
```

`cmp` завершится без вывода при полном совпадении. Для повторного прогона выберите новые имена файлов и ключей. RC5 использует ключ 16 байт, в файловом профиле Serpent ключ имеет длину 32 байта. Ключ можно задать самостоятельно, записав в файл 32 или 64 шестнадцатеричные цифры.

## Режимы и формат контейнера

Режимы: `cbc`, `ecb`, `pcbc`, `cfb`, `ofb`, `ctr`, `random-delta`. Набивки: `pkcs7`, `x923` (ANSI X9.23), `iso10126`. По умолчанию используются CBC и PKCS#7. Остальные схемы доступны для учебного сравнения.

CBC с PKCS#7 использует контейнер C32F версии 1. В версии 2 после идентификатора алгоритма идут по байту режима и набивки, затем IV, шифротекст и HMAC-SHA-256. Порядок идентификаторов с нуля совпадает с порядком в списке выше. Клиент проверяет HMAC заголовка и шифротекста до расшифрования и читает обе версии.

## Настройки и протокол

| Переменная | Назначение | По умолчанию |
| --- | --- | --- |
| `COURSE32_PORT` | Локальный порт HTTP-сервера | `8080` |
| `COURSE32_DATA` | Серверный каталог учётных записей и контейнеров | `./server-data` |
| `COURSE32_URL` | Базовый адрес сервера для клиента | `http://127.0.0.1:8080` |
| `COURSE32_CONFIG` | Каталог локальных токенов | `~/.course32` |

Сервер принимает HTTP на `127.0.0.1` и обрабатывает запросы асинхронно через Boost.Asio и Boost.Beast. Клиент использует цикл libcurl multi и поддерживает HTTPS через внешний TLS-прокси. Сеансы хранятся в памяти сервера до восьми часов или до перезапуска. `logout` удаляет локальную копию токена.

| Метод и путь | Данные запроса | Успех |
| --- | --- | --- |
| `POST /api/register` | JSON с полями `login` и `password` | 201 |
| `POST /api/login` | JSON с полями `login` и `password` | 200, JSON с `token` |
| `GET /api/files` | Bearer-токен | 200, массив объектов `{path, size}` |
| `PUT /api/files/{name}` | Bearer-токен и двоичный контейнер | 201 |
| `GET /api/files/{name}` | Bearer-токен | 200, контейнер |
| `DELETE /api/files/{name}` | Bearer-токен | 204 |

Заголовок авторизации принимает значение `Bearer <token>`. Имена в URL кодируются по UTF-8. Поле `path` содержит путь от корня каталога данных пользователя, например `/demo-rc5.bin`. В `size` указан размер контейнера на сервере в байтах.

## Состав проекта

- `include/course32` и `src` — интерфейс шифров, RC5, Serpent, режимы, файловый контейнер, клиент и сервер.
- `tests` — контрольные векторы, тест контейнера и сквозной тест.
- `report` — исходный текст пояснительной записки.
