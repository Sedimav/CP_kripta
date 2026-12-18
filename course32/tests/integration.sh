#!/bin/sh
set -eu

server=$1
client=$2
root=$(mktemp -d "${TMPDIR:-/tmp}/course32-integration.XXXXXX")
pid=
stop() {
    if [ -n "$pid" ]; then
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
        pid=
    fi
}
cleanup() {
    result=$?
    stop
    if [ "$result" -ne 0 ]; then
        cat "$root/server.log" "$root/last.log" 2>/dev/null || true
    fi
    rm -rf "$root"
}
trap cleanup EXIT
export COURSE32_DATA="$root/data"
export COURSE32_PORT=0
export COURSE32_CONFIG="$root/alice"
password='IntegrationPass42!'

start() {
    "$server" > "$root/server.log" 2>&1 &
    pid=$!
    attempts=0
    while ! grep -q 'http://127.0.0.1:' "$root/server.log"; do
        kill -0 "$pid"
        attempts=$((attempts + 1))
        [ "$attempts" -lt 100 ]
        sleep 0.1
    done
    COURSE32_URL=$(sed -n 's/^.*\(http:\/\/127\.0\.0\.1:[0-9][0-9]*\).*$/\1/p' "$root/server.log")
    export COURSE32_URL
}

fail() {
    if "$@" > "$root/last.log" 2>&1; then
        printf 'Expected failure from %s\n' "$*" >&2
        exit 1
    fi
}

start
[ "$(curl --noproxy '*' -s -o /dev/null -w '%{http_code}' "$COURSE32_URL/api/files")" = 401 ]
printf '%s\n' "$password" | "$client" register Alice
printf '%s\n' "$password" | fail "$client" register ALICE
printf '%s\n' 'IncorrectPass42!' | fail "$client" login Alice
printf '%s\n' "$password" | "$client" login Alice
printf '%s\n' "$password" | COURSE32_CONFIG="$root/bob" "$client" register bob
printf '%s\n' "$password" | COURSE32_CONFIG="$root/bob" "$client" login bob
grep -q '"salt":' "$COURSE32_DATA/accounts/alice"
grep -q '"hash":' "$COURSE32_DATA/accounts/alice"
if grep -q "$password" "$COURSE32_DATA/accounts/alice"; then exit 1; fi

dd if=/dev/urandom of="$root/plain" bs=1024 count=300 2>/dev/null
for algorithm in rc5 serpent; do
    "$client" keygen "$algorithm" "$root/$algorithm.key"
    "$client" upload "$root/plain" "Файл $algorithm.bin" "$algorithm" "$root/$algorithm.key" ctr x923
    "$client" download "/Файл $algorithm.bin" "$root/$algorithm.decoded" auto "$root/$algorithm.key"
    cmp "$root/plain" "$root/$algorithm.decoded"
done
"$client" list | grep -q '/Файл rc5.bin'
COURSE32_CONFIG="$root/bob" "$client" list | grep -q 'На сервере пока нет файлов'
fail env COURSE32_CONFIG="$root/bob" "$client" download '/Файл rc5.bin' "$root/foreign" auto "$root/rc5.key"
fail env COURSE32_CONFIG="$root/bob" "$client" delete '/Файл rc5.bin'
fail "$client" upload "$root/plain" 'Файл rc5.bin' rc5 "$root/rc5.key"
fail "$client" download 'Файл rc5.bin' "$root/rc5.decoded" auto "$root/rc5.key"
"$client" keygen rc5 "$root/wrong.key"
fail "$client" download 'Файл rc5.bin' "$root/invalid" auto "$root/wrong.key"
test ! -e "$root/invalid"
printf '\377' | dd of="$COURSE32_DATA/files/alice/Файл rc5.bin" bs=1 seek=6 conv=notrunc 2>/dev/null
fail "$client" download 'Файл rc5.bin' "$root/invalid" auto "$root/rc5.key"
test ! -e "$root/invalid"
"$client" delete 'Файл rc5.bin'
[ -z "$(ls -A "$COURSE32_DATA/uploads")" ]

printf '%s\n' 4 "$root/plain" menu.bin serpent "$root/serpent.key" ofb iso10126 \
    5 /menu.bin "$root/menu.decoded" "$root/serpent.key" 0 | "$client"
cmp "$root/plain" "$root/menu.decoded"

# Fixtures generated with the former implementation.
mkdir -p "$COURSE32_DATA/files/legacy"
printf '%s' '{"salt":"00112233445566778899aabbccddeeff","hash":"2b85f1698dc51b7a56de51e5a76f2a00dfbe114726e6542f9b9de11a94c5321e4c6237b45ef7bffac59184172be18789f8e7994f0f2b9595400cb6592e8a7916"}' > "$COURSE32_DATA/accounts/legacy"
printf 'Проверка совместимости\000\001\177\377\n' > "$root/legacy.plain"
printf '%s' '433332460101877ac717be01651e311f7beb91620cb4f89a4be51154e2b8bd3bb8f0bb2ef78ddb72e2bb20c03e7963df1fe6a5dfc5fab25890944ba6fb5c271bd14782faa380a91bcabcb57e1f554ae16a3077877f3f1cbe222cdec705024bafb56ddd4bee72' |
    xxd -r -p > "$COURSE32_DATA/files/legacy/rc5.bin"
printf '%s' '43333246020205011169551f8c3926754b4bd024ce977cd864b404777513f737ffac7b2772a6dd7cc3b99bd4837d5f3b9e631ed7878f70da27ab6e709e13bfc7ba039ec02c9eac00f8cdc04972bd579fbd24ffcb04c7086c150c96395d02f6a99a46353057a583794ca8c0a60965de541da9911de450ded3' |
    xxd -r -p > "$COURSE32_DATA/files/legacy/serpent.bin"
stop
start
printf '%s\n' 'LegacyPass42!' | "$client" login legacy
printf '%032d\n' 0 | tr 0 3 > "$root/legacy-rc5.key"
printf '%064d\n' 0 | tr 0 3 > "$root/legacy-serpent.key"
for algorithm in rc5 serpent; do
    "$client" download "$algorithm.bin" "$root/$algorithm.old" auto "$root/legacy-$algorithm.key"
    cmp "$root/legacy.plain" "$root/$algorithm.old"
done
printf '%s\n' "$password" | "$client" login Alice
"$client" list | grep -q /menu.bin
"$client" logout
fail "$client" list
