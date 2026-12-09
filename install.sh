#!/bin/sh
set -eu

fail() {
    printf '%s\n' "$*" >&2
    exit 1
}

[ "$(id -u)" = 0 ] || fail 'Запустите установщик от root.'
[ -r /etc/openwrt_release ] || fail 'Требуется OpenWrt 25.12.x.'
. /etc/openwrt_release
case "${DISTRIB_RELEASE:-}" in
    25.12|25.12.[0-9]*) ;;
    *) fail 'Требуется OpenWrt 25.12.x.' ;;
esac
command -v apk >/dev/null 2>&1 || fail 'Менеджер пакетов apk не найден.'

download() {
    if command -v curl >/dev/null 2>&1; then
        curl -q --fail --silent --show-error --location \
            --proto '=https' --proto-redir '=https' \
            --connect-timeout 15 --max-time 120 --output "$2" "$1"
    else
        wget -q -O "$2" "$1"
    fi
}

releases=https://github.com/future-username/zapret-select-openwrt/releases
tmp="$(mktemp -d /tmp/zapret-select-install.XXXXXX)"
trap 'rm -rf "$tmp"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
cd "$tmp"

download "$releases/latest/download/SHA256SUMS" SHA256SUMS ||
    fail 'Не удалось скачать SHA256SUMS с GitHub.'

entry="$(awk '
    NF == 2 && length($1) == 64 && $1 ~ /^[0-9a-f]+$/ &&
    $2 ~ /^luci-app-zapret-select-[0-9]+\.[0-9]+\.[0-9]+-r[0-9]+\.apk$/ {
        print $1, $2
        count++
    }
    END { if (count != 1) exit 1 }
' SHA256SUMS)" || fail 'В релизе должен быть один APK Zapret Select с контрольной суммой.'
hash="${entry%% *}"
package="${entry#* }"
version="${package#luci-app-zapret-select-}"
version="${version%.apk}"

download "$releases/download/v$version/$package" "$package" ||
    fail 'Не удалось скачать APK с GitHub.'
printf '%s  %s\n' "$hash" "$package" | sha256sum -c - ||
    fail 'SHA-256 пакета не совпадает. Установка прервана.'

has_lua() {
    local lib
    for lib in zapret-lib.lua zapret-antidpi.lua zapret-auto.lua; do
        [ -f "$1/$lib" ] || [ -f "$1/$lib.gz" ] || return 1
    done
}

pick_engine() {
    local pair bin libs
    bin="$(uci -q get zapret_select.main.engine || true)"
    libs="$(uci -q get zapret_select.main.lua_dir || true)"
    for pair in "$bin:$libs" \
        /usr/bin/nfqws2:/etc/nfqws2/lua \
        /usr/bin/nfqws2:/usr/share/zapret2/lua \
        /usr/libexec/zaprett/nfqws2:/usr/share/zaprett/lua \
        /usr/libexec/zapret2/nfqws2:/usr/share/zapret2/lua \
        /opt/usr/bin/nfqws2:/opt/etc/nfqws2/lua \
        /opt/zapret2/nfq2/nfqws2:/opt/zapret2/lua \
        /opt/zapret2/nfqws2:/opt/zapret2/lua \
        /opt/zapret/nfq2/nfqws2:/opt/zapret/lua; do
        bin="${pair%%:*}"
        libs="${pair#*:}"
        if [ -f "$bin" ] && [ -x "$bin" ] && [ -n "$libs" ] && has_lua "$libs"; then
            engine_bin="$bin"
            engine_lua="$libs"
            return 0
        fi
    done
    return 1
}

install_engine() {
    local version=v1.0.8 sha=b3bda750758816f3d31147cdda3226321e5caf8d8ec7e23ae06c5ea96db4e43b
    local target archive prefix arch member lib dest
    target="/opt/zapret-select-engine/$version"
    engine_bin="$target/nfqws2"
    engine_lua="$target/lua"
    if [ -x "$engine_bin" ] && has_lua "$engine_lua"; then return 0; fi

    case "${DISTRIB_ARCH:-}" in
        aarch64_*) arch=arm64 ;;
        arm_*) arch=arm ;;
        mipsel_*) arch=mipsel ;;
        mips_*) arch=mips ;;
        mips64_*) arch=mips64 ;;
        x86_64) arch=x86_64 ;;
        i386_*) arch=x86 ;;
        powerpc_*) arch=ppc ;;
        riscv64_*) arch=riscv64 ;;
        *) fail "В архиве zapret2 нет проверенной сборки для ${DISTRIB_ARCH:-неизвестной архитектуры}." ;;
    esac

    prefix="zapret2-$version"
    archive="$prefix-openwrt-embedded.tar.gz"
    download "https://github.com/bol-van/zapret2/releases/download/$version/$archive" "$archive" ||
        fail 'Не удалось скачать движок zapret2.'
    printf '%s  %s\n' "$sha" "$archive" | sha256sum -c - ||
        fail 'SHA-256 архива движка zapret2 не совпадает.'

    mkdir -p "${target%/*}"
    stage="$(mktemp -d "${target%/*}/.install.XXXXXX")"
    chmod 755 "$stage"
    mkdir "$stage/lua"
    chmod 755 "$stage/lua"
    member="$prefix/binaries/linux-$arch/nfqws2"
    tar -xOzf "$archive" "$member" > "$stage/nfqws2" || fail "В архиве отсутствует $member."
    chmod 755 "$stage/nfqws2"
    for lib in zapret-lib.lua.gz zapret-antidpi.lua.gz zapret-auto.lua.gz; do
        dest="$stage/lua/$lib"
        tar -xOzf "$archive" "$prefix/lua/$lib" > "$dest" || fail "В архиве отсутствует $lib."
        chmod 644 "$dest"
    done
    "$stage/nfqws2" --version || fail 'Движок не запускается на этой архитектуре.'
    [ ! -e "$target" ] || fail "Каталог $target уже существует и содержит неполный комплект."
    mv "$stage" "$target"
    stage=
}

trap 'rm -rf "$tmp"; if [ -n "${stage:-}" ]; then rm -rf "$stage"; fi' EXIT
pick_engine || install_engine
apk update
apk add --allow-untrusted "./$package"
uci set "zapret_select.main.engine=$engine_bin"
uci set "zapret_select.main.lua_dir=$engine_lua"
uci commit zapret_select
if [ "$(uci -q get zapret_select.main.enabled || true)" = 1 ]; then
    /etc/init.d/zapret-select reload
fi
printf 'Zapret Select %s установлен. Откройте LuCI → Службы → Zapret Select.\n' "$version"
