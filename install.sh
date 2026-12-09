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

apk update
apk add --allow-untrusted "./$package"
printf 'Zapret Select %s установлен. Откройте LuCI → Службы → Zapret Select.\n' "$version"
