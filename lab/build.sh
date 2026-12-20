#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Nur aus dem Ubuntu-Quellpaket bauen. Kein sudo, kein make install.
set -euo pipefail
umask 077
lab=$(cd -- "$(dirname -- "$0")" && pwd)
out="$lab/../build/sms-test"
cache="${XDG_CACHE_HOME:-$HOME/.cache}/linux-ipsec-mfa"
mkdir -p "$out" "$cache"
work=$(mktemp -d "$cache/build.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
cd "$cache"

download() {
    local file=$1 hash=$2 url=$3
    if [[ ! -f $file ]]; then
        curl --fail --silent --show-error --proto '=https' --retry 2 -o "$work/$file" "$url"
        echo "$hash  $work/$file" | sha256sum --check
        mv "$work/$file" "$file"
    fi
    echo "$hash  $file" | sha256sum --check
}

version=5.9.13-2ubuntu4.24.04.5
repo=https://security.ubuntu.com/ubuntu/pool/main/s/strongswan
while read -r hash file; do
    download "$file" "$hash" "$repo/$file"
done <<'SUMS'
56e30effb578fd9426d8457e3b76c8c3728cd8a5589594b55649b2719308ba55  strongswan_5.9.13.orig.tar.bz2
496779cc9d04c9ba45c8c5f2bfc67abaac70ac1309e9257206a9903d145b9dfe  strongswan_5.9.13-2ubuntu4.24.04.5.debian.tar.xz
647257ed3397015e53c7a935fd187b8076db69497983a67ffd616f954cf2d0de  strongswan_5.9.13-2ubuntu4.24.04.5.dsc
SUMS

# Die SHA256-Werte stammen aus den signierten Paketlisten von Ubuntu Noble (amd64).
download slirp4netns.deb 3fc72a72a376a3ad3b439434bc87d89d245f9d54a1d540e8a06b74d4e2385e0a \
    https://archive.ubuntu.com/ubuntu/pool/universe/s/slirp4netns/slirp4netns_1.2.1-1build2_amd64.deb
download libslirp0.deb 4efa2d1c509de4d10fe965e86a3d864bf542996caf476d9111fd882c73857164 \
    https://archive.ubuntu.com/ubuntu/pool/main/libs/libslirp/libslirp0_4.7.0-1ubuntu3.1_amd64.deb
dpkg-deb -x slirp4netns.deb "$out/slirp"
dpkg-deb -x libslirp0.deb "$out/slirp"

dpkg-source --no-check -x "strongswan_$version.dsc" "$work/src"
cd "$work/src"
patch --batch --fuzz=0 -p1 < "$lab/strongswan.patch"
cp "$lab/sms_peer.h" src/libcharon/sa/ikev2/authenticators/
cp "$lab/sms_prompt.h" src/libcharon/plugins/eap_gtc/

export PYTHON=python3
export CFLAGS="-O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE -Wno-deprecated-declarations"
./configure --disable-defaults --enable-cmd --enable-ikev2 --enable-monolithic \
    --enable-static --disable-shared --enable-kernel-netlink --enable-socket-default \
    --enable-openssl --enable-sha1 --enable-md4 --enable-des --enable-random --enable-nonce \
    --enable-eap-identity --enable-eap-mschapv2 --enable-eap-gtc --enable-hmac --enable-sha2 \
    --enable-aes --enable-kdf
make -s LIBTOOLFLAGS=--silent -C src/libstrongswan -j8
make -s LIBTOOLFLAGS=--silent -C src/libcharon -j8

compile() {
    gcc -D_GNU_SOURCE= -std=gnu11 -Wall -Wextra -Werror -Wno-unused-parameter -Wno-pointer-sign \
        -O2 -fstack-protector-strong -fPIE -pie -Wl,-z,relro,-z,now -include config.h \
        -Isrc/libcharon -Isrc/libstrongswan "$lab/$1.c" -Wl,--whole-archive \
        src/libcharon/.libs/libcharon.a src/libstrongswan/.libs/libstrongswan.a \
        -Wl,--no-whole-archive -lcrypto -lm -pthread -ldl -o "$work/$1"
}

compile test_dialog
compile probe
for case_id in 0 1 2 3; do
    events=$(python3 -c 'print("0"*5+"9")' | "$work/test_dialog" "$case_id")
    if ((case_id < 2)); then [[ $events == PMPMPMFG ]]; else [[ $events == PMPMPMFGA ]]; fi
done
[[ $(printf 'abcdef\n' | "$work/test_dialog" 4) == PMPMPMFG ]]
[[ $("$work/test_dialog" 4 </dev/null) == PMPMPMFG ]]
/usr/bin/unshare -Urn "$work/test_dialog" 5
install -m 700 "$work/probe" "$out/probe.new"
mv -f "$out/probe.new" "$out/probe"
echo "Sechs lokale EAP-Tests erfolgreich. Testclient liegt in $out/probe"
