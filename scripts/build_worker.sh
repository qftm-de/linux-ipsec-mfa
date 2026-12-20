#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Baut den nativen XFRM-VPN-Worker aus dem signierten Ubuntu-Noble-Quellpaket strongSwan 5.9.13.
set -euo pipefail
umask 077
root=$(cd -- "$(dirname -- "$0")/.." && pwd)
lab="$root/lab"
native="$root/native"
out="${1:-$root/build/worker}"
cache="${XDG_CACHE_HOME:-$HOME/.cache}/linux-ipsec-mfa"
mkdir -p "$out" "$cache"
work=$(mktemp -d "$cache/worker.XXXXXXXX")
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
        -Isrc/libcharon -Isrc/libstrongswan "$native/$1.c" -Wl,--whole-archive \
        src/libcharon/.libs/libcharon.a src/libstrongswan/.libs/libstrongswan.a \
        -Wl,--no-whole-archive -lcrypto -lm -pthread -ldl -o "$work/$1"
}

compile test_worker
compile worker
"$work/test_worker"
install -m 755 "$work/worker" "$out/linux-ipsec-mfa-worker.new"
mv -f "$out/linux-ipsec-mfa-worker.new" "$out/linux-ipsec-mfa-worker"
echo "Worker-Tests erfolgreich. Binärdatei liegt in $out/linux-ipsec-mfa-worker"
