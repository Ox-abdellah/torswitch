#!/bin/sh
set -eu
cd "$(dirname "$0")"

VERSION=2.2.2
ARCH=all
OUT="torswitch_${VERSION}_${ARCH}.deb"

# Refuse to package a source file that does not match the package version.
grep -q "^VERSION = \"${VERSION}\"$" torswitch.py

D=$(mktemp -d)
trap 'rm -rf "$D"' EXIT
chmod 755 "$D"

install -Dm755 torswitch.py "$D/usr/bin/torswitch"
mkdir "$D/DEBIAN"
cat > "$D/DEBIAN/control" <<E
Package: torswitch
Version: 2.2.2
Architecture: all
Maintainer: Ox-abdellah
Depends: python3, tor, iptables, iproute2, systemd, util-linux
Recommends: obfs4proxy, proxychains4
Description: Transparent Tor proxy toggle for Kali and Debian
E
cat > "$D/DEBIAN/prerm" <<'E'
#!/bin/sh
if [ "$1" = remove ]; then
  torswitch boot disable || true
  torswitch recover || true
  rm -f /etc/systemd/system/torswitch-watchdog.service /etc/systemd/system/torswitch-lock.service \
    /etc/systemd/system/torswitch-boot.service
  systemctl daemon-reload || true
fi
E
chmod 755 "$D/DEBIAN/prerm"

dpkg-deb --root-owner-group -Zgzip --build "$D" "$OUT"
echo "Built $OUT (Version $(dpkg-deb -f "$OUT" Version))"
