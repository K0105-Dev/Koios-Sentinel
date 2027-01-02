#!/bin/bash
set -euo pipefail
[[ $EUID != 0 && $(uname -m) == x86_64 && -w /dev/kvm ]]
here=$(cd "$(dirname "$0")" && pwd)
repo=$(realpath "$here/../..")
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cd "$work"
mkdir -p guest/{dev,proc,run,sys,tmp,etc/pam.d,etc/polkit-1/rules.d,var/lib/polkit-1,usr/share/polkit-1/{actions,rules.d},usr/lib,usr/bin,lib64}
ln -s usr/bin guest/bin
ln -s usr/lib guest/lib
cp -L /lib64/ld-linux-x86-64.so.2 guest/lib64/
lib=/usr/lib/x86_64-linux-gnu
bins=(/usr/sbin/unix_chkpwd /usr/bin/{busybox,pkcheck,pkttyagent,pkaction,dbus-daemon,python3} /usr/lib/polkit-1/{polkitd,polkit-agent-helper-1} "$lib"/security/pam_unix.so)
cp -L --parents "${bins[@]}" guest
ln -s busybox guest/usr/bin/sh
cp -a /usr/lib/python3.14 guest/usr/lib/
cp -a --parents /usr/lib/python3/dist-packages/gi "$lib"/girepository-1.0 guest
ldd "${bins[@]}" /usr/lib/python3.14/lib-dynload/*.so /usr/lib/python3/dist-packages/gi/_gi.cpython-314*.so "$lib"/libgio-2.0.so.0 |
    awk '$2=="=>" && $3 ~ /^\// {print $3}' | sort -u > libs
mapfile -t libs < libs
cp -L --parents "${libs[@]}" "$lib"/libnss_files.so.2 guest
cp "$repo"/packaging/linux/org.koios.sentinel.policy guest/usr/share/polkit-1/actions/
mkdir guest/koios_sentinel
cp "$repo"/src/koios_sentinel/*.py guest/koios_sentinel/
cp "$here"/guest.py guest/
install -m755 "$here"/init guest/init
touch guest/koios-disposable-guest
(cd guest && find . -print0 | cpio --null -o --quiet --owner=0:0 -H newc) > root.cpio
timeout 80 qemu-system-x86_64 -accel kvm -cpu host -smp 2 -m 1536 -nic none -nodefaults -no-reboot \
    -display none -serial stdio -kernel "/boot/vmlinuz-$(uname -r)" -initrd root.cpio \
    -append 'console=ttyS0 quiet panic=1' | tr -d '\r' | tee serial.log
grep -qx 'KOIOS_AUTH_OK' serial.log
