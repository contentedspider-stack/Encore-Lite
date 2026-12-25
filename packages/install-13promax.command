#!/bin/bash
# Installs Encore Lite and what it needs on the iPhone 13 Pro Max (16.4.1), then restarts its home screen. You type the phone's password; it is not saved.
set -uo pipefail
U=YOUR-DEVICE-UDID; PORT=47833; OUT=$(cd "$(dirname "$0")" && pwd)/13pm-install.txt; T=
trap '[ -z "$T" ] || kill $T 2>/dev/null' EXIT
[ "$(ideviceinfo -u $U -k ProductType 2>/dev/null)" = iPhone14,3 ] && [ "$(ideviceinfo -u $U -k ProductVersion 2>/dev/null)" = 16.4.1 ] || { echo "Phone not found. Plug it in and unlock it."; exit 1; }
iproxy -u $U $PORT:22 >/dev/null 2>&1 & T=$!; sleep 1
O=(-p $PORT -i "$HOME/.ssh/f0rb1dd3n_ed25519" -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=10 -o ServerAliveInterval=10)
clear; echo "Type the 13 Pro Max password, then press Enter."; echo "Nothing shows while you type. If it is wrong, it asks again."; echo
ssh -t "${O[@]}" mobile@127.0.0.1 "/var/jb/usr/bin/sudo -k -p 'PASSWORD: ' /var/jb/bin/sh /var/mobile/Media/Downloads/EncoreSetup/setup.sh"; CODE=$?
ssh -n "${O[@]}" mobile@127.0.0.1 'cat /var/mobile/Media/Downloads/EncoreSetup/log.txt' > "$OUT" 2>&1
echo; if grep -q "RESULT: installed" "$OUT"; then echo "DONE. Go back to Claude."
elif grep -q "RESULT" "$OUT"; then echo "The install hit a problem. Go back to Claude."
else echo "The password was not accepted (code $CODE). Nothing was changed."; fi
