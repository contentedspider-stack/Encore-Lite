#!/bin/bash
# Puts the new Encore Lite (0.4.3+ios26.3) on the 13 Pro Max. You type the phone password once.
# It is not saved. This only upgrades the tweak (the other pieces are already installed).
set -uo pipefail
export PATH="/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:$PATH"
U=YOUR-DEVICE-UDID
DEB="$HOME/Projects/Encore-Lite-ios26/packages/dev.px86.encore-lite_0.4.3+ios26.3_iphoneos-arm64.deb"
KEY="$HOME/.ssh/f0rb1dd3n_ed25519"
PORT=47910; T=
trap '[ -z "$T" ] || kill $T 2>/dev/null' EXIT

[ -f "$DEB" ] || { echo "Can't find the package. Tell Claude."; exit 1; }
[ "$(ideviceinfo -u "$U" -k ProductType 2>/dev/null)" = iPhone14,3 ] || { echo "Phone not found. Plug it in, unlock it, and try again."; exit 1; }

iproxy -u "$U" $PORT:22 >/dev/null 2>&1 & T=$!; sleep 1
SSHO=(-i "$KEY" -o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=10)

echo "Copying the update to the phone..."
scp -P $PORT "${SSHO[@]}" "$DEB" mobile@127.0.0.1:/var/mobile/Media/Downloads/encorelite.deb || { echo "Couldn't copy it. Tell Claude."; exit 1; }

echo
echo "Now type the 13 Pro Max password and press Enter. Nothing shows while you type."
echo
ssh -t -p $PORT "${SSHO[@]}" mobile@127.0.0.1 \
  "/var/jb/usr/bin/sudo -k -p 'PASSWORD: ' /var/jb/bin/sh -c 'PATH=/var/jb/usr/bin:/var/jb/bin:/usr/bin:/bin:/usr/sbin:/sbin; dpkg -i /var/mobile/Media/Downloads/encorelite.deb && rm -f /var/mobile/Media/Downloads/encorelite.deb && echo INSTALLED && (sbreload || killall SpringBoard)'"
CODE=$?

echo
if [ $CODE -eq 0 ]; then
  echo "DONE. The update is on the phone and the home screen is restarting."
  echo "Open-source apps and your own apps that need iOS 26 will work now."
  echo "App Store apps (like Claude) still need the one-time key step first."
else
  echo "That didn't finish (the password may have been wrong). Nothing important was changed. Tell Claude."
fi
