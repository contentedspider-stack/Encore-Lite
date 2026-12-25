#!/bin/bash
# One-shot setup for App Store apps on the iPhone 13 Pro Max.
# You type the phone password ONCE. The script then, over a temporary root SSH login:
#   1. gets your account key (no Apple password),
#   2. installs the Encore Lite update,
#   3. caches the key on the phone,
#   4. adapts your installed App Store app(s),
#   5. removes the temporary root SSH access and resprings.
# Reinstall your App Store app (e.g. Claude) from the App Store BEFORE running this.
# It writes nothing permanent to security settings beyond the key cache; the root key it adds is removed at the end.
set -uo pipefail
export PATH="/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:$PATH"

U=YOUR-DEVICE-UDID
REPO="$HOME/Projects/Encore-Lite-ios26"
DEB="$REPO/packages/dev.px86.encore-lite_0.4.3+ios26.3_iphoneos-arm64.deb"
BUNDLE="$REPO/third_party/ipadecrypt-credmint-bundle"
KEY="$HOME/.ssh/f0rb1dd3n_ed25519"
PUBFILE="$KEY.pub"
VENV="$HOME/.encore-fpvenv"
MP=47911                                  # our tunnel (mobile + root share port 22)
CREDDIR="$(mktemp -d)/cred"               # must not exist yet (retrieve.py requirement)
T=; RK=0

say() { printf '\n==> %s\n' "$1"; }
die() { printf '\n*** %s\n' "$1" >&2; exit 1; }

REMOTE_RMKEY=""   # set once we know the pubkey; used by cleanup
cleanup() {
  if [ "$RK" = 1 ] && [ -n "$REMOTE_RMKEY" ]; then
    ssh -p $MP "${BATCH[@]}" root@127.0.0.1 "$REMOTE_RMKEY" >/dev/null 2>&1 || true
  fi
  [ -z "$T" ] || kill "$T" 2>/dev/null || true
}
trap cleanup EXIT

BATCH=(-i "$KEY" -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=10)

# --- checks -------------------------------------------------------------------------------------
[ -f "$DEB" ]     || die "Can't find the package: $DEB"
[ -d "$BUNDLE" ]  || die "Can't find the key-tool bundle: $BUNDLE"
[ -f "$KEY" ]     || die "Can't find the SSH key: $KEY"
[ -f "$PUBFILE" ] || die "Can't find the public key: $PUBFILE"
command -v ideviceinfo >/dev/null || die "ideviceinfo not found (brew install libimobiledevice)."
command -v iproxy >/dev/null || die "iproxy not found (brew install libusbmuxd)."
[ "$(ideviceinfo -u "$U" -k ProductType 2>/dev/null)" = iPhone14,3 ] || die "Phone not found. Plug it in, unlock it, and try again."

PUB="$(cat "$PUBFILE")"
# The jailbreak's OpenSSH (/var/jb/etc/passwd) gives root the home /var/jb/var/root, so its
# authorized_keys lives there — NOT /var/root. (The credential cache below still uses the absolute
# /var/root/Library path that the root daemon reads.) Clean our key from both on the way out.
RHOME=/var/jb/var/root
REMOTE_RMKEY="for d in $RHOME/.ssh /var/root/.ssh; do [ -f \$d/authorized_keys ] && { grep -vF '$PUB' \$d/authorized_keys > \$d/ak.tmp 2>/dev/null && mv \$d/ak.tmp \$d/authorized_keys; chmod 600 \$d/authorized_keys 2>/dev/null; }; done; true"

# --- python venv for the key tool ---------------------------------------------------------------
if [ ! -x "$VENV/bin/python" ]; then
  say "Setting up the key tool (one-time)..."
  python3 -m venv "$VENV" || die "Could not create the Python environment."
  "$VENV/bin/pip" install --quiet cryptography || die "Could not install 'cryptography'."
fi

# --- tunnel -------------------------------------------------------------------------------------
iproxy -u "$U" $MP:22 >/dev/null 2>&1 & T=$!; sleep 1

# --- an App Store app must be installed (to mint the key) ---------------------------------------
say "Checking for an App Store app on the phone..."
APPS="$(ssh -p $MP "${BATCH[@]}" -o BatchMode=yes mobile@127.0.0.1 \
  'for d in /var/containers/Bundle/Application/*/*.app; do [ -d "$d/SC_Info" ] && basename "$d"; done 2>/dev/null' 2>/dev/null || true)"
if [ -z "$APPS" ]; then
  die "No App Store app is installed. Reinstall Claude from the App Store first, then run this again."
fi
echo "Found: $APPS"

# --- set up temporary root key login (ONE password) ---------------------------------------------
# File-based: copy the public key to the phone, then (as root) append it to root's authorized_keys.
# Avoids any shell-quoting of the key itself, which is what broke the earlier inline attempt.
say "Type the 13 Pro Max password and press Enter. Nothing shows while you type."
echo
scp -P $MP "${BATCH[@]}" "$PUBFILE" mobile@127.0.0.1:/var/mobile/Media/Downloads/fp_setup.pub || die "Couldn't copy the key to the phone."
RK=1
RADD='set -e
P=/var/mobile/Media/Downloads/fp_setup.pub
H=/var/jb/var/root
mkdir -p "$H/.ssh"
chmod 700 "$H/.ssh"
touch "$H/.ssh/authorized_keys"
grep -qxF "$(cat "$P")" "$H/.ssh/authorized_keys" 2>/dev/null || cat "$P" >> "$H/.ssh/authorized_keys"
chmod 600 "$H/.ssh/authorized_keys"
chown root:wheel "$H/.ssh" "$H/.ssh/authorized_keys"
rm -f "$P"
echo "KEYLINES=$(wc -l < "$H/.ssh/authorized_keys")"'
ssh -t -p $MP -i "$KEY" -o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=15 \
  mobile@127.0.0.1 "/var/jb/usr/bin/sudo -k -p 'PASSWORD: ' /var/jb/bin/sh -c '$RADD'" || die "Password step failed. Nothing important was changed."

# verify root key works now (retry briefly; sshd reads the key on the next connection)
ok=0; for i in 1 2 3; do
  [ "$(ssh -p $MP "${BATCH[@]}" root@127.0.0.1 'id -u' 2>/dev/null)" = 0 ] && { ok=1; break; }
  sleep 1
done
[ "$ok" = 1 ] || die "Root login still not working after adding the key. Tell Claude (paste the KEYLINES line above)."

# --- 1. mint the account key (no Apple password) ------------------------------------------------
say "Getting your account key (this can take a minute; the app may flash open)..."
ENCORE_SSH_KEY="$KEY" ENCORE_SSH_USER=root "$VENV/bin/python" \
  "$REPO/third_party/fairplay-decrypt/credential-retrieval/retrieve.py" \
  --bundle "$BUNDLE" --device-udid "$U" --ssh-port 2222 --output-dir "$CREDDIR" \
  || die "Couldn't get the account key. Paste the message above to Claude."
[ -s "$CREDDIR/credential.bin" ] || die "The key tool produced no key. Tell Claude."

# --- 2+3. install the update and cache the key, as root ----------------------------------------
say "Installing the update and saving your key on the phone..."
scp -P $MP "${BATCH[@]}" "$DEB" root@127.0.0.1:/var/root/encorelite.deb || die "Couldn't copy the update."
scp -P $MP "${BATCH[@]}" "$CREDDIR/credential.bin" root@127.0.0.1:/var/root/credential.bin || die "Couldn't copy the key."
ssh -p $MP "${BATCH[@]}" root@127.0.0.1 'PATH=/var/jb/usr/bin:/var/jb/bin:/usr/bin:/bin:/usr/sbin:/sbin; set -e
  dpkg -i /var/root/encorelite.deb
  mkdir -p /var/root/Library/encore-lite
  install -m 600 -o root -g wheel /var/root/credential.bin /var/root/Library/encore-lite/credential.bin
  rm -f /var/root/encorelite.deb /var/root/credential.bin
  rm -f /var/root/Library/encore-lite/failures.plist' || die "Install/cache step failed. Tell Claude."

# --- 4. adapt the installed App Store app(s) ----------------------------------------------------
say "Adapting your app(s) with the new key (this can take a couple of minutes)..."
ssh -p $MP "${BATCH[@]}" root@127.0.0.1 'PATH=/var/jb/usr/bin:/var/jb/bin:/usr/bin:/bin:/usr/sbin:/sbin; /var/jb/usr/bin/encore-patch auto' 2>&1 | sed 's/^/   /'
echo "   (state above; the daemon also keeps trying after installs/updates)"

# --- 5. remove temporary root access, then respring --------------------------------------------
say "Cleaning up and restarting the home screen..."
ssh -p $MP "${BATCH[@]}" root@127.0.0.1 "$REMOTE_RMKEY" >/dev/null 2>&1 || true
RK=0
ssh -p $MP "${BATCH[@]}" root@127.0.0.1 'sbreload || killall SpringBoard' >/dev/null 2>&1 || true

printf '\n==> DONE. Open your app. If it still says "still adapting", wait a few seconds and try again.\n'
printf '    If anything above said it failed, paste it to Claude.\n'
