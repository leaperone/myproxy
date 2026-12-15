#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export MYPROXY_BUILD_CHANNEL="${MYPROXY_BUILD_CHANNEL:-prod}"
export MYPROXY_VERSION="${MYPROXY_VERSION:-$(awk -F'"' '/^version = / {print $2; exit}' Cargo.toml)}"
build_number="${MYPROXY_BUILD_NUMBER:-$MYPROXY_VERSION}"
if [[ ! "$MYPROXY_BUILD_CHANNEL" =~ ^(prod|nightly|dev)$ || ! "$MYPROXY_VERSION" =~ ^[0-9][0-9A-Za-z.+-]*$ || ! "$build_number" =~ ^[0-9]+(\.[0-9]+)*$ ]]; then
  echo "invalid build channel, version, or numeric MYPROXY_BUILD_NUMBER" >&2
  exit 1
fi
if [[ ! -d resources/sparkle/Sparkle.framework ]]; then
  scripts/fetch-sparkle.sh
fi
if [[ ! -x resources/mihomo/mihomo ]]; then
  scripts/fetch-mihomo.sh
fi
if [[ ! -x resources/tailscale/tailscaled || ! -x resources/tailscale/tailscale ]]; then
  scripts/fetch-tailscale.sh
fi

host_profile="${MYPROXY_HOST_DEVID_PROFILE_PATH:-}"
extension_profile="${MYPROXY_NETWORK_EXTENSION_DEVID_PROFILE_PATH:-}"
host_entitlements_devid="packaging/macos/Signing/Host-DeveloperID.entitlements"
host_entitlements_dev="packaging/macos/Signing/Host-Development.entitlements"
extension_entitlements_devid="packaging/macos/NetworkExtension/DeveloperID.entitlements"
extension_entitlements_dev="packaging/macos/NetworkExtension/Development.entitlements"
extension_bundle_id="local.harry.myproxy.network-extension"

scripts/build-network-extension.sh target/network-extension
cargo build --release --bins --features sparkle

app="target/release/myproxy.app"
rm -rf "$app"
mkdir -p \
  "$app/Contents/MacOS" \
  "$app/Contents/Resources/zh-Hans.lproj" \
  "$app/Contents/Frameworks" \
  "$app/Contents/Library/SystemExtensions/${extension_bundle_id}.systemextension/Contents/MacOS"

cp packaging/macos/Info.plist "$app/Contents/Info.plist"
cp packaging/macos/AppIcon.icns "$app/Contents/Resources/AppIcon.icns"
cp ThirdParty/core-text/LICENSE-MIT "$app/Contents/Resources/core-text-LICENSE-MIT.txt"
if /usr/libexec/PlistBuddy -c 'Print :NSSystemExtensionUsageDescription' "$app/Contents/Info.plist" >/dev/null 2>&1; then
  /usr/libexec/PlistBuddy -c \
    'Set :NSSystemExtensionUsageDescription myproxy uses a network system extension to intercept outbound connections and apply your process and routing rules.' \
    "$app/Contents/Info.plist"
else
  /usr/libexec/PlistBuddy -c \
    'Add :NSSystemExtensionUsageDescription string myproxy uses a network system extension to intercept outbound connections and apply your process and routing rules.' \
    "$app/Contents/Info.plist"
fi
cp target/release/myproxy "$app/Contents/MacOS/myproxy"
cp target/release/myproxyctl "$app/Contents/MacOS/myproxyctl"
cp resources/mihomo/mihomo "$app/Contents/MacOS/mihomo"
cp resources/tailscale/tailscaled "$app/Contents/MacOS/tailscaled"
cp resources/tailscale/tailscale "$app/Contents/MacOS/tailscale"
cp -R resources/sparkle/Sparkle.framework "$app/Contents/Frameworks/Sparkle.framework"
cp packaging/macos/zh-Hans.lproj/InfoPlist.strings \
  "$app/Contents/Resources/zh-Hans.lproj/InfoPlist.strings"

system_extension="$app/Contents/Library/SystemExtensions/${extension_bundle_id}.systemextension"
cp packaging/macos/NetworkExtension/Info.plist "$system_extension/Contents/Info.plist"
python3 - "$app/Contents/Info.plist" "$system_extension/Contents/Info.plist" "$MYPROXY_VERSION" "$build_number" "$MYPROXY_BUILD_CHANNEL" <<'PY'
import plistlib
import sys
from pathlib import Path

host, extension, version, build_number, channel = sys.argv[1:]
for filename in (host, extension):
    path = Path(filename)
    info = plistlib.loads(path.read_bytes())
    info['CFBundleShortVersionString'] = version
    info['CFBundleVersion'] = build_number
    if filename == host:
        info['MyproxyBuildChannel'] = channel
        suffix = 'download/nightly/appcast.xml' if channel == 'nightly' else 'latest/download/appcast.xml'
        info['SUFeedURL'] = 'https://github.com/leaperone/myproxy/releases/' + suffix
    path.write_bytes(plistlib.dumps(info, sort_keys=False))
PY
cp target/network-extension/MyproxyNetworkExtension \
  "$system_extension/Contents/MacOS/MyproxyNetworkExtension"
chmod +x "$app/Contents/MacOS/"* "$system_extension/Contents/MacOS/MyproxyNetworkExtension"

identity="${CODESIGN_IDENTITY:-}"
if [[ -z "$identity" && "${CODESIGN_ADHOC:-}" != "1" ]]; then
  identity=$(security find-identity -v -p codesigning 2>/dev/null \
    | python3 scripts/select_developer_id_identity.py)
fi

sign_nested() {
  local sign_identity="$1"
  local extra=()
  if [[ "$sign_identity" != "-" ]]; then
    extra+=(--options runtime --timestamp)
  fi
  codesign --force "${extra[@]}" --identifier local.harry.myproxy.mihomo \
    --sign "$sign_identity" "$app/Contents/MacOS/mihomo"
  # The Network Extension trusts this identifier, so the node's own traffic stays native.
  codesign --force "${extra[@]}" --identifier local.harry.myproxy.tailscaled \
    --sign "$sign_identity" "$app/Contents/MacOS/tailscaled"
  codesign --force "${extra[@]}" --identifier local.harry.myproxy.tailscale-cli \
    --sign "$sign_identity" "$app/Contents/MacOS/tailscale"
  codesign --force "${extra[@]}" --sign "$sign_identity" "$app/Contents/MacOS/myproxyctl"
  if [[ -d "$app/Contents/Frameworks/Sparkle.framework/Versions/B" ]]; then
    local sparkle="$app/Contents/Frameworks/Sparkle.framework/Versions/B"
    if [[ -d "$sparkle/XPCServices/Installer.xpc" ]]; then
      codesign --force "${extra[@]}" --sign "$sign_identity" "$sparkle/XPCServices/Installer.xpc"
    fi
    if [[ -d "$sparkle/XPCServices/Downloader.xpc" ]]; then
      codesign --force "${extra[@]}" --preserve-metadata=entitlements \
        --sign "$sign_identity" "$sparkle/XPCServices/Downloader.xpc"
    fi
    if [[ -f "$sparkle/Autoupdate" ]]; then
      codesign --force "${extra[@]}" --sign "$sign_identity" "$sparkle/Autoupdate"
    fi
    if [[ -d "$sparkle/Updater.app" ]]; then
      codesign --force "${extra[@]}" --sign "$sign_identity" "$sparkle/Updater.app"
    fi
    codesign --force "${extra[@]}" --sign "$sign_identity" "$app/Contents/Frameworks/Sparkle.framework"
  fi
}

if [[ -n "${identity:-}" && "$identity" != "-" ]]; then
  if [[ -n "$host_profile" && -s "$host_profile" && -n "$extension_profile" && -s "$extension_profile" ]]; then
    cp "$host_profile" "$app/Contents/embedded.provisionprofile"
    cp "$extension_profile" "$system_extension/Contents/embedded.provisionprofile"
    chmod 600 "$app/Contents/embedded.provisionprofile" \
      "$system_extension/Contents/embedded.provisionprofile"
  else
    echo "Developer ID Network Extension profiles are unset (MYPROXY_HOST_DEVID_PROFILE_PATH / MYPROXY_NETWORK_EXTENSION_DEVID_PROFILE_PATH). Embedding the system extension without profiles; activation will fail until they are provided." >&2
  fi
  sign_nested "$identity"
  codesign --force --options runtime --timestamp \
    --entitlements "$extension_entitlements_devid" \
    --sign "$identity" "$system_extension"
  codesign --force --options runtime --timestamp \
    --entitlements "$host_entitlements_devid" \
    --sign "$identity" "$app"
else
  if [[ -n "${GITHUB_ACTIONS:-}" ]]; then
    echo "CI release requires CODESIGN_IDENTITY (Developer ID); refusing ad-hoc" >&2
    exit 1
  fi
  sign_nested "-"
  codesign --force --entitlements "$extension_entitlements_dev" --sign - "$system_extension"
  codesign --force --entitlements "$host_entitlements_dev" --sign - "$app"
fi
echo "built $app"
