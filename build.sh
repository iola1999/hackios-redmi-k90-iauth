#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu

DIR="$(cd "$(dirname "$0")" && pwd)"
SDK="$(xcrun --sdk iphoneos --show-sdk-path)"
IOS_MIN_VER="${IOS_MIN_VER:-26.0}"
export IOS_MIN_VER
PACKAGE="$(sed -n 's/^Package:[[:space:]]*//p' "$DIR/DEBIAN/control" | head -n1)"
VERSION="$(sed -n 's/^Version:[[:space:]]*//p' "$DIR/DEBIAN/control" | head -n1)"
if [ -z "$PACKAGE" ] || [ -z "$VERSION" ]; then
  echo "error: failed to read Package/Version from $DIR/DEBIAN/control" >&2
  exit 1
fi
OUT="$DIR/out"
# The K90 package is Rootless only: every payload path lives under /var/jb, and the
# binaries find that root at run time (src/jbroot.h).
PAYLOAD="$OUT/payload"

# Ensure MbedTLS + apple-auth static libs are built
"$DIR/build_deps.sh"

rm -rf "$OUT"
mkdir -p "$PAYLOAD/usr/libexec" "$PAYLOAD/usr/lib/TweakInject"

echo "==> Compiling idroid-anisetted (v$VERSION, ios$IOS_MIN_VER)..."
xcrun -sdk iphoneos clang++ \
  -arch arm64e -miphoneos-version-min="$IOS_MIN_VER" -isysroot "$SDK" \
  -std=c++20 -O2 -fobjc-arc -Wall -Wextra \
  -DAPPLE_AUTH_STATIC_DEFINE \
  -DIDROID_PKG_VERSION="\"$VERSION\"" \
  -I"$DIR/build/deps/include" \
  -I"$DIR/deps/apple-auth/include" \
  -framework Foundation \
  "$DIR/src/idroid_anisetted.mm" \
  "$DIR/build/deps/lib/libapple_auth.a" \
  "$DIR/build/deps/lib/libmbedx509.a" \
  "$DIR/build/deps/lib/libmbedcrypto.a" \
  -o "$PAYLOAD/usr/libexec/idroid-anisetted"
codesign -f -s - "$PAYLOAD/usr/libexec/idroid-anisetted"

echo "==> Compiling idroid-nacd (v$VERSION, arm64 non-PAC ios$IOS_MIN_VER for Unicorn ARM64 W^X JIT)..."
xcrun -sdk iphoneos clang++ \
  -target "arm64-apple-ios${IOS_MIN_VER}" -isysroot "$SDK" \
  -std=c++20 -O2 -fobjc-arc -Wall -Wextra \
  -DIDROID_PKG_VERSION="\"$VERSION\"" \
  -I"$DIR/deps/iOSStore/app/src/main/cpp" \
  -isystem "$DIR/build/deps/include" \
  -framework Foundation -lz -lpthread \
  "$DIR/src/idroid_nacd.mm" \
  "$DIR/build/deps/lib/libipa_nac_ios.a" \
  "$DIR/build/deps/lib/libunicorn_arm64.a" \
  -o "$PAYLOAD/usr/libexec/idroid-nacd"
codesign -f -s - "$PAYLOAD/usr/libexec/idroid-nacd"

echo "==> Compiling idroid-fairplayd (v$VERSION, arm64 non-PAC ios$IOS_MIN_VER for offline FairPlay)..."
xcrun -sdk iphoneos clang++ \
  -target "arm64-apple-ios${IOS_MIN_VER}" -isysroot "$SDK" \
  -std=c++20 -O2 -fobjc-arc -Wall -Wextra \
  -DIDROID_PKG_VERSION="\"$VERSION\"" \
  -I"$DIR/deps/iOSStore/app/src/main/cpp" \
  -framework Foundation -lz -lpthread \
  "$DIR/src/idroid_fairplayd.mm" \
  "$DIR/build/deps/lib/libipa_fairplay_ios.a" \
  "$DIR/build/deps/lib/libipa_nac_ios.a" \
  -o "$PAYLOAD/usr/libexec/idroid-fairplayd"
codesign -f -s - "$PAYLOAD/usr/libexec/idroid-fairplayd"

echo "==> Compiling AuthCompat.dylib (v$VERSION)..."
xcrun -sdk iphoneos clang++ \
  -arch arm64e -miphoneos-version-min="$IOS_MIN_VER" -isysroot "$SDK" \
  -dynamiclib -std=c++20 -O2 -fobjc-arc -Wall -Wextra \
  -DIDROID_PKG_VERSION="\"$VERSION\"" \
  -install_name @rpath/AuthCompat.dylib \
  -framework Foundation -framework Security \
  "$DIR/src/auth_compat.mm" \
  "$DIR/src/function_hooks.mm" \
  -o "$PAYLOAD/usr/lib/TweakInject/AuthCompat.dylib"
codesign -f -s - "$PAYLOAD/usr/lib/TweakInject/AuthCompat.dylib"

echo "==> Compiling idroid-auth-selftest..."
xcrun -sdk iphoneos clang \
  -arch arm64e -miphoneos-version-min="$IOS_MIN_VER" -isysroot "$SDK" \
  -fobjc-arc -O2 -Wall -Wextra \
  -framework Foundation \
  "$DIR/src/selftest.m" \
  -o "$PAYLOAD/usr/libexec/idroid-auth-selftest"
codesign -f -s - --entitlements "$DIR/selftest.entitlements" "$PAYLOAD/usr/libexec/idroid-auth-selftest"

# Copy LaunchDaemon + TweakInject filter plist
cp -R "$DIR/pkg/var/jb/." "$PAYLOAD/"

echo "==> Compiling AppleAuthImporter.app (v$VERSION, arm64e UIKit)..."
APP="$PAYLOAD/Applications/AppleAuthImporter.app"
xcrun -sdk iphoneos clang \
  -arch arm64e -miphoneos-version-min="$IOS_MIN_VER" -isysroot "$SDK" \
  -fobjc-arc -O2 -Wall -Wextra \
  -framework UIKit -framework Foundation \
  "$DIR/src/idroid_importer.m" \
  -o "$APP/AppleAuthImporter"
plutil -replace CFBundleShortVersionString -string "$VERSION" "$APP/Info.plist"
plutil -replace CFBundleVersion -string "$VERSION" "$APP/Info.plist"
chmod 0755 "$APP/AppleAuthImporter"
find "$APP" -type f -name '*.png' -exec chmod 0644 {} +
find "$PAYLOAD" -type d -exec chmod 0755 {} +
find "$PAYLOAD/Library" -type f -exec chmod 0644 {} +
find "$PAYLOAD/Applications" -type f ! -path "$APP/AppleAuthImporter" -exec chmod 0644 {} +
chmod 0644 "$PAYLOAD/usr/lib/TweakInject/AuthCompat.plist"
chmod 0755 \
  "$PAYLOAD/usr/libexec/idroid-anisetted" \
  "$PAYLOAD/usr/libexec/idroid-nacd" \
  "$PAYLOAD/usr/libexec/idroid-fairplayd" \
  "$PAYLOAD/usr/libexec/idroid-auth-selftest" \
  "$PAYLOAD/usr/lib/TweakInject/AuthCompat.dylib"
codesign -f -s - "$APP"

plutil -lint \
  "$PAYLOAD/Library/LaunchDaemons/com.annibale.appleauth.anisetted.plist" \
  "$PAYLOAD/Library/LaunchDaemons/com.annibale.appleauth.nacd.plist" \
  "$PAYLOAD/Library/LaunchDaemons/com.annibale.appleauth.fairplayd.plist" \
  "$PAYLOAD/usr/lib/TweakInject/AuthCompat.plist" \
  "$APP/Info.plist"

# pack_deb: one Rootless .deb with the payload installed under /var/jb.
pack_deb() {
  arch="iphoneos-arm64"
  work="$OUT/package"
  deb="$OUT/${PACKAGE}_${VERSION}_${arch}.deb"

  rm -rf "$work"
  mkdir -p "$work/stage/var/jb" "$work/control"
  cp -R "$PAYLOAD/." "$work/stage/var/jb/"
  find "$work/stage" -type d -exec chmod 0755 {} +
  find "$work/stage/var/jb/Library" -type f -exec chmod 0644 {} +
  find "$work/stage/var/jb/Applications" -type f ! -name 'AppleAuthImporter' -exec chmod 0644 {} +
  chmod 0644 "$work/stage/var/jb/usr/lib/TweakInject/AuthCompat.plist"
  chmod 0755 \
    "$work/stage/var/jb/usr/libexec/idroid-anisetted" \
    "$work/stage/var/jb/usr/libexec/idroid-nacd" \
    "$work/stage/var/jb/usr/libexec/idroid-fairplayd" \
    "$work/stage/var/jb/usr/libexec/idroid-auth-selftest" \
    "$work/stage/var/jb/usr/lib/TweakInject/AuthCompat.dylib" \
    "$work/stage/var/jb/Applications/AppleAuthImporter.app/AppleAuthImporter"

  sed "s/^Architecture:.*/Architecture: $arch/" "$DIR/DEBIAN/control" > "$work/control/control"
  chmod 0644 "$work/control/control"

  COPYFILE_DISABLE=1 tar --format=ustar --no-xattrs --uid=0 --gid=0 --uname=root --gname=wheel \
    -czf "$work/control.tar.gz" -C "$work/control" .
  COPYFILE_DISABLE=1 tar --format=ustar --no-xattrs --uid=0 --gid=0 --uname=root --gname=wheel \
    -czf "$work/data.tar.gz" -C "$work/stage" .
  python3 "$DIR/scripts/pack_deb.py" "$work/control.tar.gz" "$work/data.tar.gz" "$deb"
}

pack_deb

# Manifest asset consumed by K90 Control's latest-release lookup.
python3 - "$OUT" "$VERSION" "$PACKAGE" <<'PY'
import hashlib, json, os, sys
out, version, package = sys.argv[1:4]
arch = 'iphoneos-arm64'
name = f'{package}_{version}_{arch}.deb'
path = os.path.join(out, name)
manifest = {
    'version': version, 'package': package, 'architecture': arch, 'name': name,
    'url': f'https://github.com/iola1999/hackios-redmi-k90-iauth/releases/download/v{version}/{name}',
    'size': os.path.getsize(path),
    'sha256': hashlib.sha256(open(path, 'rb').read()).hexdigest(),
}
open(os.path.join(out, 'appleauth.json'), 'w').write(json.dumps(manifest, indent=2, sort_keys=True) + '\n')
PY
