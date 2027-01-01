#!/usr/bin/env bash
set -euo pipefail
# The installed archive is read-only. All analysis takes place under the user's home.
base=out/deb
mkdir -p "$base/DEBIAN" "$base/usr/bin" "$base/usr/share/applications" "$base/usr/share/webloganalyzer"
cp out/WebLogAnalyzer.tar.gz "$base/usr/share/webloganalyzer/"
cat > "$base/DEBIAN/control" <<EOF
Package: webloganalyzer
Version: 0.$GITHUB_RUN_NUMBER
Section: utils
Priority: optional
Architecture: amd64
Maintainer: Web Log Analyzer <Jainam1182s@users.noreply.github.com>
Description: Local security log analysis dashboard for evaluation
EOF
cat > "$base/usr/bin/webloganalyzer" <<'EOF'
#!/bin/sh
set -eu
umask 077
root="$HOME/.local/share/webloganalyzer"
bundle=/usr/share/webloganalyzer/WebLogAnalyzer.tar.gz
digest=$(sha256sum "$bundle" | cut -d' ' -f1)
mkdir -p "$root"
if [ ! -d "$root/$digest" ]; then
  tmp=$(mktemp -d "$root/build.XXXXXXXX")
  tar -xzf "$bundle" -C "$tmp"
  mkdir -p "$root/data"
  ln -s "$root/data" "$tmp/WebLogAnalyzer/data"
  mv -T "$tmp/WebLogAnalyzer" "$root/$digest"
  rmdir "$tmp"
fi
exec "$root/$digest/Start.command"
EOF
chmod 755 "$base/usr/bin/webloganalyzer"
cat > "$base/usr/share/applications/webloganalyzer.desktop" <<EOF
[Desktop Entry]
Name=Web Log Analyzer
Type=Application
Exec=/usr/bin/webloganalyzer
Terminal=true
Categories=Utility;
EOF
dpkg-deb --root-owner-group -Znone --build "$base" out/WebLogAnalyzer.deb
dpkg-deb --info out/WebLogAnalyzer.deb
