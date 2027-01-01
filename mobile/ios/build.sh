#!/usr/bin/env bash
set -euo pipefail
app=build/Analyzer.app
mkdir -p "$app"
sdk=$(xcrun --sdk iphonesimulator --show-sdk-path)
xcrun swiftc -parse-as-library -sdk "$sdk" -target "$(uname -m)-apple-ios17.0-simulator" mobile/ios/Analyzer.swift -o "$app/Analyzer"
cat > "$app/Info.plist" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>Analyzer</string>
<key>CFBundleIdentifier</key><string>io.webloganalyzer.companion</string>
<key>CFBundleName</key><string>Web Log Analyzer</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleVersion</key><string>1</string>
<key>CFBundleShortVersionString</key><string>1.0</string>
<key>UILaunchScreen</key><dict/>
</dict></plist>
EOF
codesign -s - "$app"
ditto -c -k --keepParent "$app" build/iOS-Simulator.zip
