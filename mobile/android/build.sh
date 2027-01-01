#!/usr/bin/env bash
set -euo pipefail
tools="$ANDROID_HOME/build-tools/35.0.0"
platform="$ANDROID_HOME/platforms/android-35/android.jar"
mkdir -p build/classes build/dex
javac --release 17 -classpath "$platform" -d build/classes mobile/android/MainActivity.java
"$tools/d8" --lib "$platform" --min-api 26 --output build/dex build/classes/io/webloganalyzer/companion/*.class
"$tools/aapt2" link -I "$platform" --manifest mobile/android/AndroidManifest.xml -o build/base.apk
(cd build/dex && zip ../base.apk classes.dex)
"$tools/zipalign" -f 4 build/base.apk build/Analyzer-unsigned.apk
