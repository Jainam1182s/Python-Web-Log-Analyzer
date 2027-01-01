# Desktop and mobile access

## Run the source

Extract the source archive in a private writable folder. Install Python 3.11 first. On Linux or macOS, run the following from that folder.

```sh
python3.11 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python dashboard.py
```

Windows users can follow the [PowerShell guide](../README.md#run-locally). Keep the server on loopback. Open the displayed local address if the browser does not open. Stop with Ctrl+C. Keep the data directory private and back it up before updating.

## Portable desktop build for evaluation

Use a clean standalone CPython 3.11 runtime for the target OS and architecture. Install dependencies with that runtime using `python -m pip install --target ../vendor -r requirements.txt`. Use a fresh destination outside the repository. From the project root, run `python tools/portable.py ../runtime ../vendor ../out`. Pass the Python installation root, not a virtual environment. The build runs an isolated dashboard smoke test before archiving. Check the build commit, dependency inventory and bundled notices. Never distribute a directory after launching it with real logs.

Compare the archive SHA-256 with a separately trusted digest. Use Get-FileHash on Windows or shasum -a 256 on macOS and Linux. A checksum alone does not establish who published the file. Extract into a private folder, then open Start.cmd on Windows or run ./Start.command from a terminal on Unix. The launcher starts a local server in your browser. Close it before moving or deleting the folder. Preserve your data separately.

These are unsigned evaluation builds. Do not bypass platform security warnings. No license has been added to this repository. Review distribution rights, dependency licenses, platform signing and security results before external redistribution.

## Phone and tablet

Use the [team console](TEAM.md) through trusted HTTPS. Use a personal least-privilege key. Add to Home Screen from the browser menu. Access requires connectivity. The service worker does not cache incident data or access keys. Notifications require permission and an open console. Sign out after use. A personal Streamlit instance must not be exposed on the internet.

## Native companion prototypes

The Android and iOS sources in mobile read aggregate counts from the team console. Use the exact HTTPS origin your administrator supplied, with no path, and a dedicated viewer key. No key is saved to disk. Each check requires the key again. For investigations, use the full browser console. These are development targets, not store releases.

Use bash mobile/android/build.sh with Android SDK 35, build tools 35.0.0 and JDK 17 on Linux to assemble an unsigned APK. Use bash mobile/ios/build.sh with Xcode on macOS for an iOS 17 simulator build. Review app identifiers, test the certificate and session lifecycle, sign with your own approved identities and complete distribution review before device use.

## Installer evaluation

The packaging workflow additionally builds a per-user Inno Setup executable on Windows, a Debian package on Linux and a disk image on macOS. These targets need real installation, update, removal and signing tests. Use a disposable test account. On macOS copy the entire WebLogAnalyzer folder from the disk image into a private writable directory first. On Debian the launcher unpacks its private runtime on first use under ~/.local/share/webloganalyzer and keeps data across updates. Allow space for both the archive and the runtime. For other Linux distributions use the portable archive. Back up before upgrading. Removing the installer does not erase data files.
