# 🛡️ Sentinel Audit — Android Anti-Spyware & Forensic Security Scanner

[![Build, Sign & Release APK](../../actions/workflows/release.yml/badge.svg)](../../actions/workflows/release.yml)
![Android 7.0+ / Optimized for Android 11–16 & Galaxy S25](https://img.shields.io/badge/Android-11%2B%20Recommended%20(Min%20API%2024)-0284C7)
![Read-Only Auditing](https://img.shields.io/badge/Architecture-Read--Only%20Forensic%20Audit-059669)
![Kotlin + Jetpack Compose](https://img.shields.io/badge/Built%20With-Kotlin%20%2B%20Jetpack%20Compose%20%2B%20M3-4F46E5)

**Sentinel Audit** is a privacy-first, rootless **Android anti-spyware scanner, stalkerware detector, and device security auditor** built with **Kotlin, Jetpack Compose, Material 3, and Coroutines**. It audits installed apps, hidden packages, APK SHA-256 digests, signing certificates, Accessibility/Device Admin abuse, Android firmware integrity, Samsung Knox indicators, user CA certificates, VPNs, and active network sockets — all locally on-device with **no root and no external PC required**.

> **Zero Simulated Telemetry:** Every check reports strictly what was genuinely inspected by your active backend (`Native Android API`, `On-Device Wireless ADB`, or `Shizuku`), explicitly marking inaccessible system fields instead of guessing or mocking results.

---

## 📸 Screenshots

| Audit Dashboard | Findings & Evidence | Connect Hub (Wireless ADB) |
| :---: | :---: | :---: |
| <img src="public/assets/aistudio/screenshot_1_ef3eab1b.png" width="240" alt="Sentinel Audit Dashboard showing risk gauge, Quick Deep and Custom Scan modes, and Native ADB Shizuku selector" /> | <img src="public/assets/aistudio/screenshot_2_5325a442.png" width="240" alt="Sentinel Audit Findings tab showing evidence-based APK signing and build integrity checks with False Positive suppression" /> | <img src="public/assets/aistudio/screenshot_3_044eb5ba.png" width="240" alt="Sentinel Audit Connect Hub for on-device Wireless ADB pairing via libadb-android and Samsung Auto Blocker guidance" /> |

| Intel & Forensic Reports | Settings & VirusTotal (Optional) |
| :---: | :---: |
| <img src="public/assets/aistudio/screenshot_4_aedbe6ec.png" width="240" alt="Sentinel Audit Reports tab for JSON and HTML export, MVT STIX2 IOC updates, and offline detection policy" /> | <img src="public/assets/aistudio/screenshot_5_7d9ea6f6.png" width="240" alt="Sentinel Audit Settings showing optional Android Keystore encrypted VirusTotal API key and Dark Theme switch" /> |

---

## 🔍 Key Capabilities

- **On-Device Wireless ADB (`libadb-android`)**: Self-pair over Android 11+ Wireless Debugging via mDNS (`_adb-tls-pairing._tcp` / `_adb-tls-connect._tcp`) with TLS mutual authentication, automatic session recovery, and read-only command allowlist enforcement.
- **Optional Shizuku Integration + Native Fallback**: Supports privileged inspection through `Shizuku-API` (`UserService`) or falls back transparently to standard Android APIs.
- **Evidence-Based Anti-Spyware Detection (No Permission-Only False Positives)**: Never labels an app as malware just for requesting Camera, Microphone, Location, or SMS permissions. Uses multi-signal corroboration across:
  - Offline spyware IOCs (compatible with **MVT `.stix2` bundles** and JSON indicator feeds)
  - Hidden / launcher-less / residual uninstalled user packages (`pm list packages -u -f -i`)
  - APK SHA-256 hashes & X.509 signing certificates (detecting debug certs & AOSP `test-key` signatures)
  - Privileged attack surfaces (enabled Accessibility Services, active Device Administrators, unguarded exported components, background services)
- **Firmware, Verified Boot & Samsung Galaxy S25 / One UI Checks**: Inspects `ro.boot.verifiedbootstate`, `ro.boot.flash.locked`, VBMeta state, SELinux mode (`getenforce`), **Samsung Knox warranty bit (`ro.boot.warranty_bit`)**, and **One UI Auto Blocker (`rampart_blocked_adb_cmd`)** status with guided troubleshooting.
- **Network, VPN & Trust Store Auditing**: Audits user-installed root CA certificates (MITM risk), active VPN interfaces, Private DNS, global HTTP proxies, and live `ss` / `/proc/net/{tcp,tcp6,udp}` sockets matched against IP/domain IOCs.
- **Optional VirusTotal v3 API Integration**: Completely optional and disabled by default. Supply your own API key in **Settings**, stored via **Android Keystore AES-256-GCM encryption**, with Room 24h response caching and rate limiting. Local scanning works 100% offline, and unavailable VirusTotal results are never treated as proof of safety.
- **Quick, Deep & Custom Scan Modes + JSON/HTML Forensic Export**: Includes a false-positive allowlist manager, local Room scan history, Material 3 Light (default) & Dark themes, and shareable JSON/HTML forensic reports.

---

## 📊 Native vs Wireless ADB vs Shizuku Matrix

| Security Check | Native Android API | Wireless ADB (`libadb`) | Shizuku (`UserService`) |
| :--- | :---: | :---: | :---: |
| APK SHA-256, X.509 Certs & Permissions | Full | Full | Full |
| Accessibility Services & Device Admins | Full | Full | Full |
| User CA Root Certs, VPNs & Private DNS | Full | Full | Full |
| Hidden / Residual Packages (`pm list -u`) | Partial | Full | Full |
| Verified Boot, Flash Lock & SELinux | Restricted | Full | Full |
| Samsung Knox Fuse & Auto Blocker State | Restricted | Full | Full |
| Live Network Sockets (`ss` / `/proc/net`) | Blocked | Full | Full |
| System-Wide Background Services (`dumpsys`) | Own App Only | Full | Full |

---

## 🛡️ Privacy & Security Guarantees

1. **Read-Only By Default**: Both `SentinelAdbManager` and `ShellAuditUserService` enforce a strict command guard rejecting destructive shell commands (`rm`, `pm uninstall`, `pm clear`, `reboot`, `setprop`, `settings put`, etc.).
2. **Local Processing**: Installed app metadata, hashes, certificates, and reports never leave your device unless you explicitly opt in to VirusTotal hash queries or export a report yourself.
3. **Zero Key Leakage**: Any user-provided VirusTotal API key is encrypted with Android Keystore (`AES-256-GCM`) and stripped from logs and JSON/HTML report exports.

---

## 🏗️ Building, Testing & GitHub Actions CI/CD

### Local Development & Testing

```bash
# Run unit & Robolectric integration/UI tests (JVM)
./gradlew :app:testDebugUnitTest

# Assemble debug APK
./gradlew :app:assembleDebug
```

*Note: `VIRUSTOTAL_API_KEY` is not required in `.env` or Gradle properties to build, test, or run Sentinel Audit.*

### GitHub Actions Automated Release Signing

The included [`.github/workflows/release.yml`](.github/workflows/release.yml) workflow automatically runs `:app:testDebugUnitTest` on every push and pull request, and builds, signs, verifies (`apksigner`), checksums (`sha256sum`), tags, and publishes a release APK on `main`/`master` pushes when the following repository secrets are configured:

| Secret Name | Description |
| :--- | :--- |
| `ANDROID_KEYSTORE_BASE64` | Base64-encoded JKS/PKCS12 release upload keystore (`base64 -w 0 release.jks`) |
| `ANDROID_KEYSTORE_PASSWORD` | Keystore store password |
| `ANDROID_KEY_ALIAS` | Signing key alias (defaults to `upload` if omitted) |
| `ANDROID_KEY_PASSWORD` | Signing key password |

---

## 📚 Studied Open-Source Projects & Licenses

Sentinel Audit embeds and learns from respected open-source Android security projects:

- **[libadb-android](https://github.com/MuntashirAkon/libadb-android)** — Embedded Wireless ADB pairing & TLS shell client *(Dual GPL-3.0-or-later / Apache-2.0)*
- **[Shizuku-API](https://github.com/RikkaApps/Shizuku-API)** — Privileged IPC `UserService` binding *(MIT License)*
- **[AppManager](https://github.com/MuntashirAkon/AppManager)** — Studied clean-room APK signing, permissions & component auditing concepts *(GPL-3.0)*
- **[uad-shizuku](https://github.com/nikescar/uad-shizuku)** — Studied privileged package inspection patterns *(GPL-3.0)*
- **[MVT (Mobile Verification Toolkit)](https://github.com/mvt-project/mvt)** — STIX2 IOC schema & mobile forensic detection methodology *(MVT License)*
- **[PCAPdroid](https://github.com/emanuele-f/PCAPdroid)** & **[AOSP](https://github.com/aosp-mirror/platform_frameworks_base)** — Studied rootless network & Android security state inspection *(GPL-3.0 / Apache-2.0)*

---

## ☕ Support

Found this useful? A coffee goes a long way ☕

<a href='https://ko-fi.com/P5P21ZQGK2' target='_blank'><img height='72' style='border:0px;height:72px;' src='https://storage.ko-fi.com/cdn/kofi6.png?v=6' border='0' alt='Buy Me a Coffee at ko-fi.com' /></a>

---

<!-- GitHub Discoverability Keywords: android security scanner, android anti-spyware, stalkerware detector android, mobile forensics android, wireless adb android app, libadb-android, shizuku security scanner, mvt stix2 android, samsung knox checker, samsung auto blocker adb, virustotal android apk sha256, apk signature verifier, jetpack compose security app -->
