package com.example.domain.scoring

import com.example.domain.ioc.IocIndicator
import com.example.domain.ioc.IocType
import com.example.domain.model.AllowlistRule
import com.example.domain.model.AppClassification
import com.example.domain.model.AuditFinding
import com.example.domain.model.EvidenceItem
import com.example.domain.model.FindingCategory
import com.example.domain.model.FindingSeverity
import com.example.domain.model.NetworkAndCertInfo
import com.example.domain.model.PackageAuditInfo
import com.example.domain.model.PrivilegeBackend
import com.example.domain.model.PrivilegeSurfaceInfo
import com.example.domain.model.SystemIntegrityInfo
import com.example.domain.model.VirusTotalVerdict

/**
 * Deterministic, evidence-based offline risk scoring engine.
 *
 * Core Principle: NEVER classify an app as malware solely because it requests sensitive permissions.
 * Sensitive permissions alone only produce an INFO-level Surface Exposure note (0 risk points) unless
 * corroborated by stealth behavior, untrusted/debuggable signing, active abuse, IOC matches, or VT detections.
 */
object RiskScoringEngine {

  val trustedInstallers = setOf(
    "com.android.vending", // Google Play
    "com.sec.android.app.samsungapps", // Samsung Galaxy Store
    "com.google.android.packageinstaller",
    "com.samsung.android.packageinstaller",
    "com.amazon.venezia"
  )

  val highSensitivityPermissions = setOf(
    "android.permission.RECORD_AUDIO",
    "android.permission.CAMERA",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_BACKGROUND_LOCATION",
    "android.permission.READ_SMS",
    "android.permission.RECEIVE_SMS",
    "android.permission.READ_CALL_LOG",
    "android.permission.READ_CONTACTS",
    "android.permission.BIND_ACCESSIBILITY_SERVICE",
    "android.permission.SYSTEM_ALERT_WINDOW",
    "android.permission.PACKAGE_USAGE_STATS"
  )

  data class ScoredPackageOutput(
    val packageInfo: PackageAuditInfo,
    val findings: List<AuditFinding>
  )

  fun scorePackage(
    raw: PackageAuditInfo,
    iocs: List<IocIndicator>
  ): ScoredPackageOutput {
    val evidence = mutableListOf<EvidenceItem>()
    val findings = mutableListOf<AuditFinding>()
    val backend = raw.inspectedBy

    val pkgIocs = iocs.filter { it.type == IocType.PACKAGE_NAME && it.value.equals(raw.packageName, ignoreCase = true) }
    val hashIocs = if (raw.apkSha256 != null) {
      iocs.filter { it.type == IocType.FILE_SHA256 && it.value.equals(raw.apkSha256, ignoreCase = true) }
    } else emptyList()
    val certHashes = raw.signingCerts.map { it.sha256.lowercase() }.toSet()
    val certIocs = iocs.filter { it.type == IocType.CERT_SHA256 && it.value.lowercase() in certHashes }

    val matchedIocs = (pkgIocs + hashIocs + certIocs).distinctBy { it.id }
    if (matchedIocs.isNotEmpty()) {
      val maxIocSev = matchedIocs.maxByOrNull { it.severity.rank }?.severity ?: FindingSeverity.HIGH
      val pts = if (maxIocSev == FindingSeverity.CRITICAL) 85 else 60
      val iocEvidence = matchedIocs.map {
        EvidenceItem(
          source = backend,
          signal = "IOC Match: ${it.family} (${it.type.label})",
          detail = "${it.value} — ${it.description} [${it.source}]",
          weight = pts,
          isCorroborating = true
        )
      }
      evidence += iocEvidence
      findings += AuditFinding(
        id = "find_${raw.packageName}_ioc",
        ruleId = "RULE_IOC_MATCH",
        title = "Known Spyware / Threat Indicator: ${raw.appLabel}",
        summary = "Matched ${matchedIocs.size} threat indicator(s): ${matchedIocs.joinToString { it.family }}.",
        category = FindingCategory.IOC_MATCH,
        severity = maxIocSev,
        riskPoints = pts,
        packageName = raw.packageName,
        appLabel = raw.appLabel,
        evidence = iocEvidence,
        recommendation = "Verify whether this package is authorized. If unexpected, capture a forensic report before removing or disabling it."
      )
    }

    // VirusTotal reputation check if performed and valid (never treat UNAVAILABLE or UNKNOWN_HASH as safe)
    var vtMaliciousHits = 0
    var vtSuspiciousHits = 0
    raw.virusTotalSummary?.let { vt ->
      if (vt.verdict == VirusTotalVerdict.MALICIOUS || vt.verdict == VirusTotalVerdict.SUSPICIOUS) {
        vtMaliciousHits = vt.maliciousCount
        vtSuspiciousHits = vt.suspiciousCount
        val sev = when {
          vt.maliciousCount >= 5 -> FindingSeverity.CRITICAL
          vt.maliciousCount >= 2 -> FindingSeverity.HIGH
          vt.maliciousCount == 1 || vt.suspiciousCount >= 2 -> FindingSeverity.MEDIUM
          else -> FindingSeverity.LOW
        }
        val pts = when {
          vt.maliciousCount >= 5 -> 75
          vt.maliciousCount >= 2 -> 55
          vt.maliciousCount == 1 -> 30
          vt.suspiciousCount >= 2 -> 25
          else -> 15
        }
        val ev = EvidenceItem(
          source = backend,
          signal = "VirusTotal Engines Flagged",
          detail = "SHA-256 ${vt.sha256.take(16)}… flagged malicious by ${vt.maliciousCount} engine(s), suspicious by ${vt.suspiciousCount}.",
          weight = pts,
          isCorroborating = true
        )
        evidence += ev
        findings += AuditFinding(
          id = "find_${raw.packageName}_vt",
          ruleId = "RULE_VIRUSTOTAL_DETECTION",
          title = "VirusTotal Detection: ${raw.appLabel}",
          summary = "${vt.maliciousCount} malicious and ${vt.suspiciousCount} suspicious verdicts on VirusTotal.",
          category = FindingCategory.VIRUSTOTAL,
          severity = sev,
          riskPoints = pts,
          packageName = raw.packageName,
          appLabel = raw.appLabel,
          evidence = listOf(ev),
          recommendation = "Cross-check signing certificate and installer source; low single-engine hits may be false positives."
        )
      }
    }

    // Residual / Hidden / Uninstalled-for-user non-system APK (only visible via ADB/Shizuku -u)
    if (!raw.isSystemApp && raw.isHiddenOrUninstalledForUser) {
      val pts = 30
      val ev = listOf(
        EvidenceItem(
          source = backend,
          signal = "Residual / Uninstalled-For-User APK",
          detail = "Package appears under `pm list packages -u` (${raw.apkPath ?: "unknown path"}) despite being hidden or uninstalled for the active user.",
          weight = pts,
          isCorroborating = true
        )
      )
      evidence += ev
      findings += AuditFinding(
        id = "find_${raw.packageName}_residual",
        ruleId = "RULE_UNINSTALLED_RESIDUAL_APK",
        title = "Hidden / Residual Package On Disk: ${raw.appLabel}",
        summary = "Non-system APK remains staged or hidden for another user/work profile on device storage.",
        category = FindingCategory.HIDDEN_APP,
        severity = FindingSeverity.MEDIUM,
        riskPoints = pts,
        packageName = raw.packageName,
        appLabel = raw.appLabel,
        evidence = ev,
        recommendation = "Check Settings > Apps or multi-user/Secure Folder profiles to verify whether this staged APK is expected."
      )
    }

    // Hidden / Launcher-less user app with sensitive capabilities
    val isLauncherlessUserApp = !raw.isSystemApp && !raw.hasLauncherActivity
    val hasSensitiveGrants = raw.grantedDangerousPermissions.any { it in highSensitivityPermissions } ||
      raw.isActiveAccessibilityService || raw.isActiveDeviceAdmin

    if (isLauncherlessUserApp && hasSensitiveGrants) {
      val pts = 42
      val ev = listOf(
        EvidenceItem(
          source = backend,
          signal = "No Launcher Activity",
          detail = "Non-system app has no home-screen launcher icon.",
          weight = 22,
          isCorroborating = true
        ),
        EvidenceItem(
          source = backend,
          signal = "Active Sensitive Capabilities",
          detail = buildString {
            if (raw.grantedDangerousPermissions.isNotEmpty()) {
              append("Granted: ${raw.grantedDangerousPermissions.take(5).joinToString { it.substringAfterLast('.') }}. ")
            }
            if (raw.isActiveAccessibilityService) append("Active Accessibility Service. ")
            if (raw.isActiveDeviceAdmin) append("Active Device Admin.")
          },
          weight = 20,
          isCorroborating = true
        )
      )
      evidence += ev
      findings += AuditFinding(
        id = "find_${raw.packageName}_hidden",
        ruleId = "RULE_HIDDEN_SENSITIVE_APP",
        title = "Hidden Non-System App with Sensitive Access: ${raw.appLabel}",
        summary = "User-installed package has no launcher icon while holding active sensitive capabilities.",
        category = FindingCategory.HIDDEN_APP,
        severity = FindingSeverity.HIGH,
        riskPoints = pts,
        packageName = raw.packageName,
        appLabel = raw.appLabel,
        evidence = ev,
        recommendation = "Inspect why this non-system package hides its launcher entry and review its granted permissions."
      )
    }

    // Sideloaded + Debuggable or Test/Debug Certificate
    val hasDebugCert = raw.signingCerts.any { it.isDebugOrTestCert }
    if (!raw.isSystemApp && (!raw.installerTrusted || raw.isDebuggable || hasDebugCert)) {
      val reasons = mutableListOf<EvidenceItem>()
      var pts = 0
      if (raw.isDebuggable) {
        pts += 25
        reasons += EvidenceItem(backend, "android:debuggable=true", "APK allows JDWP debugger attachment and memory inspection.", 25)
      }
      if (hasDebugCert) {
        pts += 30
        reasons += EvidenceItem(backend, "Debug / Test Signing Certificate", "Signed by Android Debug or AOSP test certificate.", 30)
      }
      if (!raw.installerTrusted && (raw.isDebuggable || hasDebugCert || raw.isActiveAccessibilityService || raw.isActiveDeviceAdmin)) {
        pts += 15
        reasons += EvidenceItem(
          backend,
          "Untrusted / Sideloaded Installer",
          "Installer: ${raw.installerPackage ?: "Unknown / Manual ADB / Local APK"}.",
          15
        )
      }
      if (pts > 0) {
        evidence += reasons
        val sev = if (pts >= 45) FindingSeverity.HIGH else FindingSeverity.MEDIUM
        findings += AuditFinding(
          id = "find_${raw.packageName}_signing",
          ruleId = "RULE_SIGNING_ANOMALY",
          title = "Signing or Build Integrity Anomaly: ${raw.appLabel}",
          summary = "Non-system package exhibits debuggable flags or non-production signing certificates.",
          category = FindingCategory.SIGNING_INTEGRITY,
          severity = sev,
          riskPoints = pts,
          packageName = raw.packageName,
          appLabel = raw.appLabel,
          evidence = reasons,
          recommendation = "Confirm whether this is a local developer build. Production apps should never ship debuggable or with Android Debug keys."
        )
      }
    }

    // Active Accessibility / Device Admin held by sideloaded / non-store user app
    if (!raw.isSystemApp && (raw.isActiveAccessibilityService || raw.isActiveDeviceAdmin) && !raw.installerTrusted) {
      val pts = 35
      val ev = mutableListOf<EvidenceItem>()
      if (raw.isActiveAccessibilityService) {
        ev += EvidenceItem(backend, "Active Accessibility Service", "Can observe UI events and window content across apps.", 20)
      }
      if (raw.isActiveDeviceAdmin) {
        ev += EvidenceItem(backend, "Active Device Administrator", "Elevated device lock/policy authority makes uninstallation harder.", 15)
      }
      ev += EvidenceItem(backend, "Non-Store Origin", "Installed via ${raw.installerPackage ?: "sideload / unknown source"}.", 10)
      evidence += ev
      findings += AuditFinding(
        id = "find_${raw.packageName}_priv_surface",
        ruleId = "RULE_SIDELOADED_PRIVILEGED_SERVICE",
        title = "Sideloaded App Holds Elevated Control: ${raw.appLabel}",
        summary = "App installed outside trusted stores holds active Accessibility or Device Admin privileges.",
        category = FindingCategory.PRIVILEGE_ABUSE,
        severity = FindingSeverity.HIGH,
        riskPoints = pts,
        packageName = raw.packageName,
        appLabel = raw.appLabel,
        evidence = ev,
        recommendation = "Review Accessibility and Device Admin settings if you did not intentionally authorize this app."
      )
    }

    // Unguarded exported components on user apps
    if (!raw.isSystemApp && raw.unguardedExportedComponents.size >= 3) {
      val pts = 12
      val ev = listOf(
        EvidenceItem(
          source = backend,
          signal = "Unguarded Exported Components",
          detail = "${raw.unguardedExportedComponents.size} exported components without permission protection (e.g., ${raw.unguardedExportedComponents.take(3).joinToString()}).",
          weight = pts,
          isCorroborating = false
        )
      )
      evidence += ev
      findings += AuditFinding(
        id = "find_${raw.packageName}_exported",
        ruleId = "RULE_EXPORTED_COMPONENTS",
        title = "Exposed Component Surface: ${raw.appLabel}",
        summary = "${raw.unguardedExportedComponents.size} exported services/receivers/providers lack permission guards.",
        category = FindingCategory.COMPONENT_EXPOSURE,
        severity = FindingSeverity.LOW,
        riskPoints = pts,
        packageName = raw.packageName,
        appLabel = raw.appLabel,
        evidence = ev,
        recommendation = "Surface vulnerability note; verify app updates are current."
      )
    }

    // Sensitive Permission Cluster WITHOUT corroborating malice -> INFO ONLY (0 risk penalty)
    if (!raw.isSystemApp && raw.sensitivePermissions.size >= 4 && findings.none { it.riskPoints >= 25 }) {
      val ev = listOf(
        EvidenceItem(
          source = backend,
          signal = "Sensitive Permission Cluster (Unclassified)",
          detail = "Declares ${raw.sensitivePermissions.size} sensitive permissions (${raw.sensitivePermissions.take(5).joinToString { it.substringAfterLast('.') }}). Not classified as malware without corroborating evidence.",
          weight = 0,
          isCorroborating = false
        )
      )
      evidence += ev
      findings += AuditFinding(
        id = "find_${raw.packageName}_perm_surface",
        ruleId = "RULE_PERMISSION_SURFACE_INFO",
        title = "High-Sensitivity Permission Surface: ${raw.appLabel}",
        summary = "Requests multiple sensitive permissions; no malicious behavior or IOCs corroborated.",
        category = FindingCategory.PERMISSION_SURFACE,
        severity = FindingSeverity.INFO,
        riskPoints = 0,
        packageName = raw.packageName,
        appLabel = raw.appLabel,
        evidence = ev,
        recommendation = "Informational only. Review granted runtime permissions in Android Settings if unneeded."
      )
    }

    val totalScore = evidence.sumOf { it.weight }.coerceIn(0, 100)
    val severity = when {
      totalScore >= 75 -> FindingSeverity.CRITICAL
      totalScore >= 45 -> FindingSeverity.HIGH
      totalScore >= 20 -> FindingSeverity.MEDIUM
      totalScore >= 1 -> FindingSeverity.LOW
      else -> FindingSeverity.INFO
    }

    val (classification, classificationReason) = classifyPackage(
      raw = raw,
      matchedIocCount = matchedIocs.size,
      totalScore = totalScore,
      vtMaliciousHits = vtMaliciousHits,
      vtSuspiciousHits = vtSuspiciousHits
    )

    return ScoredPackageOutput(
      packageInfo = raw.copy(
        riskScore = totalScore,
        severity = severity,
        classification = classification,
        classificationReason = classificationReason,
        evidence = evidence
      ),
      findings = findings
    )
  }

  private fun classifyPackage(
    raw: PackageAuditInfo,
    matchedIocCount: Int,
    totalScore: Int,
    vtMaliciousHits: Int,
    vtSuspiciousHits: Int
  ): Pair<AppClassification, String> {
    val vt = raw.virusTotalSummary
    return when {
      matchedIocCount > 0 || totalScore >= 75 || vtMaliciousHits >= 2 || (vtMaliciousHits == 1 && totalScore >= 45) -> {
        val reason = when {
          matchedIocCount > 0 -> "Matched $matchedIocCount known spyware/threat IOC indicator(s)."
          vtMaliciousHits >= 2 -> "Flagged malicious by $vtMaliciousHits VirusTotal engine(s)."
          else -> "High-confidence corroborated risk indicators (score $totalScore/100)."
        }
        AppClassification.MALICIOUS to reason
      }
      totalScore >= 20 || vtMaliciousHits == 1 || vtSuspiciousHits >= 1 -> {
        val reason = when {
          vtMaliciousHits == 1 || vtSuspiciousHits >= 1 ->
            "VirusTotal flagged ${vtMaliciousHits + vtSuspiciousHits} suspicious/malicious hit(s); inspect signing and installer."
          else ->
            "Corroborated local anomalies detected (score $totalScore/100) without confirmed malware IOCs."
        }
        AppClassification.SUSPICIOUS to reason
      }
      vt?.verdict == VirusTotalVerdict.UNKNOWN_HASH -> {
        AppClassification.UNKNOWN to
          "APK SHA-256 is not indexed in VirusTotal (404). Unknown hash is never treated as safe."
      }
      !raw.isSystemApp && !raw.installerTrusted -> {
        AppClassification.UNKNOWN to
          "Installed outside trusted stores (${raw.installerPackage ?: "sideload/unknown"}) with no confirmed malware IOCs; provenance unknown."
      }
      raw.apkSha256 == null && raw.signingCerts.isEmpty() -> {
        AppClassification.UNKNOWN to
          "APK file and signing certificates were unreadable locally; provenance unknown."
      }
      raw.apkSha256 == null -> {
        AppClassification.UNVERIFIED to
          "Local metadata checks found no threats, but APK SHA-256 was not hashed (run Deep Scan to check hash IOCs)."
      }
      vt == null || vt.verdict == VirusTotalVerdict.NOT_QUERIED -> {
        AppClassification.UNVERIFIED to
          "Local offline checks passed with no threats; cloud VirusTotal reputation was not queried."
      }
      vt.verdict == VirusTotalVerdict.UNAVAILABLE -> {
        AppClassification.UNVERIFIED to
          "Local offline checks passed; VirusTotal unavailable (${vt.errorNote ?: "offline/unconfigured"}). Unavailable results never prove safety."
      }
      vt.verdict == VirusTotalVerdict.CLEAN_REPUTATION -> {
        val totalEngines = vt.harmlessCount + vt.undetectedCount
        AppClassification.VERIFIED_CLEAN to
          "Local offline audit passed and VirusTotal reported 0/$totalEngines detections."
      }
      else -> {
        AppClassification.UNVERIFIED to "Local checks passed; external reputation unverified."
      }
    }
  }

  fun auditSystemIntegrity(sys: SystemIntegrityInfo): List<AuditFinding> {
    val findings = mutableListOf<AuditFinding>()
    val backend = sys.backendUsed

    if (sys.buildTags.contains("test-keys", ignoreCase = true) || sys.buildTags.contains("dev-keys", ignoreCase = true)) {
      val ev = listOf(
        EvidenceItem(backend, "Non-Release Build Tags", "ro.build.tags = ${sys.buildTags}", 40)
      )
      findings += AuditFinding(
        id = "find_sys_build_tags",
        ruleId = "RULE_SYS_TEST_KEYS",
        title = "Firmware Signed with Test/Dev Keys",
        summary = "System build tags report '${sys.buildTags}' instead of 'release-keys'.",
        category = FindingCategory.SYSTEM_FIRMWARE,
        severity = FindingSeverity.HIGH,
        riskPoints = 40,
        evidence = ev,
        recommendation = "Verify whether you are running a custom ROM. Official Samsung/OEM firmware always reports release-keys."
      )
    }

    if (sys.verifiedBootState != null && !sys.verifiedBootState.equals("green", ignoreCase = true)) {
      val sev = if (sys.verifiedBootState.equals("orange", ignoreCase = true) || sys.verifiedBootState.equals("red", ignoreCase = true)) {
        FindingSeverity.HIGH
      } else FindingSeverity.MEDIUM
      val pts = if (sev == FindingSeverity.HIGH) 45 else 25
      val ev = listOf(
        EvidenceItem(backend, "Verified Boot State", "ro.boot.verifiedbootstate = ${sys.verifiedBootState}, flash.locked = ${sys.flashLocked ?: "unknown"}", pts)
      )
      findings += AuditFinding(
        id = "find_sys_verified_boot",
        ruleId = "RULE_SYS_VERIFIED_BOOT",
        title = "Bootloader / Verified Boot Not Green (${sys.verifiedBootState})",
        summary = "Android Verified Boot state is '${sys.verifiedBootState}', indicating unlocked or modified boot images.",
        category = FindingCategory.SYSTEM_FIRMWARE,
        severity = sev,
        riskPoints = pts,
        evidence = ev,
        recommendation = "If you did not intentionally unlock the bootloader, inspect firmware integrity immediately."
      )
    } else if (sys.flashLocked == "0") {
      val ev = listOf(
        EvidenceItem(backend, "Bootloader Unlocked", "ro.boot.flash.locked = 0", 45)
      )
      findings += AuditFinding(
        id = "find_sys_bootloader_unlocked",
        ruleId = "RULE_SYS_BOOTLOADER_UNLOCKED",
        title = "Device Bootloader Unlocked",
        summary = "Hardware property ro.boot.flash.locked=0 reports an unlocked bootloader.",
        category = FindingCategory.SYSTEM_FIRMWARE,
        severity = FindingSeverity.HIGH,
        riskPoints = 45,
        evidence = ev,
        recommendation = "Verify whether bootloader unlocking was intentional."
      )
    }

    if (sys.selinuxMode != null && sys.selinuxMode.equals("Permissive", ignoreCase = true)) {
      val ev = listOf(EvidenceItem(backend, "SELinux Permissive", "getenforce returned Permissive", 55))
      findings += AuditFinding(
        id = "find_sys_selinux",
        ruleId = "RULE_SYS_SELINUX_PERMISSIVE",
        title = "SELinux Enforcing Disabled (Permissive)",
        summary = "Mandatory Access Control is not enforcing kernel security policies.",
        category = FindingCategory.SYSTEM_FIRMWARE,
        severity = FindingSeverity.CRITICAL,
        riskPoints = 55,
        evidence = ev,
        recommendation = "Stock Android 11+ and Samsung One UI devices must run in Enforcing mode."
      )
    }

    if (sys.isSamsungDevice && sys.knoxWarrantyBit == "1") {
      val ev = listOf(EvidenceItem(backend, "Knox Warranty Bit Tripped", "ro.boot.warranty_bit = 1 (0x1)", 35))
      findings += AuditFinding(
        id = "find_sys_knox_tripped",
        ruleId = "RULE_SYS_KNOX_WARRANTY",
        title = "Samsung Knox Warranty Bit Tripped (0x1)",
        summary = "Hardware e-fuse indicates unofficial boot, recovery, or kernel was previously flashed.",
        category = FindingCategory.SYSTEM_FIRMWARE,
        severity = FindingSeverity.HIGH,
        riskPoints = 35,
        evidence = ev,
        recommendation = "Confirm prior device ownership and firmware history. Knox fuse tripping is irreversible."
      )
    }

    if (sys.adbEnabled == true) {
      val ev = listOf(EvidenceItem(backend, "ADB Debugging Active", "USB or Wireless Debugging is currently enabled.", 0, isCorroborating = false))
      findings += AuditFinding(
        id = "find_sys_adb_active",
        ruleId = "RULE_SYS_ADB_ENABLED",
        title = "Developer Debugging Currently Enabled",
        summary = "ADB / Wireless Debugging is active (expected while running elevated Sentinel Audit checks).",
        category = FindingCategory.SYSTEM_FIRMWARE,
        severity = FindingSeverity.INFO,
        riskPoints = 0,
        evidence = ev,
        recommendation = "Disable Wireless Debugging in Developer Options after finishing your audit."
      )
    }

    return findings
  }

  fun auditNetworkAndCerts(
    net: NetworkAndCertInfo,
    iocs: List<IocIndicator>
  ): List<AuditFinding> {
    val findings = mutableListOf<AuditFinding>()
    val backend = net.backendUsed

    if (net.userCaCerts.isNotEmpty()) {
      val pts = 45
      val ev = net.userCaCerts.map {
        EvidenceItem(backend, "User-Installed Root CA", "${it.subjectDn} (SHA-256: ${it.sha256.take(16)}…)", pts)
      }
      findings += AuditFinding(
        id = "find_net_user_ca",
        ruleId = "RULE_USER_CA_CERT",
        title = "${net.userCaCerts.size} User-Installed CA Certificate(s) Detected",
        summary = "Custom trusted CA certificates allow TLS traffic interception (MITM) for apps that trust user certs.",
        category = FindingCategory.NETWORK_CERT,
        severity = FindingSeverity.HIGH,
        riskPoints = pts,
        evidence = ev,
        recommendation = "Open Settings > Security > Encryption & credentials > Trusted credentials > User and remove unrecognized CAs."
      )
    }

    if (net.activeVpns.isNotEmpty()) {
      val ev = net.activeVpns.map {
        EvidenceItem(backend, "Active VPN Interface", "${it.interfaceName} (${it.transportDescription})", 0, isCorroborating = false)
      }
      findings += AuditFinding(
        id = "find_net_vpn",
        ruleId = "RULE_ACTIVE_VPN",
        title = "Active VPN Tunnel Detected",
        summary = "${net.activeVpns.size} VPN interface(s) currently routing device traffic.",
        category = FindingCategory.NETWORK_CERT,
        severity = FindingSeverity.INFO,
        riskPoints = 0,
        evidence = ev,
        recommendation = "Verify you recognize the active VPN app in Settings > Network > VPN."
      )
    }

    if (!net.httpProxy.isNullOrBlank()) {
      val ev = listOf(EvidenceItem(backend, "Global HTTP Proxy Set", net.httpProxy, 25))
      findings += AuditFinding(
        id = "find_net_proxy",
        ruleId = "RULE_HTTP_PROXY",
        title = "Global HTTP Proxy Configured (${net.httpProxy})",
        summary = "Device network settings specify an HTTP proxy which may redirect web traffic.",
        category = FindingCategory.NETWORK_CERT,
        severity = FindingSeverity.MEDIUM,
        riskPoints = 25,
        evidence = ev,
        recommendation = "Verify proxy settings in Wi-Fi / Network settings if unintended."
      )
    }

    val iocConns = net.activeConnections.filter { conn ->
      conn.matchedIoc != null || iocs.any { ioc ->
        (ioc.type == IocType.IP_ADDRESS && conn.remoteAddress.contains(ioc.value)) ||
          (ioc.type == IocType.DOMAIN && conn.remoteAddress.contains(ioc.value, ignoreCase = true))
      }
    }
    if (iocConns.isNotEmpty()) {
      val ev = iocConns.map {
        EvidenceItem(backend, "Socket Matched IOC", "${it.protocol} -> ${it.remoteAddress} (${it.processInfo})", 70)
      }
      findings += AuditFinding(
        id = "find_net_ioc_socket",
        ruleId = "RULE_NETWORK_IOC_SOCKET",
        title = "Active Network Connection Matched Spyware IOC",
        summary = "${iocConns.size} active socket(s) matched known threat IP/domain indicators.",
        category = FindingCategory.IOC_MATCH,
        severity = FindingSeverity.CRITICAL,
        riskPoints = 70,
        evidence = ev,
        recommendation = "Disconnect from the network, export the forensic report, and identify the owning process."
      )
    }

    return findings
  }

  fun auditPrivilegeSurface(
    surface: PrivilegeSurfaceInfo,
    packages: List<PackageAuditInfo>
  ): List<AuditFinding> {
    val pkgMap = packages.associateBy { it.packageName }
    val findings = mutableListOf<AuditFinding>()
    val enabledNonSystemAccessibility = surface.accessibilityServices.filter { it.isEnabled && !it.isSystemApp }
    enabledNonSystemAccessibility.forEach { svc ->
      val pkg = pkgMap[svc.packageName]
      if (pkg != null && pkg.installerTrusted) {
        // Store-installed app with accessibility is informational unless corroborated elsewhere
        findings += AuditFinding(
          id = "find_acc_info_${svc.packageName}",
          ruleId = "RULE_ACCESSIBILITY_ACTIVE_INFO",
          title = "Accessibility Service Active: ${pkg.appLabel}",
          summary = "Store-installed app has an enabled Accessibility Service (${svc.serviceName.substringAfterLast('.')}).",
          category = FindingCategory.PRIVILEGE_ABUSE,
          severity = FindingSeverity.LOW,
          riskPoints = 10,
          packageName = svc.packageName,
          appLabel = pkg.appLabel,
          evidence = listOf(
            EvidenceItem(
              surface.backendUsed,
              "Enabled Accessibility Service",
              "Window content retrieval: ${svc.canRetrieveWindowContent}",
              10,
              isCorroborating = false
            )
          ),
          recommendation = "Periodically audit enabled Accessibility Services in Android Settings."
        )
      }
    }
    return findings
  }

  fun applyAllowlist(
    findings: List<AuditFinding>,
    allowlist: List<AllowlistRule>,
    packages: List<PackageAuditInfo>
  ): List<AuditFinding> {
    val pkgHashes = packages.associate { it.packageName to it.apkSha256 }
    return findings.map { finding ->
      val matchingRule = allowlist.firstOrNull { rule ->
        val pkgMatch = finding.packageName != null && rule.packageName.equals(finding.packageName, ignoreCase = true)
        val ruleMatch = rule.ruleId == null || rule.ruleId == finding.ruleId
        val hashMatch = rule.apkSha256 == null || pkgHashes[finding.packageName]?.equals(rule.apkSha256, ignoreCase = true) == true
        pkgMatch && ruleMatch && hashMatch
      }
      if (matchingRule != null) {
        finding.copy(
          isFalsePositiveSuppressed = true,
          suppressionReason = matchingRule.reason
        )
      } else {
        finding
      }
    }
  }

  fun computeOverallPosture(findings: List<AuditFinding>): Pair<Int, FindingSeverity> {
    val active = findings.filterNot { it.isFalsePositiveSuppressed }
    if (active.isEmpty()) return 0 to FindingSeverity.INFO
    val top = active.maxOf { it.riskPoints }
    val additional = active.sortedByDescending { it.riskPoints }.drop(1).take(4).sumOf { it.riskPoints / 4 }
    val score = (top + additional).coerceIn(0, 100)
    val sev = when {
      active.any { it.severity == FindingSeverity.CRITICAL } || score >= 75 -> FindingSeverity.CRITICAL
      active.any { it.severity == FindingSeverity.HIGH } || score >= 45 -> FindingSeverity.HIGH
      active.any { it.severity == FindingSeverity.MEDIUM } || score >= 20 -> FindingSeverity.MEDIUM
      active.any { it.severity == FindingSeverity.LOW } || score >= 1 -> FindingSeverity.LOW
      else -> FindingSeverity.INFO
    }
    return score to sev
  }
}
