package com.example.domain.model

import kotlinx.serialization.Serializable

@Serializable
enum class ScanMode(val label: String, val subtitle: String) {
  QUICK(
    label = "Quick Scan",
    subtitle = "User apps, accessibility, device admins, certs, VPNs & system posture"
  ),
  DEEP(
    label = "Deep Scan",
    subtitle = "All packages (incl. hidden & system), APK SHA-256, components, sockets & full IOC match"
  ),
  CUSTOM(
    label = "Custom Scan",
    subtitle = "Choose specific audit modules and hashing depth"
  )
}

@Serializable
data class CustomScanConfig(
  val includeSystemPackages: Boolean = false,
  val computeApkSha256: Boolean = true,
  val inspectExportedComponents: Boolean = true,
  val auditPrivilegeSurface: Boolean = true,
  val auditSystemIntegrity: Boolean = true,
  val auditNetworkAndCerts: Boolean = true,
  val queryVirusTotalForSuspicious: Boolean = false
)

@Serializable
enum class PrivilegeBackend(val displayName: String, val badge: String) {
  NATIVE("Native Android API", "NATIVE"),
  ADB_WIRELESS("Wireless ADB (libadb)", "ADB"),
  SHIZUKU("Shizuku Privileged", "SHIZUKU")
}

@Serializable
enum class CapabilityStatus {
  SUPPORTED,
  LIMITED_NATIVE,
  INACCESSIBLE,
  UNSUPPORTED
}

@Serializable
data class CapabilityReportItem(
  val checkId: String,
  val title: String,
  val category: String,
  val status: CapabilityStatus,
  val backendUsed: PrivilegeBackend,
  val detail: String,
  val unlockHint: String? = null
)

@Serializable
enum class FindingSeverity(val label: String, val rank: Int) {
  CRITICAL("Critical", 4),
  HIGH("High", 3),
  MEDIUM("Medium", 2),
  LOW("Low", 1),
  INFO("Info", 0)
}

@Serializable
enum class FindingCategory(val label: String) {
  IOC_MATCH("Spyware IOC Match"),
  VIRUSTOTAL("VirusTotal Intel"),
  HIDDEN_APP("Hidden / Stealth App"),
  SIGNING_INTEGRITY("APK Signing & Build"),
  PRIVILEGE_ABUSE("Accessibility & Admin"),
  COMPONENT_EXPOSURE("Exported Components"),
  SYSTEM_FIRMWARE("Firmware & Knox"),
  NETWORK_CERT("Network & Certificates"),
  PERMISSION_SURFACE("Permission Surface")
}

@Serializable
data class EvidenceItem(
  val source: PrivilegeBackend,
  val signal: String,
  val detail: String,
  val weight: Int,
  val isCorroborating: Boolean = true
)

@Serializable
data class AuditFinding(
  val id: String,
  val ruleId: String,
  val title: String,
  val summary: String,
  val category: FindingCategory,
  val severity: FindingSeverity,
  val riskPoints: Int,
  val packageName: String? = null,
  val appLabel: String? = null,
  val evidence: List<EvidenceItem>,
  val recommendation: String,
  val isFalsePositiveSuppressed: Boolean = false,
  val suppressionReason: String? = null
)

@Serializable
data class SigningCertInfo(
  val sha256: String,
  val subjectDn: String,
  val issuerDn: String,
  val serialNumber: String,
  val notBeforeEpochMs: Long,
  val notAfterEpochMs: Long,
  val isDebugOrTestCert: Boolean,
  val isSelfSigned: Boolean
)

@Serializable
enum class VirusTotalVerdict(val label: String) {
  NOT_QUERIED("Not Queried"),
  UNAVAILABLE("Unavailable"),
  UNKNOWN_HASH("Unknown Hash"),
  CLEAN_REPUTATION("0 Detections"),
  SUSPICIOUS("Suspicious"),
  MALICIOUS("Malicious")
}

@Serializable
enum class AppClassification(val label: String) {
  MALICIOUS("Malicious"),
  SUSPICIOUS("Suspicious"),
  UNKNOWN("Unknown"),
  UNVERIFIED("Unverified"),
  VERIFIED_CLEAN("Verified (0/N)")
}

@Serializable
data class VirusTotalSummary(
  val sha256: String,
  val maliciousCount: Int,
  val suspiciousCount: Int,
  val harmlessCount: Int,
  val undetectedCount: Int,
  val permalink: String,
  val queriedAtEpochMs: Long,
  val verdict: VirusTotalVerdict = VirusTotalVerdict.UNAVAILABLE,
  val fromCache: Boolean = false,
  val errorNote: String? = null
)

@Serializable
data class PackageAuditInfo(
  val packageName: String,
  val appLabel: String,
  val versionName: String,
  val versionCode: Long,
  val uid: Int,
  val isSystemApp: Boolean,
  val isUpdatedSystemApp: Boolean,
  val isEnabled: Boolean,
  val isHiddenOrUninstalledForUser: Boolean,
  val hasLauncherActivity: Boolean,
  val installerPackage: String?,
  val installerTrusted: Boolean,
  val targetSdk: Int,
  val minSdk: Int,
  val isDebuggable: Boolean,
  val isTestOnly: Boolean,
  val apkPath: String?,
  val apkSizeBytes: Long,
  val apkSha256: String?,
  val firstInstallTimeMs: Long,
  val lastUpdateTimeMs: Long,
  val signingCerts: List<SigningCertInfo>,
  val requestedPermissions: List<String>,
  val grantedDangerousPermissions: List<String>,
  val sensitivePermissions: List<String>,
  val unguardedExportedComponents: List<String>,
  val isActiveAccessibilityService: Boolean,
  val isActiveDeviceAdmin: Boolean,
  val isRunningBackgroundService: Boolean,
  val riskScore: Int,
  val severity: FindingSeverity,
  val classification: AppClassification = AppClassification.UNVERIFIED,
  val classificationReason: String = "Local scan only; cloud reputation unverified.",
  val evidence: List<EvidenceItem>,
  val virusTotalSummary: VirusTotalSummary? = null,
  val inspectedBy: PrivilegeBackend
)

@Serializable
data class SystemIntegrityInfo(
  val deviceModel: String,
  val manufacturer: String,
  val androidVersion: String,
  val sdkInt: Int,
  val securityPatch: String,
  val buildFingerprint: String,
  val buildTags: String,
  val verifiedBootState: String?,
  val flashLocked: String?,
  val vbmetaState: String?,
  val selinuxMode: String?,
  val isSamsungDevice: Boolean,
  val knoxWarrantyBit: String?,
  val knoxSupportVersion: String?,
  val samsungAutoBlockerState: String?,
  val cscSalesCode: String?,
  val adbEnabled: Boolean?,
  val wirelessAdbEnabled: Boolean?,
  val developerOptionsEnabled: Boolean?,
  val deviceEncrypted: Boolean,
  val backendUsed: PrivilegeBackend,
  val inaccessibleFields: List<String>
)

@Serializable
data class UserCaCertInfo(
  val alias: String,
  val subjectDn: String,
  val issuerDn: String,
  val sha256: String,
  val source: String
)

@Serializable
data class ActiveVpnInfo(
  val interfaceName: String,
  val transportDescription: String,
  val ownerPackage: String?
)

@Serializable
data class NetworkConnectionEntry(
  val protocol: String,
  val localAddress: String,
  val remoteAddress: String,
  val state: String,
  val processInfo: String,
  val matchedIoc: String? = null
)

@Serializable
data class NetworkAndCertInfo(
  val activeVpns: List<ActiveVpnInfo>,
  val userCaCerts: List<UserCaCertInfo>,
  val privateDnsMode: String?,
  val privateDnsSpecifier: String?,
  val httpProxy: String?,
  val activeConnections: List<NetworkConnectionEntry>,
  val connectionsAccessible: Boolean,
  val connectionsInaccessibleReason: String?,
  val backendUsed: PrivilegeBackend
)

@Serializable
data class AccessibilityEntry(
  val id: String,
  val packageName: String,
  val serviceName: String,
  val isEnabled: Boolean,
  val canRetrieveWindowContent: Boolean,
  val isSystemApp: Boolean
)

@Serializable
data class DeviceAdminEntry(
  val componentName: String,
  val packageName: String,
  val isActive: Boolean,
  val isProfileOrDeviceOwner: Boolean,
  val isSystemApp: Boolean
)

@Serializable
data class RunningServiceEntry(
  val packageName: String,
  val serviceClass: String,
  val pid: Int?,
  val uid: Int?,
  val isForeground: Boolean
)

@Serializable
data class PrivilegeSurfaceInfo(
  val accessibilityServices: List<AccessibilityEntry>,
  val deviceAdmins: List<DeviceAdminEntry>,
  val runningServices: List<RunningServiceEntry>,
  val runningServicesAccessible: Boolean,
  val runningServicesNote: String?,
  val backendUsed: PrivilegeBackend
)

@Serializable
data class ScanReport(
  val scanId: String,
  val startedAtEpochMs: Long,
  val finishedAtEpochMs: Long,
  val mode: ScanMode,
  val primaryBackend: PrivilegeBackend,
  val overallRiskScore: Int,
  val overallSeverity: FindingSeverity,
  val totalPackagesAudited: Int,
  val hiddenPackagesCount: Int,
  val sideloadedPackagesCount: Int,
  val suppressedFindingsCount: Int,
  val packages: List<PackageAuditInfo>,
  val findings: List<AuditFinding>,
  val systemIntegrity: SystemIntegrityInfo?,
  val networkAndCerts: NetworkAndCertInfo?,
  val privilegeSurface: PrivilegeSurfaceInfo?,
  val capabilities: List<CapabilityReportItem>
)

@Serializable
data class AllowlistRule(
  val id: String,
  val packageName: String,
  val apkSha256: String? = null,
  val ruleId: String? = null,
  val reason: String,
  val createdAtEpochMs: Long
)
