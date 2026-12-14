package com.example.domain.scanner

import com.example.data.remote.VirusTotalRepository
import com.example.domain.ioc.IocIndicator
import com.example.domain.model.AllowlistRule
import com.example.domain.model.AuditFinding
import com.example.domain.model.CapabilityReportItem
import com.example.domain.model.CapabilityStatus
import com.example.domain.model.CustomScanConfig
import com.example.domain.model.PrivilegeBackend
import com.example.domain.model.ScanMode
import com.example.domain.model.ScanReport
import com.example.domain.scoring.RiskScoringEngine
import java.util.UUID
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

data class ScanProgress(
  val phase: String,
  val detail: String,
  val fraction: Float
)

class ScanEngine(
  private val packageAuditor: PackageAuditor,
  private val systemAuditor: SystemIntegrityAuditor,
  private val networkAuditor: NetworkAndCertAuditor,
  private val privilegeAuditor: PrivilegeSurfaceAuditor,
  private val virusTotalRepository: VirusTotalRepository
) {

  suspend fun runScan(
    mode: ScanMode,
    customConfig: CustomScanConfig,
    iocs: List<IocIndicator>,
    allowlist: List<AllowlistRule>,
    preferredExecutor: ShellExecutor?,
    vtOptInEnabled: Boolean,
    onProgress: suspend (ScanProgress) -> Unit
  ): ScanReport = withContext(Dispatchers.IO) {
    val startedAt = System.currentTimeMillis()
    val activeExecutor = if (preferredExecutor != null && preferredExecutor.isReady()) preferredExecutor else null
    val primaryBackend = activeExecutor?.backend ?: PrivilegeBackend.NATIVE

    val effectiveConfig = when (mode) {
      ScanMode.QUICK -> CustomScanConfig(
        includeSystemPackages = false,
        computeApkSha256 = false,
        inspectExportedComponents = false,
        auditPrivilegeSurface = true,
        auditSystemIntegrity = true,
        auditNetworkAndCerts = true,
        queryVirusTotalForSuspicious = false
      )
      ScanMode.DEEP -> CustomScanConfig(
        includeSystemPackages = true,
        computeApkSha256 = true,
        inspectExportedComponents = true,
        auditPrivilegeSurface = true,
        auditSystemIntegrity = true,
        auditNetworkAndCerts = true,
        queryVirusTotalForSuspicious = vtOptInEnabled
      )
      ScanMode.CUSTOM -> customConfig.copy(
        queryVirusTotalForSuspicious = customConfig.queryVirusTotalForSuspicious && vtOptInEnabled
      )
    }

    onProgress(ScanProgress("Privilege Surface", "Inspecting accessibility & device administrators…", 0.08f))
    val privilegeSurface = if (effectiveConfig.auditPrivilegeSurface) {
      privilegeAuditor.audit(activeExecutor)
    } else null

    val runningPkgs = privilegeSurface?.runningServices?.map { it.packageName }?.toSet().orEmpty()

    onProgress(ScanProgress("Installed Packages", "Auditing installed & hidden packages…", 0.18f))
    val (auditedPackagesRaw, hiddenElevatedCount) = packageAuditor.auditPackages(
      includeSystem = effectiveConfig.includeSystemPackages,
      computeSha256 = effectiveConfig.computeApkSha256,
      inspectComponents = effectiveConfig.inspectExportedComponents,
      accessibilityServices = privilegeSurface?.accessibilityServices.orEmpty(),
      deviceAdmins = privilegeSurface?.deviceAdmins.orEmpty(),
      runningServicePackages = runningPkgs,
      iocs = iocs,
      executor = activeExecutor,
      onProgress = { checked, total, label ->
        val frac = 0.18f + (0.48f * (checked.toFloat() / total.coerceAtLeast(1)))
        onProgress(ScanProgress("Packages ($checked/$total)", label, frac))
      }
    )

    // Optional VirusTotal lookup ONLY for suspicious/untrusted packages with SHA-256 when user opted in and configured a key
    val packagesWithVt = if (effectiveConfig.queryVirusTotalForSuspicious && virusTotalRepository.isKeyConfigured()) {
      onProgress(ScanProgress("VirusTotal Intel", "Checking suspicious APK hashes…", 0.70f))
      val candidates = auditedPackagesRaw
        .filter { !it.isSystemApp && it.apkSha256 != null && (it.riskScore >= 20 || !it.installerTrusted) }
        .take(4)
      val vtMap = mutableMapOf<String, com.example.domain.model.VirusTotalSummary>()
      for (pkg in candidates) {
        val sha = pkg.apkSha256 ?: continue
        vtMap[pkg.packageName] = virusTotalRepository.lookupSha256(sha)
      }
      auditedPackagesRaw.map { pkg ->
        val vt = vtMap[pkg.packageName]
        if (vt != null) pkg.copy(virusTotalSummary = vt) else pkg
      }
    } else auditedPackagesRaw

    // Re-score packages cleanly so findings include VT + all offline rules
    val scoredOutputs = packagesWithVt.map { RiskScoringEngine.scorePackage(it, iocs) }
    val finalPackages = scoredOutputs.map { it.packageInfo }

    onProgress(ScanProgress("Firmware & Knox", "Checking bootloader, SELinux & Samsung Knox…", 0.78f))
    val systemIntegrity = if (effectiveConfig.auditSystemIntegrity) {
      systemAuditor.audit(activeExecutor)
    } else null

    onProgress(ScanProgress("Network & Certs", "Auditing user CA certs, VPNs & sockets…", 0.90f))
    val networkCerts = if (effectiveConfig.auditNetworkAndCerts) {
      networkAuditor.audit(iocs, activeExecutor)
    } else null

    val rawFindings = mutableListOf<AuditFinding>()
    scoredOutputs.forEach { rawFindings += it.findings }
    if (systemIntegrity != null) rawFindings += RiskScoringEngine.auditSystemIntegrity(systemIntegrity)
    if (networkCerts != null) rawFindings += RiskScoringEngine.auditNetworkAndCerts(networkCerts, iocs)
    if (privilegeSurface != null) rawFindings += RiskScoringEngine.auditPrivilegeSurface(privilegeSurface, finalPackages)

    val processedFindings = RiskScoringEngine.applyAllowlist(rawFindings, allowlist, finalPackages)
      .sortedWith(compareBy<AuditFinding> { it.isFalsePositiveSuppressed }.thenByDescending { it.severity.rank }.thenByDescending { it.riskPoints })

    val (overallScore, overallSev) = RiskScoringEngine.computeOverallPosture(processedFindings)
    val capabilities = buildCapabilityMatrix(
      primaryBackend = primaryBackend,
      config = effectiveConfig,
      sys = systemIntegrity,
      net = networkCerts,
      priv = privilegeSurface,
      vtOptIn = vtOptInEnabled
    )

    onProgress(ScanProgress("Finalizing", "Building forensic audit report…", 1.0f))

    ScanReport(
      scanId = UUID.randomUUID().toString().take(8).uppercase(),
      startedAtEpochMs = startedAt,
      finishedAtEpochMs = System.currentTimeMillis(),
      mode = mode,
      primaryBackend = primaryBackend,
      overallRiskScore = overallScore,
      overallSeverity = overallSev,
      totalPackagesAudited = finalPackages.size,
      hiddenPackagesCount = finalPackages.count { !it.isSystemApp && (!it.hasLauncherActivity || it.isHiddenOrUninstalledForUser) },
      sideloadedPackagesCount = finalPackages.count { !it.isSystemApp && !it.installerTrusted },
      suppressedFindingsCount = processedFindings.count { it.isFalsePositiveSuppressed },
      packages = finalPackages,
      findings = processedFindings,
      systemIntegrity = systemIntegrity,
      networkAndCerts = networkCerts,
      privilegeSurface = privilegeSurface,
      capabilities = capabilities
    )
  }

  private fun buildCapabilityMatrix(
    primaryBackend: PrivilegeBackend,
    config: CustomScanConfig,
    sys: com.example.domain.model.SystemIntegrityInfo?,
    net: com.example.domain.model.NetworkAndCertInfo?,
    priv: com.example.domain.model.PrivilegeSurfaceInfo?,
    vtOptIn: Boolean
  ): List<CapabilityReportItem> {
    val elevated = primaryBackend != PrivilegeBackend.NATIVE
    return listOf(
      CapabilityReportItem(
        checkId = "cap_packages",
        title = "Installed Packages, Signatures & Permissions",
        category = "Packages",
        status = CapabilityStatus.SUPPORTED,
        backendUsed = primaryBackend,
        detail = if (elevated) "Full PM + elevated 'pm list packages -u -f -i' hidden/uninstalled detection." else "Native PackageManager audit; hidden uninstalled-for-user packages require ADB/Shizuku."
      ),
      CapabilityReportItem(
        checkId = "cap_sha256",
        title = "APK SHA-256 Hashing & IOC Matching",
        category = "Packages",
        status = if (config.computeApkSha256) CapabilityStatus.SUPPORTED else CapabilityStatus.LIMITED_NATIVE,
        backendUsed = PrivilegeBackend.NATIVE,
        detail = if (config.computeApkSha256) "Readable APK binaries hashed with SHA-256 locally." else "Skipped in Quick Scan for speed; enable Deep or Custom Scan to hash APKs."
      ),
      CapabilityReportItem(
        checkId = "cap_acc_admin",
        title = "Accessibility Services & Device Admins",
        category = "Privilege Surface",
        status = CapabilityStatus.SUPPORTED,
        backendUsed = primaryBackend,
        detail = "Audited via AccessibilityManager & DevicePolicyManager."
      ),
      CapabilityReportItem(
        checkId = "cap_bg_services",
        title = "Live Background Services Across Apps",
        category = "Privilege Surface",
        status = if (priv?.runningServicesAccessible == true) CapabilityStatus.SUPPORTED else CapabilityStatus.INACCESSIBLE,
        backendUsed = primaryBackend,
        detail = priv?.runningServicesNote ?: "Audited via 'dumpsys activity services'.",
        unlockHint = if (!elevated) "Connect Wireless ADB or Shizuku" else null
      ),
      CapabilityReportItem(
        checkId = "cap_bootloader_selinux",
        title = "Bootloader, Verified Boot & SELinux Mode",
        category = "Firmware & Knox",
        status = if (sys?.verifiedBootState != null && sys.selinuxMode != null) CapabilityStatus.SUPPORTED else CapabilityStatus.LIMITED_NATIVE,
        backendUsed = primaryBackend,
        detail = if (sys?.inaccessibleFields?.isNotEmpty() == true) {
          "Some hardware/SELinux properties inaccessible: ${sys.inaccessibleFields.joinToString()}"
        } else {
          "Verified Boot, flash lock, and SELinux enforcing state verified."
        },
        unlockHint = if (!elevated) "Connect Wireless ADB or Shizuku" else null
      ),
      CapabilityReportItem(
        checkId = "cap_knox",
        title = "Samsung Knox Warranty Bit & Auto Blocker",
        category = "Firmware & Knox",
        status = when {
          sys?.isSamsungDevice == false -> CapabilityStatus.UNSUPPORTED
          sys?.knoxWarrantyBit != null -> CapabilityStatus.SUPPORTED
          else -> CapabilityStatus.LIMITED_NATIVE
        },
        backendUsed = primaryBackend,
        detail = when {
          sys?.isSamsungDevice == false -> "Device manufacturer is ${sys.manufacturer}; Samsung Knox checks apply only to Samsung Galaxy devices."
          sys?.knoxWarrantyBit != null -> "Knox warranty_bit=${sys.knoxWarrantyBit}, Auto Blocker=${sys.samsungAutoBlockerState ?: "checked"}."
          else -> "Samsung device detected; elevated ADB/Shizuku needed to read Knox fuse & Auto Blocker settings."
        },
        unlockHint = if (sys?.isSamsungDevice == true && !elevated) "Connect Wireless ADB or Shizuku" else null
      ),
      CapabilityReportItem(
        checkId = "cap_certs_vpn",
        title = "User CA Certificates & Active VPNs",
        category = "Network & Certs",
        status = CapabilityStatus.SUPPORTED,
        backendUsed = PrivilegeBackend.NATIVE,
        detail = "Audited via AndroidCAStore KeyStore and ConnectivityManager."
      ),
      CapabilityReportItem(
        checkId = "cap_sockets",
        title = "Active Network Sockets & Process Mapping",
        category = "Network & Certs",
        status = if (net?.connectionsAccessible == true) CapabilityStatus.SUPPORTED else CapabilityStatus.INACCESSIBLE,
        backendUsed = primaryBackend,
        detail = net?.connectionsInaccessibleReason ?: "Live TCP/UDP sockets parsed via ss / /proc/net and matched against IOCs.",
        unlockHint = if (!elevated) "Connect Wireless ADB or Shizuku" else null
      ),
      CapabilityReportItem(
        checkId = "cap_virustotal",
        title = "VirusTotal v3 SHA-256 Hash Lookup (Optional)",
        category = "Threat Intel",
        status = when {
          !vtOptIn -> CapabilityStatus.LIMITED_NATIVE
          !virusTotalRepository.isKeyConfigured() -> CapabilityStatus.LIMITED_NATIVE
          else -> CapabilityStatus.SUPPORTED
        },
        backendUsed = PrivilegeBackend.NATIVE,
        detail = when {
          !vtOptIn -> "Disabled by default for strict local-only privacy. Local scanning is unaffected; enable in Settings if desired."
          !virusTotalRepository.isKeyConfigured() -> "Optional API key not configured in Settings. Local scanning completed without VirusTotal."
          else -> "Optional cached & rate-limited SHA-256 lookups enabled for suspicious non-system packages."
        }
      )
    )
  }
}
