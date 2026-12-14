package com.example.domain.scanner

import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.content.pm.PermissionInfo
import android.os.Build
import com.example.domain.ioc.IocIndicator
import com.example.domain.model.AccessibilityEntry
import com.example.domain.model.DeviceAdminEntry
import com.example.domain.model.PackageAuditInfo
import com.example.domain.model.PrivilegeBackend
import com.example.domain.model.SigningCertInfo
import com.example.domain.scoring.RiskScoringEngine
import java.io.ByteArrayInputStream
import java.io.File
import java.io.FileInputStream
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext

class PackageAuditor(private val context: Context) {

  private val aospTestKeySha256 = "a40da80a59d170caa950cf15c18c454d47a39b26989d8b640ecd745ba71bf5dc"

  suspend fun auditPackages(
    includeSystem: Boolean,
    computeSha256: Boolean,
    inspectComponents: Boolean,
    accessibilityServices: List<AccessibilityEntry>,
    deviceAdmins: List<DeviceAdminEntry>,
    runningServicePackages: Set<String>,
    iocs: List<IocIndicator>,
    executor: ShellExecutor?,
    onProgress: suspend (checked: Int, total: Int, currentLabel: String) -> Unit
  ): Pair<List<PackageAuditInfo>, Int> = withContext(Dispatchers.IO) {
    val pm = context.packageManager
    val flags = PackageManager.GET_PERMISSIONS or
      (if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) PackageManager.GET_SIGNING_CERTIFICATES else @Suppress("DEPRECATION") PackageManager.GET_SIGNATURES) or
      (if (inspectComponents) {
        PackageManager.GET_ACTIVITIES or PackageManager.GET_SERVICES or PackageManager.GET_RECEIVERS or PackageManager.GET_PROVIDERS
      } else 0)

    val nativePackages = runCatching {
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(flags.toLong()))
      } else {
        @Suppress("DEPRECATION")
        pm.getInstalledPackages(flags)
      }
    }.getOrDefault(emptyList())

    // Launcher-capable packages
    val launcherIntent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
    val launcherPackages = runCatching {
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        pm.queryIntentActivities(launcherIntent, PackageManager.ResolveInfoFlags.of(0L))
      } else {
        @Suppress("DEPRECATION")
        pm.queryIntentActivities(launcherIntent, 0)
      }.mapNotNull { it.activityInfo?.packageName }.toSet()
    }.getOrDefault(emptySet())

    // If ADB or Shizuku is active, inspect `pm list packages -u -f -i` to catch hidden / uninstalled-for-user packages
    val elevatedPackageMap = mutableMapOf<String, ElevatedPkgMeta>()
    val backendUsed = if (executor != null && executor.isReady()) {
      val res = executor.execReadOnly("pm list packages -u -f -i", timeoutMs = 8000L)
      if (res.isSuccess) {
        parsePmListPackages(res.stdout).forEach { elevatedPackageMap[it.packageName] = it }
      }
      executor.backend
    } else {
      PrivilegeBackend.NATIVE
    }

    val activeAccessibilityPkgs = accessibilityServices.filter { it.isEnabled }.map { it.packageName }.toSet()
    val activeAdminPkgs = deviceAdmins.filter { it.isActive }.map { it.packageName }.toSet()

    val filteredNative = nativePackages.filter { pkgInfo ->
      val isSys = ((pkgInfo.applicationInfo?.flags ?: 0) and ApplicationInfo.FLAG_SYSTEM) != 0
      includeSystem || !isSys || pkgInfo.packageName in activeAccessibilityPkgs || pkgInfo.packageName in activeAdminPkgs
    }

    val nativePkgNames = nativePackages.map { it.packageName }.toSet()
    val hiddenElevatedOnly = elevatedPackageMap.values.filter { meta ->
      meta.packageName !in nativePkgNames && (includeSystem || !meta.apkPath.startsWith("/system") && !meta.apkPath.startsWith("/product") && !meta.apkPath.startsWith("/apex"))
    }

    val total = filteredNative.size + hiddenElevatedOnly.size
    val semaphore = Semaphore(4)
    var completed = 0
    val progressLock = Any()

    val auditedNative = coroutineScope {
      filteredNative.map { pkgInfo ->
        async {
          semaphore.withPermit {
            val appInfo = pkgInfo.applicationInfo
            val label = appInfo?.loadLabel(pm)?.toString()?.takeIf { it.isNotBlank() } ?: pkgInfo.packageName
            val isSystem = ((appInfo?.flags ?: 0) and ApplicationInfo.FLAG_SYSTEM) != 0
            val isUpdatedSys = ((appInfo?.flags ?: 0) and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
            val isDebuggable = ((appInfo?.flags ?: 0) and ApplicationInfo.FLAG_DEBUGGABLE) != 0
            val isTestOnly = ((appInfo?.flags ?: 0) and ApplicationInfo.FLAG_TEST_ONLY) != 0
            val apkPath = appInfo?.sourceDir ?: elevatedPackageMap[pkgInfo.packageName]?.apkPath
            val apkFile = apkPath?.let { File(it) }
            val apkSize = if (apkFile != null && apkFile.exists() && apkFile.canRead()) apkFile.length() else 0L
            val sha256 = if (computeSha256 && apkFile != null && apkFile.exists() && apkFile.canRead()) {
              computeFileSha256(apkFile)
            } else null

            val installer = resolveInstallerPackage(pm, pkgInfo.packageName)
              ?: elevatedPackageMap[pkgInfo.packageName]?.installer
            val installerTrusted = installer != null && installer in RiskScoringEngine.trustedInstallers

            val requested = pkgInfo.requestedPermissions?.toList().orEmpty()
            val reqFlags = pkgInfo.requestedPermissionsFlags
            val grantedDangerous = mutableListOf<String>()
            val sensitive = mutableListOf<String>()

            requested.forEachIndexed { idx, perm ->
              val isGranted = reqFlags != null && idx < reqFlags.size && (reqFlags[idx] and PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0
              val isDanger = isDangerousPermission(pm, perm)
              if (perm in RiskScoringEngine.highSensitivityPermissions || isDanger) {
                sensitive += perm
              }
              if (isGranted && (isDanger || perm in RiskScoringEngine.highSensitivityPermissions)) {
                grantedDangerous += perm
              }
            }

            val unguardedExported = if (inspectComponents) collectUnguardedExported(pkgInfo) else emptyList()
            val certs = extractSigningCerts(pkgInfo)
            val versionCode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) pkgInfo.longVersionCode else @Suppress("DEPRECATION") pkgInfo.versionCode.toLong()

            val raw = PackageAuditInfo(
              packageName = pkgInfo.packageName,
              appLabel = label,
              versionName = pkgInfo.versionName ?: "—",
              versionCode = versionCode,
              uid = appInfo?.uid ?: -1,
              isSystemApp = isSystem,
              isUpdatedSystemApp = isUpdatedSys,
              isEnabled = appInfo?.enabled ?: true,
              isHiddenOrUninstalledForUser = false,
              hasLauncherActivity = pkgInfo.packageName in launcherPackages,
              installerPackage = installer,
              installerTrusted = installerTrusted,
              targetSdk = appInfo?.targetSdkVersion ?: 0,
              minSdk = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) appInfo?.minSdkVersion ?: 0 else 0,
              isDebuggable = isDebuggable,
              isTestOnly = isTestOnly,
              apkPath = apkPath,
              apkSizeBytes = apkSize,
              apkSha256 = sha256,
              firstInstallTimeMs = pkgInfo.firstInstallTime,
              lastUpdateTimeMs = pkgInfo.lastUpdateTime,
              signingCerts = certs,
              requestedPermissions = requested,
              grantedDangerousPermissions = grantedDangerous,
              sensitivePermissions = sensitive,
              unguardedExportedComponents = unguardedExported,
              isActiveAccessibilityService = pkgInfo.packageName in activeAccessibilityPkgs,
              isActiveDeviceAdmin = pkgInfo.packageName in activeAdminPkgs,
              isRunningBackgroundService = pkgInfo.packageName in runningServicePackages,
              riskScore = 0,
              severity = com.example.domain.model.FindingSeverity.INFO,
              evidence = emptyList(),
              inspectedBy = backendUsed
            )

            val scored = RiskScoringEngine.scorePackage(raw, iocs)
            val done = synchronized(progressLock) {
              completed += 1
              completed
            }
            if (done % 6 == 0 || done == total) {
              onProgress(done, total, label)
            }
            scored
          }
        }
      }.awaitAll()
    }

    val auditedElevatedHidden = hiddenElevatedOnly.map { meta ->
      val raw = PackageAuditInfo(
        packageName = meta.packageName,
        appLabel = meta.packageName,
        versionName = "Hidden / Uninstalled",
        versionCode = 0L,
        uid = -1,
        isSystemApp = meta.apkPath.startsWith("/system") || meta.apkPath.startsWith("/product"),
        isUpdatedSystemApp = false,
        isEnabled = false,
        isHiddenOrUninstalledForUser = true,
        hasLauncherActivity = false,
        installerPackage = meta.installer,
        installerTrusted = meta.installer != null && meta.installer in RiskScoringEngine.trustedInstallers,
        targetSdk = 0,
        minSdk = 0,
        isDebuggable = false,
        isTestOnly = false,
        apkPath = meta.apkPath,
        apkSizeBytes = 0L,
        apkSha256 = null,
        firstInstallTimeMs = 0L,
        lastUpdateTimeMs = 0L,
        signingCerts = emptyList(),
        requestedPermissions = emptyList(),
        grantedDangerousPermissions = emptyList(),
        sensitivePermissions = emptyList(),
        unguardedExportedComponents = emptyList(),
        isActiveAccessibilityService = meta.packageName in activeAccessibilityPkgs,
        isActiveDeviceAdmin = meta.packageName in activeAdminPkgs,
        isRunningBackgroundService = meta.packageName in runningServicePackages,
        riskScore = 0,
        severity = com.example.domain.model.FindingSeverity.INFO,
        evidence = emptyList(),
        inspectedBy = backendUsed
      )
      RiskScoringEngine.scorePackage(raw, iocs)
    }

    val combined = auditedNative + auditedElevatedHidden
    val packages = combined.map { it.packageInfo }.sortedByDescending { it.riskScore }
    packages to hiddenElevatedOnly.size
  }

  private fun resolveInstallerPackage(pm: PackageManager, packageName: String): String? {
    return runCatching {
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
        val info = pm.getInstallSourceInfo(packageName)
        info.installingPackageName ?: info.initiatingPackageName
      } else {
        @Suppress("DEPRECATION")
        pm.getInstallerPackageName(packageName)
      }
    }.getOrNull()
  }

  private fun isDangerousPermission(pm: PackageManager, perm: String): Boolean {
    return runCatching {
      val info = pm.getPermissionInfo(perm, 0)
      @Suppress("DEPRECATION")
      val base = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) info.protection else (info.protectionLevel and PermissionInfo.PROTECTION_MASK_BASE)
      base == PermissionInfo.PROTECTION_DANGEROUS
    }.getOrDefault(false)
  }

  private fun collectUnguardedExported(pkgInfo: PackageInfo): List<String> {
    val exposed = mutableListOf<String>()
    pkgInfo.activities?.forEach { if (it.exported && it.permission == null) exposed += "Activity:${it.name.substringAfterLast('.')}" }
    pkgInfo.services?.forEach { if (it.exported && it.permission == null) exposed += "Service:${it.name.substringAfterLast('.')}" }
    pkgInfo.receivers?.forEach { if (it.exported && it.permission == null) exposed += "Receiver:${it.name.substringAfterLast('.')}" }
    pkgInfo.providers?.forEach { if (it.exported && it.readPermission == null && it.writePermission == null) exposed += "Provider:${it.name.substringAfterLast('.')}" }
    return exposed
  }

  private fun extractSigningCerts(pkgInfo: PackageInfo): List<SigningCertInfo> {
    val signatures = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
      val signingInfo = pkgInfo.signingInfo
      if (signingInfo != null) {
        if (signingInfo.hasMultipleSigners()) signingInfo.apkContentsSigners else signingInfo.signingCertificateHistory
      } else null
    } else {
      @Suppress("DEPRECATION")
      pkgInfo.signatures
    } ?: return emptyList()

    val cf = CertificateFactory.getInstance("X.509")
    return signatures.mapNotNull { sig ->
      runCatching {
        val rawBytes = sig.toByteArray()
        val cert = cf.generateCertificate(ByteArrayInputStream(rawBytes)) as X509Certificate
        val sha256 = sha256Hex(cert.encoded)
        val subject = cert.subjectX500Principal.name
        val issuer = cert.issuerX500Principal.name
        val isDebug = sha256.equals(aospTestKeySha256, ignoreCase = true) ||
          subject.contains("Android Debug", ignoreCase = true) ||
          subject.contains("CN=Android", ignoreCase = true) && issuer.contains("test", ignoreCase = true)
        SigningCertInfo(
          sha256 = sha256,
          subjectDn = subject,
          issuerDn = issuer,
          serialNumber = cert.serialNumber.toString(16),
          notBeforeEpochMs = cert.notBefore.time,
          notAfterEpochMs = cert.notAfter.time,
          isDebugOrTestCert = isDebug,
          isSelfSigned = subject == issuer
        )
      }.getOrNull()
    }
  }

  private fun computeFileSha256(file: File): String? {
    return runCatching {
      val digest = MessageDigest.getInstance("SHA-256")
      val buffer = ByteArray(16384)
      FileInputStream(file).use { fis ->
        var read = fis.read(buffer)
        while (read != -1) {
          digest.update(buffer, 0, read)
          read = fis.read(buffer)
        }
      }
      digest.digest().joinToString("") { "%02x".format(it) }
    }.getOrNull()
  }

  private fun sha256Hex(bytes: ByteArray): String =
    MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

  internal data class ElevatedPkgMeta(
    val packageName: String,
    val apkPath: String,
    val installer: String?
  )

  internal fun parsePmListPackages(output: String): List<ElevatedPkgMeta> {
    // Format: package:/data/app/~~.../base.apk=com.example.app  installer=com.android.vending
    return output.lineSequence().mapNotNull { line ->
      val trimmed = line.trim()
      if (!trimmed.startsWith("package:")) return@mapNotNull null
      val body = trimmed.removePrefix("package:")
      val parts = body.split("  ", limit = 2)
      val pathAndPkg = parts.getOrNull(0) ?: return@mapNotNull null
      val eqIndex = pathAndPkg.lastIndexOf('=')
      if (eqIndex <= 0) return@mapNotNull null
      val apkPath = pathAndPkg.substring(0, eqIndex)
      val pkg = pathAndPkg.substring(eqIndex + 1).trim()
      val installer = parts.getOrNull(1)?.substringAfter("installer=", "")?.trim()?.takeIf { it.isNotEmpty() && it != "null" }
      ElevatedPkgMeta(pkg, apkPath, installer)
    }.toList()
  }
}
