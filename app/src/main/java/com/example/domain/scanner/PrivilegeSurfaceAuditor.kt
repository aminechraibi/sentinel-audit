package com.example.domain.scanner

import android.accessibilityservice.AccessibilityServiceInfo
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import android.view.accessibility.AccessibilityManager
import android.app.admin.DevicePolicyManager
import com.example.domain.model.AccessibilityEntry
import com.example.domain.model.DeviceAdminEntry
import com.example.domain.model.PrivilegeBackend
import com.example.domain.model.PrivilegeSurfaceInfo
import com.example.domain.model.RunningServiceEntry
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

class PrivilegeSurfaceAuditor(private val context: Context) {

  suspend fun audit(executor: ShellExecutor?): PrivilegeSurfaceInfo = withContext(Dispatchers.IO) {
    val activeExecutor = if (executor != null && executor.isReady()) executor else null
    val backendUsed = activeExecutor?.backend ?: PrivilegeBackend.NATIVE
    val pm = context.packageManager

    val accessibilityEntries = collectAccessibilityServices(pm)
    val deviceAdmins = collectDeviceAdmins(pm)

    val runningServices = mutableListOf<RunningServiceEntry>()
    var runningAccessible = false
    var runningNote: String? = null

    if (activeExecutor != null) {
      val res = activeExecutor.execReadOnly("dumpsys activity services", 6000L)
      if (res.isSuccess && res.stdout.isNotBlank()) {
        runningAccessible = true
        runningServices += parseDumpsysServices(res.stdout)
      } else {
        runningNote = "dumpsys activity services returned empty output."
      }
    } else {
      runningNote =
        "Background service enumeration across other apps is restricted on Android 8+ in Native mode (ActivityManager.getRunningServices only returns own app). Connect Wireless ADB or Shizuku to audit live background services."
    }

    PrivilegeSurfaceInfo(
      accessibilityServices = accessibilityEntries,
      deviceAdmins = deviceAdmins,
      runningServices = runningServices,
      runningServicesAccessible = runningAccessible,
      runningServicesNote = runningNote,
      backendUsed = backendUsed
    )
  }

  private fun collectAccessibilityServices(pm: PackageManager): List<AccessibilityEntry> {
    val am = context.getSystemService(Context.ACCESSIBILITY_SERVICE) as? AccessibilityManager ?: return emptyList()
    val enabledIds = am.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
      .mapNotNull { it.id }
      .toSet()

    return am.installedAccessibilityServiceList.mapNotNull { info ->
      val resolveInfo = info.resolveInfo ?: return@mapNotNull null
      val svcInfo = resolveInfo.serviceInfo ?: return@mapNotNull null
      val pkg = svcInfo.packageName
      val isSys = isSystemPkg(pm, pkg)
      val id = info.id ?: "$pkg/${svcInfo.name}"
      AccessibilityEntry(
        id = id,
        packageName = pkg,
        serviceName = svcInfo.name,
        isEnabled = id in enabledIds,
        canRetrieveWindowContent = (info.capabilities and AccessibilityServiceInfo.CAPABILITY_CAN_RETRIEVE_WINDOW_CONTENT) != 0,
        isSystemApp = isSys
      )
    }
  }

  private fun collectDeviceAdmins(pm: PackageManager): List<DeviceAdminEntry> {
    val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as? DevicePolicyManager ?: return emptyList()
    val admins = dpm.activeAdmins.orEmpty()
    return admins.map { component ->
      val pkg = component.packageName
      val isOwner = runCatching { dpm.isDeviceOwnerApp(pkg) || dpm.isProfileOwnerApp(pkg) }.getOrDefault(false)
      DeviceAdminEntry(
        componentName = component.flattenToShortString(),
        packageName = pkg,
        isActive = true,
        isProfileOrDeviceOwner = isOwner,
        isSystemApp = isSystemPkg(pm, pkg)
      )
    }
  }

  private fun isSystemPkg(pm: PackageManager, packageName: String): Boolean {
    return runCatching {
      val info = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        pm.getApplicationInfo(packageName, PackageManager.ApplicationInfoFlags.of(0L))
      } else {
        @Suppress("DEPRECATION")
        pm.getApplicationInfo(packageName, 0)
      }
      (info.flags and ApplicationInfo.FLAG_SYSTEM) != 0
    }.getOrDefault(false)
  }

  internal fun parseDumpsysServices(stdout: String): List<RunningServiceEntry> {
    val entries = mutableListOf<RunningServiceEntry>()
    val regex = Regex("""ServiceRecord\{[0-9a-fA-F]+\s+u\d+\s+([^/\s]+)/([^\s\}]+)""")
    val procPidRegex = Regex("""ProcessRecord\{[0-9a-fA-F]+\s+(\d+):""")
    val appUidRegex = Regex("""/u\d+a(\d+)""")
    val rawUidRegex = Regex("""/(\d+)\b""")
    var currentPkg: String? = null
    var currentCls: String? = null
    var isFg = false
    var pid: Int? = null
    var uid: Int? = null

    fun flush() {
      val p = currentPkg
      val c = currentCls
      if (p != null && c != null) {
        entries += RunningServiceEntry(p, c, pid, uid, isFg)
      }
      currentPkg = null
      currentCls = null
      isFg = false
      pid = null
      uid = null
    }

    for (line in stdout.lineSequence()) {
      val match = regex.find(line)
      if (match != null) {
        flush()
        currentPkg = match.groupValues[1]
        currentCls = match.groupValues[2]
      } else if (currentPkg != null) {
        val trimmed = line.trim()
        if (trimmed.startsWith("isForeground=true")) isFg = true
        if (trimmed.startsWith("app=ProcessRecord{")) {
          pid = procPidRegex.find(trimmed)?.groupValues?.getOrNull(1)?.toIntOrNull()
          val appId = appUidRegex.find(trimmed)?.groupValues?.getOrNull(1)?.toIntOrNull()
          uid = if (appId != null) 10000 + appId else rawUidRegex.find(trimmed)?.groupValues?.getOrNull(1)?.toIntOrNull()
        }
      }
    }
    flush()
    return entries.distinctBy { "${it.packageName}/${it.serviceClass}" }.take(200)
  }
}
