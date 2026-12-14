package com.example.domain.scanner

import android.annotation.SuppressLint
import android.app.admin.DevicePolicyManager
import android.content.Context
import android.os.Build
import android.provider.Settings
import com.example.domain.model.PrivilegeBackend
import com.example.domain.model.SystemIntegrityInfo
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

class SystemIntegrityAuditor(private val context: Context) {

  suspend fun audit(executor: ShellExecutor?): SystemIntegrityInfo = withContext(Dispatchers.IO) {
    val activeExecutor = if (executor != null && executor.isReady()) executor else null
    val backendUsed = activeExecutor?.backend ?: PrivilegeBackend.NATIVE
    val inaccessible = mutableListOf<String>()

    suspend fun prop(name: String): String? {
      if (activeExecutor != null) {
        val res = activeExecutor.execReadOnly("getprop $name", 3000L)
        if (res.isSuccess) {
          val v = res.stdout.trim()
          if (v.isNotEmpty() && !v.equals("null", ignoreCase = true)) return v
        }
      }
      return readSystemPropertyNative(name)?.takeIf { it.isNotBlank() && !it.equals("null", ignoreCase = true) }
    }

    val verifiedBoot = prop("ro.boot.verifiedbootstate")
    if (verifiedBoot == null) inaccessible += "ro.boot.verifiedbootstate (requires ADB/Shizuku on Android 11+)"

    val flashLocked = prop("ro.boot.flash.locked")
    if (flashLocked == null) inaccessible += "ro.boot.flash.locked (requires ADB/Shizuku)"

    val vbmetaState = prop("ro.boot.vbmeta.device_state")
    if (vbmetaState == null) inaccessible += "ro.boot.vbmeta.device_state (requires ADB/Shizuku)"

    val selinux = if (activeExecutor != null) {
      val res = activeExecutor.execReadOnly("getenforce", 3000L)
      if (res.isSuccess) res.stdout.trim().ifEmpty { null } else null
    } else null
    if (selinux == null) inaccessible += "SELinux mode via getenforce (requires ADB/Shizuku)"

    val isSamsung = Build.MANUFACTURER.equals("samsung", ignoreCase = true) ||
      Build.BRAND.equals("samsung", ignoreCase = true)

    val knoxWarranty = if (isSamsung) {
      prop("ro.boot.warranty_bit") ?: prop("ro.boot.fuse.warranty_bit")
    } else null
    if (isSamsung && knoxWarranty == null) inaccessible += "Samsung Knox warranty_bit (requires ADB/Shizuku)"

    val knoxSupport = if (isSamsung) prop("ro.config.knox") else null
    val cscCode = if (isSamsung) prop("ro.csc.sales_code") ?: prop("ro.csc.countryiso_code") else null

    val autoBlocker = if (isSamsung && activeExecutor != null) {
      val res = activeExecutor.execReadOnly("settings get secure rampart_blocked_adb_cmd", 3000L)
      if (res.isSuccess) {
        when (val raw = res.stdout.trim()) {
          "1" -> "Enabled (Blocking ADB/USB commands)"
          "0" -> "Disabled"
          "", "null" -> "Disabled / Default (unset)"
          else -> "Unknown ($raw)"
        }
      } else null
    } else if (isSamsung) {
      inaccessible += "Samsung Auto Blocker status (requires ADB/Shizuku)"
      null
    } else null

    val adbEnabled = runCatching {
      Settings.Global.getInt(context.contentResolver, Settings.Global.ADB_ENABLED, 0) == 1
    }.getOrNull()

    val devOptions = runCatching {
      Settings.Global.getInt(context.contentResolver, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0) == 1
    }.getOrNull()

    val wirelessAdbEnabled = if (activeExecutor != null) {
      val res = activeExecutor.execReadOnly("settings get global adb_wifi_enabled", 3000L)
      if (res.isSuccess) res.stdout.trim() == "1" else null
    } else null

    val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as? DevicePolicyManager
    val encrypted = runCatching {
      val status = dpm?.storageEncryptionStatus ?: DevicePolicyManager.ENCRYPTION_STATUS_UNSUPPORTED
      status == DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE ||
        status == DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE_PER_USER ||
        status == DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE_DEFAULT_KEY
    }.getOrDefault(true)

    val securityPatch = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) Build.VERSION.SECURITY_PATCH else "Unknown"

    SystemIntegrityInfo(
      deviceModel = "${Build.MANUFACTURER} ${Build.MODEL}",
      manufacturer = Build.MANUFACTURER,
      androidVersion = Build.VERSION.RELEASE ?: "Unknown",
      sdkInt = Build.VERSION.SDK_INT,
      securityPatch = securityPatch,
      buildFingerprint = Build.FINGERPRINT,
      buildTags = Build.TAGS ?: "unknown",
      verifiedBootState = verifiedBoot,
      flashLocked = flashLocked,
      vbmetaState = vbmetaState,
      selinuxMode = selinux,
      isSamsungDevice = isSamsung,
      knoxWarrantyBit = knoxWarranty,
      knoxSupportVersion = knoxSupport,
      samsungAutoBlockerState = autoBlocker,
      cscSalesCode = cscCode,
      adbEnabled = adbEnabled,
      wirelessAdbEnabled = wirelessAdbEnabled,
      developerOptionsEnabled = devOptions,
      deviceEncrypted = encrypted,
      backendUsed = backendUsed,
      inaccessibleFields = inaccessible
    )
  }

  @SuppressLint("PrivateApi")
  private fun readSystemPropertyNative(key: String): String? {
    return runCatching {
      val cls = Class.forName("android.os.SystemProperties")
      val method = cls.getMethod("get", String::class.java)
      (method.invoke(null, key) as? String)?.trim()
    }.getOrNull()
  }
}
