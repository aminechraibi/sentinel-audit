package com.example

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.os.Build
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.example.data.adb.SentinelAdbManager
import com.example.data.export.ReportExporter
import com.example.data.local.db.AllowlistEntity
import com.example.data.local.db.IocIndicatorEntity
import com.example.data.local.db.ScanHistoryEntity
import com.example.data.local.db.SentinelDatabase
import com.example.data.local.prefs.InMemoryApiKeyStore
import com.example.data.local.prefs.SettingsRepository
import com.example.data.remote.RoomVtCacheStore
import com.example.data.remote.VirusTotalApi
import com.example.data.remote.VirusTotalRepository
import com.example.data.remote.VtAttributes
import com.example.data.remote.VtFileData
import com.example.data.remote.VtFileResponse
import com.example.data.remote.VtStats
import com.example.data.shizuku.ShizukuBridge
import com.example.data.shizuku.ShizukuState
import com.example.domain.ioc.BundledIocCatalog
import com.example.domain.ioc.IocIndicator
import com.example.domain.ioc.IocType
import com.example.domain.model.AllowlistRule
import com.example.domain.model.CapabilityStatus
import com.example.domain.model.CustomScanConfig
import com.example.domain.model.FindingSeverity
import com.example.domain.model.PrivilegeBackend
import com.example.domain.model.ScanMode
import com.example.domain.model.ScanReport
import com.example.domain.model.VirusTotalSummary
import com.example.domain.model.VirusTotalVerdict
import com.example.domain.scanner.CommandResult
import com.example.domain.scanner.NetworkAndCertAuditor
import com.example.domain.scanner.PackageAuditor
import com.example.domain.scanner.PrivilegeSurfaceAuditor
import com.example.domain.scanner.ScanEngine
import com.example.domain.scanner.ShellExecutor
import com.example.domain.scanner.SystemIntegrityAuditor
import java.io.File
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowBuild
import retrofit2.Response

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class RobolectricIntegrationTest {

  private lateinit var context: Context
  private lateinit var db: SentinelDatabase

  @Before
  fun setUp() {
    context = ApplicationProvider.getApplicationContext()
    db = Room.inMemoryDatabaseBuilder(context, SentinelDatabase::class.java)
      .allowMainThreadQueries()
      .build()
    ShadowBuild.reset()
  }

  @After
  fun tearDown() {
    ShadowBuild.reset()
    db.close()
  }

  private fun fakeExecutor(
    backend: PrivilegeBackend = PrivilegeBackend.ADB_WIRELESS,
    ready: Boolean = true,
    handler: (String) -> CommandResult
  ): ShellExecutor = object : ShellExecutor {
    override val backend: PrivilegeBackend = backend
    override suspend fun isReady(): Boolean = ready
    override suspend fun execReadOnly(command: String, timeoutMs: Long): CommandResult = handler(command)
  }

  @Test
  fun systemIntegrityAuditor_distinguishesNativeFallbackAndSamsungElevatedChecks() = runTest {
    ShadowBuild.setManufacturer("samsung")
    ShadowBuild.setModel("SM-S938B")

    val auditor = SystemIntegrityAuditor(context)

    // Native fallback transparently reports inaccessible properties
    val nativeRes = auditor.audit(executor = null)
    assertEquals(PrivilegeBackend.NATIVE, nativeRes.backendUsed)
    assertTrue(nativeRes.isSamsungDevice)
    assertTrue(nativeRes.inaccessibleFields.any { it.contains("verifiedbootstate") })
    assertTrue(nativeRes.inaccessibleFields.any { it.contains("Auto Blocker") })

    // Elevated ADB/Shizuku Samsung check handles literal "null" cleanly
    val adbExecutor = fakeExecutor(PrivilegeBackend.ADB_WIRELESS) { cmd ->
      val out = when (cmd) {
        "getprop ro.boot.verifiedbootstate" -> "green\n"
        "getprop ro.boot.flash.locked" -> "1\n"
        "getprop ro.boot.vbmeta.device_state" -> "locked\n"
        "getenforce" -> "Enforcing\n"
        "getprop ro.boot.warranty_bit" -> "0\n"
        "getprop ro.config.knox" -> "v30\n"
        "getprop ro.csc.sales_code" -> "EUX\n"
        "settings get secure rampart_blocked_adb_cmd" -> "null\n"
        "settings get global adb_wifi_enabled" -> "1\n"
        else -> ""
      }
      CommandResult(0, out, backend = PrivilegeBackend.ADB_WIRELESS)
    }

    val elevatedRes = auditor.audit(adbExecutor)
    assertEquals(PrivilegeBackend.ADB_WIRELESS, elevatedRes.backendUsed)
    assertEquals("green", elevatedRes.verifiedBootState)
    assertEquals("1", elevatedRes.flashLocked)
    assertEquals("Enforcing", elevatedRes.selinuxMode)
    assertEquals("0", elevatedRes.knoxWarrantyBit)
    assertEquals("Disabled / Default (unset)", elevatedRes.samsungAutoBlockerState)
    assertEquals(true, elevatedRes.wirelessAdbEnabled)
    assertTrue(elevatedRes.inaccessibleFields.isEmpty())
  }

  @Test
  fun networkAndCertAuditor_decodesProcNetHexAndMatchesIpIocOnSsFallback() = runTest {
    val auditor = NetworkAndCertAuditor(context)

    // Native fallback reports restricted sockets explicitly
    val nativeNet = auditor.audit(BundledIocCatalog.indicators, null)
    assertFalse(nativeNet.connectionsAccessible)
    assertTrue(nativeNet.connectionsInaccessibleReason?.contains("SELinux", ignoreCase = true) == true)

    // 185.220.101.4 = hex bytes B9 DC 65 04 -> little endian 0465DCB9, port 443 = 01BB
    val procNetTcpSample = """
      sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
       0: 0100007F:1F90 0465DCB9:01BB 01 00000000:00000000 00:00000000 00000000 10123        0 91234 1 00000000 100 0 0 10 0
       1: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 12000 1 00000000 100 0 0 10 0
    """.trimIndent()

    val ioc = IocIndicator(
      id = "ioc_test_ip",
      type = IocType.IP_ADDRESS,
      value = "185.220.101.4",
      family = "Spyware C2",
      severity = FindingSeverity.CRITICAL,
      source = "Test",
      description = "Hex-encoded IPv4 endpoint"
    )

    val fallbackExec = fakeExecutor(PrivilegeBackend.SHIZUKU) { cmd ->
      when (cmd) {
        "ss -tunap", "ss -tuna" -> CommandResult(1, "", "Permission denied", PrivilegeBackend.SHIZUKU)
        "cat /proc/net/tcp" -> CommandResult(0, procNetTcpSample, "", PrivilegeBackend.SHIZUKU)
        "cat /proc/net/tcp6" -> CommandResult(0, "  sl  local_address\n", "", PrivilegeBackend.SHIZUKU)
        "cat /proc/net/udp" -> CommandResult(0, "  sl  local_address\n", "", PrivilegeBackend.SHIZUKU)
        else -> CommandResult(1, "", "", PrivilegeBackend.SHIZUKU)
      }
    }

    val elevatedNet = auditor.audit(listOf(ioc), fallbackExec)
    assertTrue(elevatedNet.connectionsAccessible)
    assertEquals(2, elevatedNet.activeConnections.size)
    val c2Conn = elevatedNet.activeConnections.first()
    assertEquals("127.0.0.1:8080", c2Conn.localAddress)
    assertEquals("185.220.101.4:443", c2Conn.remoteAddress)
    assertEquals("ESTABLISHED", c2Conn.state)
    assertEquals("Spyware C2", c2Conn.matchedIoc)
    assertEquals("LISTEN", elevatedNet.activeConnections[1].state)
  }

  @Test
  fun privilegeSurfaceAuditor_parsesDumpsysServicesForAppAndSystemUids() = runTest {
    val auditor = PrivilegeSurfaceAuditor(context)

    val nativePriv = auditor.audit(null)
    assertFalse(nativePriv.runningServicesAccessible)

    val dumpsys = """
      ACTIVITY MANAGER SERVICES (dumpsys activity services)
        User 0 active services:
        * ServiceRecord{a1b2c3 u0 com.stealth.agent/.BeaconService}
          app=ProcessRecord{f9e8d7 4321:com.stealth.agent/u0a123}
          isForeground=true
        * ServiceRecord{dead12 u0 android/com.android.server.SystemSvc}
          app=ProcessRecord{1234ab 998:system/1000}
    """.trimIndent()

    val exec = fakeExecutor { cmd ->
      if (cmd == "dumpsys activity services") CommandResult(0, dumpsys, "", PrivilegeBackend.ADB_WIRELESS)
      else CommandResult(1, "", "", PrivilegeBackend.ADB_WIRELESS)
    }

    val priv = auditor.audit(exec)
    assertTrue(priv.runningServicesAccessible)
    assertEquals(2, priv.runningServices.size)
    val appSvc = priv.runningServices.first { it.packageName == "com.stealth.agent" }
    assertEquals(4321, appSvc.pid)
    assertEquals(10123, appSvc.uid)
    assertTrue(appSvc.isForeground)
    val sysSvc = priv.runningServices.first { it.packageName == "android" }
    assertEquals(998, sysSvc.pid)
    assertEquals(1000, sysSvc.uid)
  }

  @Test
  fun packageAuditor_and_scanEngine_endToEnd_computeSha256CatchHiddenPkgsAndApplyAllowlist() = runTest {
    // Create a real temp APK file so PackageAuditor computes a genuine SHA-256 digest
    val tempApk = File(context.cacheDir, "test_sample.apk").apply {
      writeText("fake-apk-binary-payload-for-sha256-audit")
    }

    val testPkgInfo = PackageInfo().apply {
      packageName = "com.example.sideloaded"
      versionName = "2.1"
      longVersionCode = 21L
      applicationInfo = ApplicationInfo().apply {
        packageName = "com.example.sideloaded"
        nonLocalizedLabel = "Side App"
        flags = ApplicationInfo.FLAG_DEBUGGABLE
        sourceDir = tempApk.absolutePath
        targetSdkVersion = 35
        uid = 10200
      }
    }
    shadowOf(context.packageManager).installPackage(testPkgInfo)

    val hiddenExec = fakeExecutor(PrivilegeBackend.ADB_WIRELESS) { cmd ->
      when (cmd) {
        "pm list packages -u -f -i" -> CommandResult(
          0,
          "package:/data/app/hidden/base.apk=com.hidden.residual  installer=null\n",
          backend = PrivilegeBackend.ADB_WIRELESS
        )
        "dumpsys activity services" -> CommandResult(0, "", backend = PrivilegeBackend.ADB_WIRELESS)
        "getprop ro.boot.verifiedbootstate" -> CommandResult(0, "green", backend = PrivilegeBackend.ADB_WIRELESS)
        "getprop ro.boot.flash.locked" -> CommandResult(0, "1", backend = PrivilegeBackend.ADB_WIRELESS)
        "getenforce" -> CommandResult(0, "Enforcing", backend = PrivilegeBackend.ADB_WIRELESS)
        else -> CommandResult(1, "", backend = PrivilegeBackend.ADB_WIRELESS)
      }
    }

    val vtRepo = VirusTotalRepository(
      apiKeyStore = InMemoryApiKeyStore(null),
      cacheStore = RoomVtCacheStore(db.vtCacheDao())
    )

    val engine = ScanEngine(
      packageAuditor = PackageAuditor(context),
      systemAuditor = SystemIntegrityAuditor(context),
      networkAuditor = NetworkAndCertAuditor(context),
      privilegeAuditor = PrivilegeSurfaceAuditor(context),
      virusTotalRepository = vtRepo
    )

    // Deep scan without VT key: hashes tempApk, finds residual hidden package, counts unique hidden pkgs once
    val report = engine.runScan(
      mode = ScanMode.DEEP,
      customConfig = CustomScanConfig(),
      iocs = BundledIocCatalog.indicators,
      allowlist = emptyList(),
      preferredExecutor = hiddenExec,
      vtOptInEnabled = true,
      onProgress = {}
    )

    val sideloaded = report.packages.firstOrNull { it.packageName == "com.example.sideloaded" }
    assertNotNull(sideloaded)
    assertNotNull(sideloaded?.apkSha256)
    assertEquals(64, sideloaded?.apkSha256?.length)
    assertTrue(report.packages.any { it.packageName == "com.hidden.residual" && it.isHiddenOrUninstalledForUser })
    assertTrue(report.findings.any { it.packageName == "com.hidden.residual" && it.ruleId == "RULE_UNINSTALLED_RESIDUAL_APK" })
    // Verify unique hidden count does not double-count com.hidden.residual
    val expectedHidden = report.packages.count { !it.isSystemApp && (!it.hasLauncherActivity || it.isHiddenOrUninstalledForUser) }
    assertEquals(expectedHidden, report.hiddenPackagesCount)

    val vtCap = report.capabilities.first { it.checkId == "cap_virustotal" }
    assertEquals(CapabilityStatus.LIMITED_NATIVE, vtCap.status)

    // Run Quick scan with allowlist & mock VT key enabled -> Quick scan keeps VT disabled
    var vtCalled = false
    val vtWithKeyRepo = VirusTotalRepository(
      apiKeyStore = InMemoryApiKeyStore("a".repeat(64)),
      cacheStore = RoomVtCacheStore(db.vtCacheDao()),
      apiOverride = object : VirusTotalApi {
        override suspend fun getFileReport(apiKey: String, sha256: String): Response<VtFileResponse> {
          vtCalled = true
          return Response.success(VtFileResponse(VtFileData(sha256, VtAttributes(VtStats(harmless = 50)))))
        }
      }
    )
    val quickEngine = ScanEngine(
      packageAuditor = PackageAuditor(context),
      systemAuditor = SystemIntegrityAuditor(context),
      networkAuditor = NetworkAndCertAuditor(context),
      privilegeAuditor = PrivilegeSurfaceAuditor(context),
      virusTotalRepository = vtWithKeyRepo
    )
    val quickReport = quickEngine.runScan(
      mode = ScanMode.QUICK,
      customConfig = CustomScanConfig(),
      iocs = BundledIocCatalog.indicators,
      allowlist = listOf(AllowlistRule("r1", "com.example.sideloaded", null, null, "Developer test build", 1L)),
      preferredExecutor = null,
      vtOptInEnabled = true,
      onProgress = {}
    )
    assertFalse(vtCalled)
    assertEquals(PrivilegeBackend.NATIVE, quickReport.primaryBackend)
    assertTrue(quickReport.findings.filter { it.packageName == "com.example.sideloaded" }.all { it.isFalsePositiveSuppressed })
    tempApk.delete()
  }

  @Test
  fun roomDaos_vtCacheStore_and_fileProviderExport_persistAndShareCleanly() = runTest {
    val dao = db.vtCacheDao()
    val cacheStore = RoomVtCacheStore(dao)
    val hash = "a".repeat(64)

    cacheStore.put(
      VirusTotalSummary(
        sha256 = hash,
        maliciousCount = 0,
        suspiciousCount = 0,
        harmlessCount = 55,
        undetectedCount = 12,
        permalink = "https://www.virustotal.com/gui/file/$hash",
        queriedAtEpochMs = 1000L,
        verdict = VirusTotalVerdict.CLEAN_REPUTATION
      ),
      expiresAtEpochMs = 10_000L
    )

    val hit = cacheStore.get(hash, nowEpochMs = 5_000L)
    assertNotNull(hit)
    assertTrue(hit!!.fromCache)
    assertEquals(1, cacheStore.observeValidCount(5_000L).first())
    assertNull(cacheStore.get(hash, nowEpochMs = 15_000L))

    db.iocDao().insertAll(
      listOf(
        IocIndicatorEntity("c1", IocType.PACKAGE_NAME.name, "org.test.spy", "TestSpy", "HIGH", "src", "desc", isBundled = false),
        IocIndicatorEntity("b1", IocType.PACKAGE_NAME.name, "com.mspy.android", "mSpy", "CRITICAL", "src", "desc", isBundled = true)
      )
    )
    db.iocDao().clearCustomIndicators()
    val remaining = db.iocDao().getAllOnce()
    assertEquals(1, remaining.size)
    assertTrue(remaining.first().isBundled)

    db.allowlistDao().insert(AllowlistEntity("a1", "com.ok.app", null, null, "Safe", 10L))
    assertEquals(1, db.allowlistDao().getAllOnce().size)

    db.scanHistoryDao().insert(
      ScanHistoryEntity("S1", 10L, 20L, "Quick", "NATIVE", 0, "Info", 5, 0, "{}")
    )
    assertEquals("S1", db.scanHistoryDao().getLatest()?.scanId)

    val report = ScanReport(
      scanId = "ROBO123",
      startedAtEpochMs = 100L,
      finishedAtEpochMs = 200L,
      mode = ScanMode.QUICK,
      primaryBackend = PrivilegeBackend.NATIVE,
      overallRiskScore = 0,
      overallSeverity = FindingSeverity.INFO,
      totalPackagesAudited = 0,
      hiddenPackagesCount = 0,
      sideloadedPackagesCount = 0,
      suppressedFindingsCount = 0,
      packages = emptyList(),
      findings = emptyList(),
      systemIntegrity = null,
      networkAndCerts = null,
      privilegeSurface = null,
      capabilities = emptyList()
    )
    val shareIntent = ReportExporter.createShareIntent(context, report, asHtml = true)
    assertEquals("text/html", shareIntent.type)
    assertTrue(File(context.cacheDir, "reports/sentinel_audit_ROBO123.html").exists())
  }

  @Test
  fun embeddedAdbManager_and_shizukuBridge_enforceIdentityAndReadOnlyGuardSafely() = runTest {
    val adb = SentinelAdbManager.getInstance(context)
    assertFalse(adb.isReady())
    val keyDir = File(context.filesDir, "adb_identity")
    assertTrue(File(keyDir, "adb_private.pk8").exists())
    assertTrue(File(keyDir, "adb_cert.der").exists())

    // Guard blocks destructive command immediately even before socket access
    val blockedAdb = adb.execReadOnly("rm -rf /sdcard/*")
    assertFalse(blockedAdb.isSuccess)
    assertTrue(blockedAdb.stderr.contains("Blocked", ignoreCase = true))

    // NSD lifecycle should not throw on context without system NSD daemon crash
    adb.startNsdDiscovery()
    adb.stopNsdDiscovery()

    // ShizukuBridge reports NotInstalled cleanly in test environment and enforces guard pre-IPC
    ShizukuBridge.initialize(context)
    ShizukuBridge.refreshStatus()
    assertEquals(ShizukuState.NotInstalled, ShizukuBridge.state.value)
    assertFalse(ShizukuBridge.isReady())
    val blockedShizuku = ShizukuBridge.execReadOnly("pm uninstall com.example")
    assertFalse(blockedShizuku.isSuccess)
    assertTrue(blockedShizuku.stderr.contains("Blocked", ignoreCase = true))
  }

  @Test
  fun settingsRepository_defaultsToLightThemeAndPersistsDarkModeToggle() = runTest {
    val repo = SettingsRepository(context)
    val initial = repo.settings.first()
    assertFalse(initial.darkThemeEnabled)

    repo.setDarkThemeEnabled(true)
    assertTrue(repo.settings.first().darkThemeEnabled)

    repo.setDarkThemeEnabled(false)
    assertFalse(repo.settings.first().darkThemeEnabled)
  }
}
