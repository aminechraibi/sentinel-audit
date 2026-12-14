package com.example

import com.example.data.export.ReportExporter
import com.example.data.local.prefs.InMemoryApiKeyStore
import com.example.data.remote.InMemoryVtCacheStore
import com.example.data.remote.VirusTotalApi
import com.example.data.remote.VirusTotalRepository
import com.example.data.remote.VtAttributes
import com.example.data.remote.VtConnectionTestResult
import com.example.data.remote.VtFileData
import com.example.data.remote.VtFileResponse
import com.example.data.remote.VtStats
import com.example.domain.ioc.BundledIocCatalog
import com.example.domain.ioc.IocType
import com.example.domain.ioc.Stix2Parser
import com.example.domain.model.AllowlistRule
import com.example.domain.model.AppClassification
import com.example.domain.model.FindingSeverity
import com.example.domain.model.PackageAuditInfo
import com.example.domain.model.PrivilegeBackend
import com.example.domain.model.ScanMode
import com.example.domain.model.ScanReport
import com.example.domain.model.VirusTotalSummary
import com.example.domain.model.VirusTotalVerdict
import com.example.domain.scanner.ReadOnlyCommandGuard
import com.example.domain.scoring.RiskScoringEngine
import java.io.IOException
import kotlinx.coroutines.test.runTest
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.ResponseBody.Companion.toResponseBody
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import retrofit2.Response

class SecurityEngineUnitTest {

  private fun basePkg(
    packageName: String = "com.example.legit",
    hasLauncher: Boolean = true,
    installerTrusted: Boolean = true,
    sensitivePerms: List<String> = emptyList(),
    grantedDanger: List<String> = emptyList(),
    sha256: String? = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    vt: VirusTotalSummary? = null
  ) = PackageAuditInfo(
    packageName = packageName,
    appLabel = "Test App",
    versionName = "1.0",
    versionCode = 1L,
    uid = 10123,
    isSystemApp = false,
    isUpdatedSystemApp = false,
    isEnabled = true,
    isHiddenOrUninstalledForUser = false,
    hasLauncherActivity = hasLauncher,
    installerPackage = if (installerTrusted) "com.android.vending" else null,
    installerTrusted = installerTrusted,
    targetSdk = 35,
    minSdk = 26,
    isDebuggable = false,
    isTestOnly = false,
    apkPath = "/data/app/base.apk",
    apkSizeBytes = 1024L,
    apkSha256 = sha256,
    firstInstallTimeMs = 1L,
    lastUpdateTimeMs = 1L,
    signingCerts = emptyList(),
    requestedPermissions = sensitivePerms,
    grantedDangerousPermissions = grantedDanger,
    sensitivePermissions = sensitivePerms,
    unguardedExportedComponents = emptyList(),
    isActiveAccessibilityService = false,
    isActiveDeviceAdmin = false,
    isRunningBackgroundService = false,
    riskScore = 0,
    severity = FindingSeverity.INFO,
    evidence = emptyList(),
    virusTotalSummary = vt,
    inspectedBy = PrivilegeBackend.NATIVE
  )

  @Test
  fun sensitivePermissionsAlone_neverClassifyAsMalware() {
    val perms = listOf(
      "android.permission.CAMERA",
      "android.permission.RECORD_AUDIO",
      "android.permission.ACCESS_FINE_LOCATION",
      "android.permission.READ_CONTACTS"
    )
    val pkg = basePkg(sensitivePerms = perms, grantedDanger = perms)
    val out = RiskScoringEngine.scorePackage(pkg, BundledIocCatalog.indicators)
    assertEquals(0, out.packageInfo.riskScore)
    assertEquals(FindingSeverity.INFO, out.packageInfo.severity)
    assertEquals(AppClassification.UNVERIFIED, out.packageInfo.classification)
    assertTrue(out.findings.all { it.severity == FindingSeverity.INFO && it.riskPoints == 0 })
  }

  @Test
  fun knownSpywareIoc_scoresCriticalAndMalicious() {
    val pkg = basePkg(packageName = "com.mspy.android")
    val out = RiskScoringEngine.scorePackage(pkg, BundledIocCatalog.indicators)
    assertTrue(out.packageInfo.riskScore >= 75)
    assertEquals(FindingSeverity.CRITICAL, out.packageInfo.severity)
    assertEquals(AppClassification.MALICIOUS, out.packageInfo.classification)
    assertTrue(out.findings.any { it.ruleId == "RULE_IOC_MATCH" })
  }

  @Test
  fun hiddenLauncherlessAppWithSensitiveAccess_scoresSuspicious() {
    val pkg = basePkg(
      packageName = "com.stealth.tracker",
      hasLauncher = false,
      grantedDanger = listOf("android.permission.RECORD_AUDIO", "android.permission.ACCESS_FINE_LOCATION")
    )
    val out = RiskScoringEngine.scorePackage(pkg, BundledIocCatalog.indicators)
    assertTrue(out.packageInfo.riskScore >= 40)
    assertEquals(AppClassification.SUSPICIOUS, out.packageInfo.classification)
    assertTrue(out.findings.any { it.ruleId == "RULE_HIDDEN_SENSITIVE_APP" && it.severity == FindingSeverity.HIGH })
  }

  @Test
  fun unavailableAndUnknownVirusTotal_neverTreatedAsSafe() {
    val hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

    val unavailableSummary = VirusTotalSummary(
      sha256 = hash,
      maliciousCount = 0,
      suspiciousCount = 0,
      harmlessCount = 0,
      undetectedCount = 0,
      permalink = "https://www.virustotal.com/gui/file/$hash",
      queriedAtEpochMs = 1L,
      verdict = VirusTotalVerdict.UNAVAILABLE,
      errorNote = "Network unavailable"
    )
    val unverifiedOut = RiskScoringEngine.scorePackage(
      basePkg(installerTrusted = true, vt = unavailableSummary),
      BundledIocCatalog.indicators
    )
    assertEquals(AppClassification.UNVERIFIED, unverifiedOut.packageInfo.classification)

    val unknownHashSummary = unavailableSummary.copy(
      verdict = VirusTotalVerdict.UNKNOWN_HASH,
      errorNote = "404 Not Found"
    )
    val unknownOut = RiskScoringEngine.scorePackage(
      basePkg(installerTrusted = true, vt = unknownHashSummary),
      BundledIocCatalog.indicators
    )
    assertEquals(AppClassification.UNKNOWN, unknownOut.packageInfo.classification)

    val sideloadedNoVtOut = RiskScoringEngine.scorePackage(
      basePkg(installerTrusted = false, vt = null),
      BundledIocCatalog.indicators
    )
    assertEquals(AppClassification.UNKNOWN, sideloadedNoVtOut.packageInfo.classification)

    val cleanVtSummary = unavailableSummary.copy(
      harmlessCount = 60,
      undetectedCount = 10,
      verdict = VirusTotalVerdict.CLEAN_REPUTATION,
      errorNote = null
    )
    val verifiedOut = RiskScoringEngine.scorePackage(
      basePkg(installerTrusted = true, vt = cleanVtSummary),
      BundledIocCatalog.indicators
    )
    assertEquals(AppClassification.VERIFIED_CLEAN, verifiedOut.packageInfo.classification)

    val maliciousVtSummary = unavailableSummary.copy(
      maliciousCount = 4,
      verdict = VirusTotalVerdict.MALICIOUS,
      errorNote = null
    )
    val maliciousOut = RiskScoringEngine.scorePackage(
      basePkg(installerTrusted = true, vt = maliciousVtSummary),
      BundledIocCatalog.indicators
    )
    assertEquals(AppClassification.MALICIOUS, maliciousOut.packageInfo.classification)
  }

  @Test
  fun virusTotalRepository_worksOptional_caches_rateLimits_and_neverLeaksKey() = runTest {
    val secretKey = "vt_super_secret_test_key_1234567890abcd"
    val keyStore = InMemoryApiKeyStore()
    val cacheStore = InMemoryVtCacheStore()
    var now = 1_000_000L
    var apiCalls = 0
    var nextHttpCode = 200
    var throwNetworkWithKey = false

    val fakeApi = object : VirusTotalApi {
      override suspend fun getFileReport(apiKey: String, sha256: String): Response<VtFileResponse> {
        apiCalls += 1
        if (throwNetworkWithKey) {
          throw IOException("Failed calling with key $secretKey")
        }
        return when (nextHttpCode) {
          200 -> Response.success(
            VtFileResponse(
              VtFileData(
                id = sha256,
                attributes = VtAttributes(VtStats(malicious = 0, suspicious = 0, harmless = 50, undetected = 10))
              )
            )
          )
          401 -> Response.error(401, """{"error":{"code":"WrongCredentialsError"}}""".toResponseBody("application/json".toMediaType()))
          404 -> Response.error(404, """{"error":{"code":"NotFoundError"}}""".toResponseBody("application/json".toMediaType()))
          429 -> Response.error(429, """{"error":{"code":"QuotaExceededError"}}""".toResponseBody("application/json".toMediaType()))
          else -> Response.error(500, "err".toResponseBody("text/plain".toMediaType()))
        }
      }
    }

    val repo = VirusTotalRepository(
      apiKeyStore = keyStore,
      cacheStore = cacheStore,
      apiOverride = fakeApi,
      clock = { now },
      maxRequestsPerWindow = 4,
      windowMs = 60_000L
    )

    val h1 = "1111111111111111111111111111111111111111111111111111111111111111"
    val h2 = "2222222222222222222222222222222222222222222222222222222222222222"
    val h3 = "3333333333333333333333333333333333333333333333333333333333333333"
    val h4 = "4444444444444444444444444444444444444444444444444444444444444444"
    val h5 = "5555555555555555555555555555555555555555555555555555555555555555"

    // Without API key: graceful UNAVAILABLE without hitting network
    assertFalse(repo.isKeyConfigured())
    val noKeyRes = repo.lookupSha256(h1)
    assertEquals(VirusTotalVerdict.UNAVAILABLE, noKeyRes.verdict)
    assertEquals(0, apiCalls)

    // Save user key cleanly & verify masked hint never reveals key
    assertTrue(keyStore.saveVirusTotalApiKey(secretKey).isSuccess)
    assertTrue(repo.isKeyConfigured())
    assertEquals("••••abcd", repo.getMaskedKeyHint())

    // Connection test success
    val testOk = repo.testConnection()
    assertTrue(testOk is VtConnectionTestResult.Success)
    assertEquals(1, apiCalls) // consumes 1 slot in window

    // 2nd & 3rd & 4th requests succeed, 2nd lookup on h1 hits cache without API call
    val r1 = repo.lookupSha256(h1)
    assertEquals(VirusTotalVerdict.CLEAN_REPUTATION, r1.verdict)
    assertFalse(r1.fromCache)
    val r1Cached = repo.lookupSha256(h1)
    assertTrue(r1Cached.fromCache)
    assertEquals(2, apiCalls)

    nextHttpCode = 404
    val r2 = repo.lookupSha256(h2)
    assertEquals(VirusTotalVerdict.UNKNOWN_HASH, r2.verdict)
    assertEquals(3, apiCalls)

    nextHttpCode = 200
    repo.lookupSha256(h3)
    assertEquals(4, apiCalls)

    // 5th uncached request in 60s window is locally rate-limited
    val rateLimited = repo.lookupSha256(h4)
    assertEquals(VirusTotalVerdict.UNAVAILABLE, rateLimited.verdict)
    assertTrue(rateLimited.errorNote?.contains("rate limit", ignoreCase = true) == true)
    assertEquals(4, apiCalls)

    // Advance clock past 60s window; next request succeeds
    now += 61_000L
    val afterWindow = repo.lookupSha256(h4)
    assertEquals(VirusTotalVerdict.CLEAN_REPUTATION, afterWindow.verdict)
    assertEquals(5, apiCalls)

    // Network exception message must redact API key
    throwNetworkWithKey = true
    val netErr = repo.lookupSha256(h5)
    assertEquals(VirusTotalVerdict.UNAVAILABLE, netErr.verdict)
    assertFalse(netErr.errorNote?.contains(secretKey) == true)
    assertNull(cacheStore.get(h5, now))

    // Test 401 handling on connection test
    throwNetworkWithKey = false
    nextHttpCode = 401
    val invalidRes = repo.testConnection()
    assertTrue(invalidRes is VtConnectionTestResult.InvalidKey)
  }

  @Test
  fun exportedReports_neverExposeApiKeys() {
    val secretKey = "vt_super_secret_test_key_1234567890abcd"
    val scored = RiskScoringEngine.scorePackage(basePkg(), BundledIocCatalog.indicators)
    val report = ScanReport(
      scanId = "TEST0001",
      startedAtEpochMs = 1000L,
      finishedAtEpochMs = 2000L,
      mode = ScanMode.QUICK,
      primaryBackend = PrivilegeBackend.NATIVE,
      overallRiskScore = 0,
      overallSeverity = FindingSeverity.INFO,
      totalPackagesAudited = 1,
      hiddenPackagesCount = 0,
      sideloadedPackagesCount = 0,
      suppressedFindingsCount = 0,
      packages = listOf(scored.packageInfo),
      findings = scored.findings,
      systemIntegrity = null,
      networkAndCerts = null,
      privilegeSurface = null,
      capabilities = emptyList()
    )
    val json = ReportExporter.toJsonString(report)
    val html = ReportExporter.toHtmlString(report)
    assertFalse(json.contains(secretKey))
    assertFalse(html.contains(secretKey))
    assertTrue(json.contains("UNVERIFIED"))
    assertTrue(html.contains("Unknown / Unverified"))
  }

  @Test
  fun allowlistSuppression_reducesPostureScore() {
    val pkg = basePkg(packageName = "com.mspy.android")
    val out = RiskScoringEngine.scorePackage(pkg, BundledIocCatalog.indicators)
    val rule = AllowlistRule("1", "com.mspy.android", null, "RULE_IOC_MATCH", "Lab test APK", 1L)
    val suppressed = RiskScoringEngine.applyAllowlist(out.findings, listOf(rule), listOf(out.packageInfo))
    assertTrue(suppressed.all { it.isFalsePositiveSuppressed })
    val (score, sev) = RiskScoringEngine.computeOverallPosture(suppressed)
    assertEquals(0, score)
    assertEquals(FindingSeverity.INFO, sev)
  }

  @Test
  fun stix2Parser_extractsPackageAndHashIndicators() {
    val stix = """
      {
        "type": "bundle",
        "objects": [
          {
            "type": "indicator",
            "id": "ind-1",
            "name": "Pegasus Sample",
            "pattern": "[app:package_name = 'org.evil.implant'] OR [file:hashes.'SHA-256' = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855']"
          }
        ]
      }
    """.trimIndent()
    val parsed = Stix2Parser.parse(stix, "Test Bundle")
    assertEquals(2, parsed.size)
    assertTrue(parsed.any { it.type == IocType.PACKAGE_NAME && it.value == "org.evil.implant" })
    assertTrue(parsed.any { it.type == IocType.FILE_SHA256 && it.value.startsWith("e3b0c442") })
  }

  @Test
  fun readOnlyCommandGuard_blocksMutatingCommands() {
    assertTrue(ReadOnlyCommandGuard.validate("pm list packages -u -f -i").isSuccess)
    assertTrue(ReadOnlyCommandGuard.validate("getprop ro.boot.warranty_bit").isSuccess)
    assertFalse(ReadOnlyCommandGuard.validate("pm uninstall com.example.app").isSuccess)
    assertFalse(ReadOnlyCommandGuard.validate("rm -rf /data/local/tmp/x").isSuccess)
    assertFalse(ReadOnlyCommandGuard.validate("pm list packages; reboot").isSuccess)
  }
}
