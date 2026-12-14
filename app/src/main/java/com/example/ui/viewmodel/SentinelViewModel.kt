package com.example.ui.viewmodel

import android.app.Application
import android.net.Uri
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.example.data.adb.AdbConnectionState
import com.example.data.adb.DiscoveredAdbService
import com.example.data.adb.SentinelAdbManager
import com.example.data.local.db.ScanHistoryEntity
import com.example.data.local.db.SentinelDatabase
import com.example.data.local.prefs.AndroidKeystoreApiKeyStore
import com.example.data.local.prefs.SettingsRepository
import com.example.data.local.prefs.UserSettings
import com.example.data.remote.RoomVtCacheStore
import com.example.data.remote.VirusTotalRepository
import com.example.data.remote.VtConnectionTestResult
import com.example.data.remote.VtRateLimitStatus
import com.example.data.repository.SentinelRepository
import com.example.data.shizuku.ShizukuBridge
import com.example.data.shizuku.ShizukuState
import com.example.domain.ioc.IocIndicator
import com.example.domain.model.AllowlistRule
import com.example.domain.model.AuditFinding
import com.example.domain.model.CustomScanConfig
import com.example.domain.model.PrivilegeBackend
import com.example.domain.model.ScanMode
import com.example.domain.model.ScanReport
import com.example.domain.model.VirusTotalSummary
import com.example.domain.scanner.NetworkAndCertAuditor
import com.example.domain.scanner.PackageAuditor
import com.example.domain.scanner.PrivilegeSurfaceAuditor
import com.example.domain.scanner.ScanEngine
import com.example.domain.scanner.ScanProgress
import com.example.domain.scanner.ShellExecutor
import com.example.domain.scanner.SystemIntegrityAuditor
import com.example.domain.scoring.RiskScoringEngine
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

sealed class VtTestUiState {
  data object Idle : VtTestUiState()
  data object Testing : VtTestUiState()
  data class Completed(val result: VtConnectionTestResult) : VtTestUiState()
}

class SentinelViewModel(application: Application) : AndroidViewModel(application) {

  private val repository = SentinelRepository(application)
  private val settingsRepo = SettingsRepository(application)
  private val adbManager = SentinelAdbManager.getInstance(application)
  private val apiKeyStore = AndroidKeystoreApiKeyStore(application)
  private val vtRepo = VirusTotalRepository(
    apiKeyStore = apiKeyStore,
    cacheStore = RoomVtCacheStore(SentinelDatabase.getInstance(application).vtCacheDao())
  )

  private val scanEngine = ScanEngine(
    packageAuditor = PackageAuditor(application),
    systemAuditor = SystemIntegrityAuditor(application),
    networkAuditor = NetworkAndCertAuditor(application),
    privilegeAuditor = PrivilegeSurfaceAuditor(application),
    virusTotalRepository = vtRepo
  )

  val settings: StateFlow<UserSettings> = settingsRepo.settings.stateIn(
    scope = viewModelScope,
    started = SharingStarted.WhileSubscribed(5000),
    initialValue = UserSettings()
  )

  val iocs: StateFlow<List<IocIndicator>> = repository.iocIndicators.stateIn(
    scope = viewModelScope,
    started = SharingStarted.WhileSubscribed(5000),
    initialValue = emptyList()
  )

  val allowlist: StateFlow<List<AllowlistRule>> = repository.allowlistRules.stateIn(
    scope = viewModelScope,
    started = SharingStarted.WhileSubscribed(5000),
    initialValue = emptyList()
  )

  val scanHistory: StateFlow<List<ScanHistoryEntity>> = repository.scanHistory.stateIn(
    scope = viewModelScope,
    started = SharingStarted.WhileSubscribed(5000),
    initialValue = emptyList()
  )

  val vtCacheCount: StateFlow<Int> = vtRepo.observeCacheCount().stateIn(
    scope = viewModelScope,
    started = SharingStarted.WhileSubscribed(5000),
    initialValue = 0
  )

  val adbState: StateFlow<AdbConnectionState> = adbManager.state
  val discoveredPairing: StateFlow<DiscoveredAdbService?> = adbManager.discoveredPairing
  val discoveredConnect: StateFlow<DiscoveredAdbService?> = adbManager.discoveredConnect
  val shizukuState: StateFlow<ShizukuState> = ShizukuBridge.state

  private val _currentReport = MutableStateFlow<ScanReport?>(null)
  val currentReport: StateFlow<ScanReport?> = _currentReport.asStateFlow()

  private val _isScanning = MutableStateFlow(false)
  val isScanning: StateFlow<Boolean> = _isScanning.asStateFlow()

  private val _scanProgress = MutableStateFlow<ScanProgress?>(null)
  val scanProgress: StateFlow<ScanProgress?> = _scanProgress.asStateFlow()

  private val _statusMessage = MutableStateFlow<String?>(null)
  val statusMessage: StateFlow<String?> = _statusMessage.asStateFlow()

  private val _vtLookupLoadingPkg = MutableStateFlow<String?>(null)
  val vtLookupLoadingPkg: StateFlow<String?> = _vtLookupLoadingPkg.asStateFlow()

  private val _vtKeyConfigured = MutableStateFlow(apiKeyStore.isVirusTotalKeyConfigured())
  val vtKeyConfigured: StateFlow<Boolean> = _vtKeyConfigured.asStateFlow()

  private val _vtKeyMaskedHint = MutableStateFlow(apiKeyStore.getMaskedKeyHint())
  val vtKeyMaskedHint: StateFlow<String?> = _vtKeyMaskedHint.asStateFlow()

  private val _vtConnectionTestState = MutableStateFlow<VtTestUiState>(VtTestUiState.Idle)
  val vtConnectionTestState: StateFlow<VtTestUiState> = _vtConnectionTestState.asStateFlow()

  private val _vtRateLimitStatus = MutableStateFlow(VtRateLimitStatus(0, 4, 0))
  val vtRateLimitStatus: StateFlow<VtRateLimitStatus> = _vtRateLimitStatus.asStateFlow()

  init {
    viewModelScope.launch {
      repository.ensureBundledIocsSeeded()
      _currentReport.value = repository.loadLatestReport()
      ShizukuBridge.refreshStatus()
      refreshRateLimitStatus()
    }
  }

  fun clearStatusMessage() {
    _statusMessage.value = null
  }

  fun startNsdDiscovery() {
    adbManager.startNsdDiscovery()
  }

  fun stopNsdDiscovery() {
    adbManager.stopNsdDiscovery()
  }

  fun selectBackend(backend: PrivilegeBackend) {
    viewModelScope.launch {
      settingsRepo.setPreferredBackend(backend)
    }
  }

  fun startScan(mode: ScanMode) {
    if (_isScanning.value) return
    viewModelScope.launch {
      _isScanning.value = true
      _scanProgress.value = ScanProgress("Initializing", "Preparing read-only audit environment…", 0.02f)
      try {
        val currentSettings = settings.value
        val executor = resolveActiveExecutor(currentSettings.preferredBackend)
        val iocSnapshot = repository.getIocsSnapshot()
        val allowSnapshot = repository.getAllowlistSnapshot()

        val report = scanEngine.runScan(
          mode = mode,
          customConfig = currentSettings.customScanConfig,
          iocs = iocSnapshot,
          allowlist = allowSnapshot,
          preferredExecutor = executor,
          vtOptInEnabled = currentSettings.virusTotalEnabled,
          onProgress = { progress ->
            _scanProgress.value = progress
          }
        )
        _currentReport.value = report
        repository.saveScanReport(report)
        refreshRateLimitStatus()
        _statusMessage.value = "Scan complete (${report.totalPackagesAudited} packages audited via ${report.primaryBackend.badge})"
      } catch (t: Throwable) {
        _statusMessage.value = "Scan error: ${t.message ?: "Unexpected failure"}"
      } finally {
        _isScanning.value = false
        _scanProgress.value = null
      }
    }
  }

  private suspend fun resolveActiveExecutor(preferred: PrivilegeBackend): ShellExecutor? {
    return when (preferred) {
      PrivilegeBackend.ADB_WIRELESS -> if (adbManager.isReady()) adbManager else null
      PrivilegeBackend.SHIZUKU -> if (ShizukuBridge.isReady()) ShizukuBridge else null
      PrivilegeBackend.NATIVE -> {
        when {
          adbManager.isReady() -> adbManager
          ShizukuBridge.isReady() -> ShizukuBridge
          else -> null
        }
      }
    }
  }

  fun pairAdb(host: String, portText: String, code: String) {
    val port = portText.trim().toIntOrNull()
    if (port == null || port !in 1..65535 || code.trim().length < 6) {
      _statusMessage.value = "Enter a valid pairing port (1–65535) and 6-digit pairing code."
      return
    }
    viewModelScope.launch {
      val res = adbManager.pairDevice(host, port, code)
      if (res.isSuccess) {
        settingsRepo.setPreferredBackend(PrivilegeBackend.ADB_WIRELESS)
        _statusMessage.value = "Wireless ADB paired! Now connect using the Wireless Debugging connection port."
      } else {
        _statusMessage.value = res.exceptionOrNull()?.message ?: "ADB pairing failed."
      }
    }
  }

  fun connectAdb(host: String, portText: String) {
    val port = portText.trim().toIntOrNull()
    if (port == null || port !in 1..65535) {
      _statusMessage.value = "Enter a valid connection port."
      return
    }
    viewModelScope.launch {
      val res = adbManager.connectManual(host, port)
      if (res.isSuccess) {
        settingsRepo.saveAdbEndpoint(host.trim(), port)
        settingsRepo.setPreferredBackend(PrivilegeBackend.ADB_WIRELESS)
        _statusMessage.value = "Wireless ADB connected cleanly."
      } else {
        _statusMessage.value = res.exceptionOrNull()?.message ?: "ADB connection failed."
      }
    }
  }

  fun autoConnectAdb() {
    viewModelScope.launch {
      val res = adbManager.autoConnectLocal()
      if (res.isSuccess) {
        settingsRepo.setPreferredBackend(PrivilegeBackend.ADB_WIRELESS)
        _statusMessage.value = "Wireless ADB auto-connected on local device."
      } else {
        _statusMessage.value = res.exceptionOrNull()?.message ?: "Auto-connect could not find an active ADB port."
      }
    }
  }

  fun reconnectAdb() {
    viewModelScope.launch {
      val res = adbManager.reconnectWithRecovery()
      if (res.isSuccess) {
        settingsRepo.setPreferredBackend(PrivilegeBackend.ADB_WIRELESS)
        _statusMessage.value = "Wireless ADB session recovered."
      } else {
        _statusMessage.value = res.exceptionOrNull()?.message ?: "Recovery failed; check Wireless Debugging."
      }
    }
  }

  fun disconnectAdb() {
    viewModelScope.launch {
      adbManager.closeSession()
      _statusMessage.value = "Wireless ADB disconnected."
    }
  }

  fun refreshShizuku() {
    ShizukuBridge.refreshStatus()
  }

  fun requestShizukuPermission() {
    ShizukuBridge.requestPermissionOrBind()
    viewModelScope.launch {
      settingsRepo.setPreferredBackend(PrivilegeBackend.SHIZUKU)
    }
  }

  fun suppressFindingAsFalsePositive(finding: AuditFinding, reason: String) {
    val pkg = finding.packageName ?: return
    viewModelScope.launch {
      val pkgHash = _currentReport.value?.packages?.firstOrNull { it.packageName == pkg }?.apkSha256
      repository.addAllowlistRule(pkg, pkgHash, finding.ruleId, reason)
      recomputeCurrentReportWithAllowlist()
      _statusMessage.value = "Added $pkg to false-positive allowlist."
    }
  }

  fun removeAllowlistRule(id: String) {
    viewModelScope.launch {
      repository.removeAllowlistRule(id)
      recomputeCurrentReportWithAllowlist()
      _statusMessage.value = "Removed allowlist suppression."
    }
  }

  private suspend fun recomputeCurrentReportWithAllowlist() {
    val report = _currentReport.value ?: return
    val rules = repository.getAllowlistSnapshot()
    val unsuppressed = report.findings.map { it.copy(isFalsePositiveSuppressed = false, suppressionReason = null) }
    val reapplied = RiskScoringEngine.applyAllowlist(unsuppressed, rules, report.packages)
      .sortedWith(compareBy<AuditFinding> { it.isFalsePositiveSuppressed }.thenByDescending { it.severity.rank }.thenByDescending { it.riskPoints })
    val (score, sev) = RiskScoringEngine.computeOverallPosture(reapplied)
    val updated = report.copy(
      overallRiskScore = score,
      overallSeverity = sev,
      suppressedFindingsCount = reapplied.count { it.isFalsePositiveSuppressed },
      findings = reapplied
    )
    _currentReport.value = updated
    repository.saveScanReport(updated)
  }

  fun saveVirusTotalApiKey(rawKey: String, onSaved: () -> Unit) {
    val result = apiKeyStore.saveVirusTotalApiKey(rawKey)
    if (result.isSuccess) {
      _vtKeyConfigured.value = apiKeyStore.isVirusTotalKeyConfigured()
      _vtKeyMaskedHint.value = apiKeyStore.getMaskedKeyHint()
      _vtConnectionTestState.value = VtTestUiState.Idle
      onSaved()
      _statusMessage.value = "VirusTotal API key encrypted in Android Keystore."
    } else {
      _statusMessage.value = result.exceptionOrNull()?.message ?: "Invalid API key format."
    }
  }

  fun clearVirusTotalApiKey() {
    apiKeyStore.clearVirusTotalApiKey()
    _vtKeyConfigured.value = false
    _vtKeyMaskedHint.value = null
    _vtConnectionTestState.value = VtTestUiState.Idle
    viewModelScope.launch {
      settingsRepo.setVirusTotalEnabled(false)
    }
    _statusMessage.value = "Removed stored VirusTotal API key."
  }

  fun testVirusTotalConnection(candidateKey: String? = null) {
    viewModelScope.launch {
      _vtConnectionTestState.value = VtTestUiState.Testing
      val result = vtRepo.testConnection(candidateKey?.takeIf { it.isNotBlank() })
      _vtConnectionTestState.value = VtTestUiState.Completed(result)
      refreshRateLimitStatus()
    }
  }

  fun clearVirusTotalCache() {
    viewModelScope.launch {
      vtRepo.clearCache()
      refreshRateLimitStatus()
      _statusMessage.value = "Cleared cached VirusTotal SHA-256 results."
    }
  }

  private suspend fun refreshRateLimitStatus() {
    _vtRateLimitStatus.value = vtRepo.getRateLimitStatus()
  }

  fun checkSinglePackageVirusTotal(packageName: String, sha256: String) {
    viewModelScope.launch {
      _vtLookupLoadingPkg.value = packageName
      val summary: VirusTotalSummary = vtRepo.lookupSha256(sha256)
      refreshRateLimitStatus()
      val report = _currentReport.value
      if (report != null) {
        val updatedPkgs = report.packages.map { pkg ->
          if (pkg.packageName == packageName) pkg.copy(virusTotalSummary = summary) else pkg
        }
        val iocSnapshot = repository.getIocsSnapshot()
        val updatedPkg = updatedPkgs.firstOrNull { it.packageName == packageName }
        var newFindings = report.findings
        if (updatedPkg != null) {
          val rescored = RiskScoringEngine.scorePackage(updatedPkg, iocSnapshot)
          newFindings = (report.findings.filterNot { it.packageName == packageName } + rescored.findings)
        }
        val allow = repository.getAllowlistSnapshot()
        val finalFindings = RiskScoringEngine.applyAllowlist(newFindings, allow, updatedPkgs)
          .sortedWith(compareBy<AuditFinding> { it.isFalsePositiveSuppressed }.thenByDescending { it.severity.rank }.thenByDescending { it.riskPoints })
        val (score, sev) = RiskScoringEngine.computeOverallPosture(finalFindings)
        val updatedReport = report.copy(
          overallRiskScore = score,
          overallSeverity = sev,
          packages = updatedPkgs.map { if (it.packageName == packageName) RiskScoringEngine.scorePackage(it, iocSnapshot).packageInfo else it },
          findings = finalFindings
        )
        _currentReport.value = updatedReport
        repository.saveScanReport(updatedReport)
      }
      _vtLookupLoadingPkg.value = null
      val cacheSuffix = if (summary.fromCache) " (cached)" else ""
      _statusMessage.value = summary.errorNote
        ?: "VirusTotal${cacheSuffix}: ${summary.maliciousCount} malicious, ${summary.suspiciousCount} suspicious."
    }
  }

  fun importIocFile(uri: Uri) {
    viewModelScope.launch {
      val res = repository.importIocFromUri(uri)
      if (res.isSuccess) {
        settingsRepo.recordIocSync(System.currentTimeMillis())
        _statusMessage.value = "Imported ${res.getOrThrow()} IOC indicator(s) into local database."
      } else {
        _statusMessage.value = res.exceptionOrNull()?.message ?: "Failed to import IOC file."
      }
    }
  }

  fun syncIocFromUrl(url: String) {
    viewModelScope.launch {
      settingsRepo.setCustomIocFeedUrl(url)
      val res = repository.fetchIocFromUrl(url)
      if (res.isSuccess) {
        settingsRepo.recordIocSync(System.currentTimeMillis())
        _statusMessage.value = "Synced ${res.getOrThrow()} IOC indicator(s) from HTTPS feed."
      } else {
        _statusMessage.value = res.exceptionOrNull()?.message ?: "IOC feed sync failed."
      }
    }
  }

  fun clearCustomIocs() {
    viewModelScope.launch {
      repository.clearCustomIocs()
      _statusMessage.value = "Cleared imported IOC indicators (bundled baseline preserved)."
    }
  }

  fun loadHistoryReport(entity: ScanHistoryEntity) {
    val decoded = repository.decodeReport(entity)
    if (decoded != null) {
      _currentReport.value = decoded
      _statusMessage.value = "Loaded archived report ${decoded.scanId}."
    } else {
      _statusMessage.value = "Unable to decode archived scan."
    }
  }

  fun deleteHistoryReport(scanId: String) {
    viewModelScope.launch {
      repository.deleteScanHistory(scanId)
    }
  }

  fun setVirusTotalEnabled(enabled: Boolean) {
    viewModelScope.launch { settingsRepo.setVirusTotalEnabled(enabled) }
  }

  fun setDarkThemeEnabled(enabled: Boolean) {
    viewModelScope.launch { settingsRepo.setDarkThemeEnabled(enabled) }
  }

  fun setDynamicColorEnabled(enabled: Boolean) {
    viewModelScope.launch { settingsRepo.setDynamicColorEnabled(enabled) }
  }

  fun updateCustomScanConfig(config: CustomScanConfig) {
    viewModelScope.launch { settingsRepo.updateCustomScanConfig(config) }
  }
}
