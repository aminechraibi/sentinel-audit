package com.example.data.repository

import android.content.Context
import android.net.Uri
import com.example.data.local.db.AllowlistEntity
import com.example.data.local.db.IocIndicatorEntity
import com.example.data.local.db.ScanHistoryEntity
import com.example.data.local.db.SentinelDatabase
import com.example.domain.ioc.BundledIocCatalog
import com.example.domain.ioc.IocIndicator
import com.example.domain.ioc.IocType
import com.example.domain.ioc.Stix2Parser
import com.example.domain.model.AllowlistRule
import com.example.domain.model.FindingSeverity
import com.example.domain.model.ScanReport
import java.util.UUID
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.withContext
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.OkHttpClient
import okhttp3.Request

class SentinelRepository(private val context: Context) {

  private val db = SentinelDatabase.getInstance(context)
  private val json = Json {
    ignoreUnknownKeys = true
    encodeDefaults = true
  }

  private val httpClient by lazy {
    OkHttpClient.Builder()
      .connectTimeout(12, TimeUnit.SECONDS)
      .readTimeout(20, TimeUnit.SECONDS)
      .build()
  }

  val scanHistory: Flow<List<ScanHistoryEntity>> = db.scanHistoryDao().observeHistory()

  val iocIndicators: Flow<List<IocIndicator>> = db.iocDao().observeAll().map { rows ->
    rows.map { it.toDomain() }
  }

  val allowlistRules: Flow<List<AllowlistRule>> = db.allowlistDao().observeAll().map { rows ->
    rows.map { AllowlistRule(it.id, it.packageName, it.apkSha256, it.ruleId, it.reason, it.createdAtEpochMs) }
  }

  suspend fun ensureBundledIocsSeeded() = withContext(Dispatchers.IO) {
    val existing = db.iocDao().getAllOnce()
    if (existing.none { it.isBundled }) {
      db.iocDao().insertAll(BundledIocCatalog.indicators.map { it.toEntity() })
    }
  }

  suspend fun getIocsSnapshot(): List<IocIndicator> = withContext(Dispatchers.IO) {
    ensureBundledIocsSeeded()
    db.iocDao().getAllOnce().map { it.toDomain() }
  }

  suspend fun getAllowlistSnapshot(): List<AllowlistRule> = withContext(Dispatchers.IO) {
    db.allowlistDao().getAllOnce().map {
      AllowlistRule(it.id, it.packageName, it.apkSha256, it.ruleId, it.reason, it.createdAtEpochMs)
    }
  }

  suspend fun saveScanReport(report: ScanReport) = withContext(Dispatchers.IO) {
    val serialized = json.encodeToString(report)
    db.scanHistoryDao().insert(
      ScanHistoryEntity(
        scanId = report.scanId,
        startedAtEpochMs = report.startedAtEpochMs,
        finishedAtEpochMs = report.finishedAtEpochMs,
        modeName = report.mode.label,
        backendName = report.primaryBackend.displayName,
        overallRiskScore = report.overallRiskScore,
        overallSeverityName = report.overallSeverity.label,
        totalPackages = report.totalPackagesAudited,
        activeFindingsCount = report.findings.count { !it.isFalsePositiveSuppressed && it.riskPoints > 0 },
        reportJson = serialized
      )
    )
  }

  suspend fun loadLatestReport(): ScanReport? = withContext(Dispatchers.IO) {
    val latest = db.scanHistoryDao().getLatest() ?: return@withContext null
    runCatching { json.decodeFromString<ScanReport>(latest.reportJson) }.getOrNull()
  }

  fun decodeReport(entity: ScanHistoryEntity): ScanReport? =
    runCatching { json.decodeFromString<ScanReport>(entity.reportJson) }.getOrNull()

  suspend fun deleteScanHistory(scanId: String) = withContext(Dispatchers.IO) {
    db.scanHistoryDao().deleteById(scanId)
  }

  suspend fun addAllowlistRule(
    packageName: String,
    apkSha256: String?,
    ruleId: String?,
    reason: String
  ) = withContext(Dispatchers.IO) {
    val entity = AllowlistEntity(
      id = UUID.randomUUID().toString(),
      packageName = packageName,
      apkSha256 = apkSha256,
      ruleId = ruleId,
      reason = reason.ifBlank { "Marked safe by user (false positive)" },
      createdAtEpochMs = System.currentTimeMillis()
    )
    db.allowlistDao().insert(entity)
  }

  suspend fun removeAllowlistRule(id: String) = withContext(Dispatchers.IO) {
    db.allowlistDao().deleteById(id)
  }

  suspend fun importIocFromUri(uri: Uri): Result<Int> = withContext(Dispatchers.IO) {
    runCatching {
      val content = context.contentResolver.openInputStream(uri)?.bufferedReader()?.use { it.readText() }
        ?: throw IllegalStateException("Unable to read selected IOC file.")
      val parsed = Stix2Parser.parse(content, "Imported STIX2 / JSON File")
      if (parsed.isEmpty()) {
        throw IllegalArgumentException("No valid STIX2 or JSON IOC indicators found in file.")
      }
      db.iocDao().insertAll(parsed.map { it.toEntity() })
      parsed.size
    }
  }

  suspend fun fetchIocFromUrl(url: String): Result<Int> = withContext(Dispatchers.IO) {
    runCatching {
      val validatedUrl = validateHttpsIocUrl(url).getOrThrow()
      val req = Request.Builder().url(validatedUrl).get().build()
      val body = httpClient.newCall(req).execute().use { resp ->
        if (!resp.isSuccessful) throw IllegalStateException("HTTP ${resp.code} fetching IOC feed")
        val contentLength = resp.body?.contentLength() ?: -1L
        if (contentLength > MAX_IOC_BYTES) {
          throw IllegalArgumentException("IOC feed exceeds 10 MiB limit.")
        }
        val bytes = resp.body?.source()?.let { source ->
          val limited = source.peek()
          if (limited.request(MAX_IOC_BYTES + 1)) {
            throw IllegalArgumentException("IOC feed exceeds 10 MiB limit.")
          }
          source.readUtf8()
        } ?: throw IllegalStateException("Empty IOC feed response")
        bytes
      }
      val parsed = Stix2Parser.parse(body, validatedUrl.substringAfter("://").substringBefore("/"))
      if (parsed.isEmpty()) {
        throw IllegalArgumentException("Feed did not contain parseable STIX2 or JSON indicators.")
      }
      db.iocDao().insertAll(parsed.map { it.toEntity() })
      parsed.size
    }
  }

  companion object {
    private const val MAX_IOC_BYTES = 10L * 1024L * 1024L

    internal fun validateHttpsIocUrl(rawUrl: String): Result<String> {
      val trimmed = rawUrl.trim()
      val parsed = trimmed.toHttpUrlOrNull()
        ?: return Result.failure(IllegalArgumentException("Malformed URL."))
      if (!parsed.isHttps) {
        return Result.failure(IllegalArgumentException("Only HTTPS URLs are permitted for IOC feed updates."))
      }
      val host = parsed.host.lowercase()
      if (isBlockedInternalHost(host)) {
        return Result.failure(IllegalArgumentException("Refusing local or private-network IOC feed URL."))
      }
      return Result.success(parsed.toString())
    }

    private fun isBlockedInternalHost(host: String): Boolean {
      if (host == "localhost" || host.endsWith(".local") || host == "0.0.0.0" || host == "::1" || host == "[::1]") {
        return true
      }
      val bare = host.removePrefix("[").removeSuffix("]").lowercase()
      if (bare.startsWith("fe80:") || bare.startsWith("fc") || bare.startsWith("fd")) return true
      val ipv4 = Regex("""^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$""").matchEntire(bare)
      if (ipv4 != null) {
        val a = ipv4.groupValues[1].toIntOrNull() ?: return true
        val b = ipv4.groupValues[2].toIntOrNull() ?: return true
        if (a == 127 || a == 10 || a == 0) return true
        if (a == 169 && b == 254) return true
        if (a == 192 && b == 168) return true
        if (a == 172 && b in 16..31) return true
      }
      return false
    }
  }

  suspend fun clearCustomIocs() = withContext(Dispatchers.IO) {
    db.iocDao().clearCustomIndicators()
  }

  private fun IocIndicatorEntity.toDomain() = IocIndicator(
    id = id,
    type = runCatching { IocType.valueOf(typeName) }.getOrDefault(IocType.PACKAGE_NAME),
    value = value,
    family = family,
    severity = runCatching { FindingSeverity.valueOf(severityName) }.getOrDefault(FindingSeverity.HIGH),
    source = source,
    description = description,
    isBundled = isBundled
  )

  private fun IocIndicator.toEntity() = IocIndicatorEntity(
    id = id,
    typeName = type.name,
    value = value,
    family = family,
    severityName = severity.name,
    source = source,
    description = description,
    isBundled = isBundled
  )
}
