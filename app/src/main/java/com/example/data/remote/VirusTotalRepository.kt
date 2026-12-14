package com.example.data.remote

import com.example.data.local.db.VtCacheDao
import com.example.data.local.db.VtCacheEntity
import com.example.data.local.prefs.AndroidKeystoreApiKeyStore
import com.example.data.local.prefs.ApiKeyStore
import com.example.domain.model.VirusTotalSummary
import com.example.domain.model.VirusTotalVerdict
import com.squareup.moshi.Json
import com.squareup.moshi.JsonClass
import com.squareup.moshi.Moshi
import com.squareup.moshi.kotlin.reflect.KotlinJsonAdapterFactory
import java.io.IOException
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import kotlin.math.ceil
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import retrofit2.Response
import retrofit2.Retrofit
import retrofit2.converter.moshi.MoshiConverterFactory
import retrofit2.http.GET
import retrofit2.http.Header
import retrofit2.http.Path

@JsonClass(generateAdapter = true)
data class VtFileResponse(
  val data: VtFileData? = null
)

@JsonClass(generateAdapter = true)
data class VtFileData(
  val id: String? = null,
  val attributes: VtAttributes? = null
)

@JsonClass(generateAdapter = true)
data class VtAttributes(
  @Json(name = "last_analysis_stats") val lastAnalysisStats: VtStats? = null
)

@JsonClass(generateAdapter = true)
data class VtStats(
  val malicious: Int = 0,
  val suspicious: Int = 0,
  val harmless: Int = 0,
  val undetected: Int = 0
)

interface VirusTotalApi {
  @GET("api/v3/files/{hash}")
  suspend fun getFileReport(
    @Header("x-apikey") apiKey: String,
    @Path("hash") sha256: String
  ): Response<VtFileResponse>
}

interface VtReputationCacheStore {
  suspend fun get(sha256: String, nowEpochMs: Long): VirusTotalSummary?
  suspend fun put(summary: VirusTotalSummary, expiresAtEpochMs: Long)
  suspend fun clear()
  fun observeValidCount(nowEpochMs: Long): Flow<Int>
}

class RoomVtCacheStore(private val dao: VtCacheDao) : VtReputationCacheStore {
  override suspend fun get(sha256: String, nowEpochMs: Long): VirusTotalSummary? {
    val row = dao.getByHash(sha256) ?: return null
    if (row.expiresAtEpochMs <= nowEpochMs) return null
    val verdict = runCatching { VirusTotalVerdict.valueOf(row.verdictName) }
      .getOrDefault(VirusTotalVerdict.UNAVAILABLE)
    return VirusTotalSummary(
      sha256 = row.sha256,
      maliciousCount = row.maliciousCount,
      suspiciousCount = row.suspiciousCount,
      harmlessCount = row.harmlessCount,
      undetectedCount = row.undetectedCount,
      permalink = row.permalink,
      queriedAtEpochMs = row.queriedAtEpochMs,
      verdict = verdict,
      fromCache = true,
      errorNote = row.note
    )
  }

  override suspend fun put(summary: VirusTotalSummary, expiresAtEpochMs: Long) {
    dao.upsert(
      VtCacheEntity(
        sha256 = summary.sha256,
        verdictName = summary.verdict.name,
        maliciousCount = summary.maliciousCount,
        suspiciousCount = summary.suspiciousCount,
        harmlessCount = summary.harmlessCount,
        undetectedCount = summary.undetectedCount,
        permalink = summary.permalink,
        queriedAtEpochMs = summary.queriedAtEpochMs,
        expiresAtEpochMs = expiresAtEpochMs,
        note = summary.errorNote
      )
    )
  }

  override suspend fun clear() {
    dao.clearAll()
  }

  override fun observeValidCount(nowEpochMs: Long): Flow<Int> = dao.observeValidCount(nowEpochMs)
}

class InMemoryVtCacheStore : VtReputationCacheStore {
  private data class Entry(val summary: VirusTotalSummary, val expiresAt: Long)
  private val entries = ConcurrentHashMap<String, Entry>()

  override suspend fun get(sha256: String, nowEpochMs: Long): VirusTotalSummary? {
    val entry = entries[sha256] ?: return null
    return if (entry.expiresAt > nowEpochMs) entry.summary.copy(fromCache = true) else null
  }

  override suspend fun put(summary: VirusTotalSummary, expiresAtEpochMs: Long) {
    entries[summary.sha256] = Entry(summary, expiresAtEpochMs)
  }

  override suspend fun clear() {
    entries.clear()
  }

  override fun observeValidCount(nowEpochMs: Long): Flow<Int> =
    flowOf(entries.values.count { it.expiresAt > nowEpochMs })
}

sealed class VtConnectionTestResult {
  data class Success(val message: String) : VtConnectionTestResult()
  data class InvalidKey(val message: String) : VtConnectionTestResult()
  data class RateLimited(val message: String) : VtConnectionTestResult()
  data class NetworkError(val message: String) : VtConnectionTestResult()
}

data class VtRateLimitStatus(
  val requestsUsedInWindow: Int,
  val maxRequestsPerWindow: Int,
  val cooldownRemainingSeconds: Long
)

/**
 * Optional VirusTotal v3 SHA-256 reputation client.
 * - Zero build-time or hardcoded keys; reads user-configured key from encrypted ApiKeyStore.
 * - Two-tier L1 memory + L2 Room cache (24h TTL) for valid/404 verdicts; never caches errors.
 * - Sliding-window rate limiter (4 requests/min public API default) + HTTP 429 cooldown.
 * - Never attaches HTTP body/header loggers and sanitizes exception text to avoid leaking keys.
 */
class VirusTotalRepository(
  private val apiKeyStore: ApiKeyStore,
  private val cacheStore: VtReputationCacheStore = InMemoryVtCacheStore(),
  apiOverride: VirusTotalApi? = null,
  private val clock: () -> Long = { System.currentTimeMillis() },
  private val maxRequestsPerWindow: Int = 4,
  private val windowMs: Long = 60_000L,
  private val cacheTtlMs: Long = TimeUnit.HOURS.toMillis(24)
) {

  private data class MemoryCacheEntry(val summary: VirusTotalSummary, val expiresAt: Long)

  private val memoryCache = ConcurrentHashMap<String, MemoryCacheEntry>()
  private val rateMutex = Mutex()
  private val requestTimestamps = ArrayDeque<Long>()
  private var cooldownUntilEpochMs: Long = 0L

  // Deliberately NO HttpLoggingInterceptor so x-apikey is never written to Logcat.
  private val client by lazy {
    OkHttpClient.Builder()
      .connectTimeout(10, TimeUnit.SECONDS)
      .readTimeout(15, TimeUnit.SECONDS)
      .build()
  }

  private val api: VirusTotalApi by lazy {
    apiOverride ?: run {
      val moshi = Moshi.Builder().addLast(KotlinJsonAdapterFactory()).build()
      Retrofit.Builder()
        .baseUrl("https://www.virustotal.com/")
        .client(client)
        .addConverterFactory(MoshiConverterFactory.create(moshi))
        .build()
        .create(VirusTotalApi::class.java)
    }
  }

  fun isKeyConfigured(): Boolean = apiKeyStore.isVirusTotalKeyConfigured()

  fun getMaskedKeyHint(): String? = apiKeyStore.getMaskedKeyHint()

  fun observeCacheCount(): Flow<Int> = cacheStore.observeValidCount(clock())

  suspend fun clearCache() = withContext(Dispatchers.IO) {
    memoryCache.clear()
    cacheStore.clear()
  }

  suspend fun getRateLimitStatus(): VtRateLimitStatus = rateMutex.withLock {
    val now = clock()
    pruneWindowUnlocked(now)
    val cooldownSec = ((cooldownUntilEpochMs - now).coerceAtLeast(0L) + 999L) / 1000L
    VtRateLimitStatus(
      requestsUsedInWindow = requestTimestamps.size,
      maxRequestsPerWindow = maxRequestsPerWindow,
      cooldownRemainingSeconds = cooldownSec
    )
  }

  suspend fun testConnection(candidateKey: String? = null): VtConnectionTestResult =
    withContext(Dispatchers.IO) {
      val keyToTest = if (candidateKey != null) {
        val validated = AndroidKeystoreApiKeyStore.validateApiKeyFormat(candidateKey)
        if (validated.isFailure) {
          return@withContext VtConnectionTestResult.InvalidKey(
            validated.exceptionOrNull()?.message ?: "Invalid API key format."
          )
        }
        validated.getOrThrow()
      } else {
        apiKeyStore.getVirusTotalApiKey()
          ?: return@withContext VtConnectionTestResult.InvalidKey(
            "No VirusTotal API key configured in Settings."
          )
      }

      val waitSec = acquireRateSlotOrWaitSeconds()
      if (waitSec > 0L) {
        return@withContext VtConnectionTestResult.RateLimited(
          "Local rate limit active (max $maxRequestsPerWindow req/min). Retry in ${waitSec}s."
        )
      }

      runCatching {
        val response = api.getFileReport(keyToTest, TEST_KNOWN_EMPTY_SHA256)
        when {
          response.isSuccessful || response.code() == 404 ->
            VtConnectionTestResult.Success("Connected to VirusTotal v3 API cleanly (HTTP ${response.code()}).")
          response.code() == 401 || response.code() == 403 ->
            VtConnectionTestResult.InvalidKey("Authentication rejected (HTTP ${response.code()}). Verify your VirusTotal API key.")
          response.code() == 429 -> {
            applyCooldown(parseRetryAfterSeconds(response))
            VtConnectionTestResult.RateLimited("VirusTotal API rate limit or daily quota reached (HTTP 429).")
          }
          else ->
            VtConnectionTestResult.NetworkError("VirusTotal returned HTTP ${response.code()}.")
        }
      }.getOrElse { err ->
        VtConnectionTestResult.NetworkError(classifyNetworkError(err, keyToTest))
      }
    }

  suspend fun lookupSha256(sha256: String): VirusTotalSummary = withContext(Dispatchers.IO) {
    val cleanHash = sha256.lowercase().trim()
    val permalink = "https://www.virustotal.com/gui/file/$cleanHash"
    val now = clock()

    if (!SHA256_REGEX.matches(cleanHash)) {
      return@withContext unavailableSummary(
        sha256 = cleanHash,
        permalink = permalink,
        now = now,
        reason = "Invalid SHA-256 hash format; skipping lookup."
      )
    }

    // L1 cache check
    memoryCache[cleanHash]?.let { cached ->
      if (cached.expiresAt > now) {
        return@withContext cached.summary.copy(fromCache = true)
      } else {
        memoryCache.remove(cleanHash)
      }
    }

    // L2 Room cache check
    cacheStore.get(cleanHash, now)?.let { diskCached ->
      memoryCache[cleanHash] = MemoryCacheEntry(diskCached, now + cacheTtlMs)
      return@withContext diskCached.copy(fromCache = true)
    }

    // Key check (optional feature)
    val apiKey = apiKeyStore.getVirusTotalApiKey()
    if (apiKey.isNullOrBlank()) {
      return@withContext unavailableSummary(
        sha256 = cleanHash,
        permalink = permalink,
        now = now,
        reason = "VirusTotal API key not configured (optional). Configure in Settings to check cloud reputation."
      )
    }

    // Sliding-window rate limiter check
    val waitSec = acquireRateSlotOrWaitSeconds()
    if (waitSec > 0L) {
      return@withContext unavailableSummary(
        sha256 = cleanHash,
        permalink = permalink,
        now = now,
        reason = "VirusTotal rate limit ($maxRequestsPerWindow req/min) reached; retry in ${waitSec}s."
      )
    }

    return@withContext runCatching {
      val response = api.getFileReport(apiKey, cleanHash)
      when {
        response.isSuccessful -> {
          val stats = response.body()?.data?.attributes?.lastAnalysisStats
          val malicious = stats?.malicious ?: 0
          val suspicious = stats?.suspicious ?: 0
          val harmless = stats?.harmless ?: 0
          val undetected = stats?.undetected ?: 0
          val verdict = when {
            malicious > 0 -> VirusTotalVerdict.MALICIOUS
            suspicious > 0 -> VirusTotalVerdict.SUSPICIOUS
            harmless + undetected > 0 -> VirusTotalVerdict.CLEAN_REPUTATION
            else -> VirusTotalVerdict.UNKNOWN_HASH
          }
          val summary = VirusTotalSummary(
            sha256 = cleanHash,
            maliciousCount = malicious,
            suspiciousCount = suspicious,
            harmlessCount = harmless,
            undetectedCount = undetected,
            permalink = permalink,
            queriedAtEpochMs = now,
            verdict = verdict,
            fromCache = false
          )
          cacheValidSummary(summary, now)
          summary
        }
        response.code() == 404 -> {
          val summary = VirusTotalSummary(
            sha256 = cleanHash,
            maliciousCount = 0,
            suspiciousCount = 0,
            harmlessCount = 0,
            undetectedCount = 0,
            permalink = permalink,
            queriedAtEpochMs = now,
            verdict = VirusTotalVerdict.UNKNOWN_HASH,
            fromCache = false,
            errorNote = "Hash not indexed in VirusTotal (404). Unknown — not evidence of safety."
          )
          cacheValidSummary(summary, now)
          summary
        }
        response.code() == 401 || response.code() == 403 -> unavailableSummary(
          sha256 = cleanHash,
          permalink = permalink,
          now = now,
          reason = "VirusTotal rejected the API key (HTTP ${response.code()}). Update or test your key in Settings."
        )
        response.code() == 429 -> {
          applyCooldown(parseRetryAfterSeconds(response))
          unavailableSummary(
            sha256 = cleanHash,
            permalink = permalink,
            now = now,
            reason = "VirusTotal rate limit or quota exceeded (HTTP 429)."
          )
        }
        else -> unavailableSummary(
          sha256 = cleanHash,
          permalink = permalink,
          now = now,
          reason = "VirusTotal service error (HTTP ${response.code()})."
        )
      }
    }.getOrElse { err ->
      unavailableSummary(
        sha256 = cleanHash,
        permalink = permalink,
        now = now,
        reason = classifyNetworkError(err, apiKey)
      )
    }
  }

  private suspend fun cacheValidSummary(summary: VirusTotalSummary, now: Long) {
    val expiresAt = now + cacheTtlMs
    memoryCache[summary.sha256] = MemoryCacheEntry(summary, expiresAt)
    cacheStore.put(summary, expiresAt)
  }

  private suspend fun acquireRateSlotOrWaitSeconds(): Long = rateMutex.withLock {
    val now = clock()
    if (now < cooldownUntilEpochMs) {
      return@withLock ceil((cooldownUntilEpochMs - now) / 1000.0).toLong().coerceAtLeast(1L)
    }
    pruneWindowUnlocked(now)
    if (requestTimestamps.size >= maxRequestsPerWindow) {
      val oldest = requestTimestamps.first()
      val waitMs = ((oldest + windowMs) - now).coerceAtLeast(1000L)
      return@withLock ceil(waitMs / 1000.0).toLong().coerceAtLeast(1L)
    }
    requestTimestamps.addLast(now)
    0L
  }

  private fun pruneWindowUnlocked(now: Long) {
    val cutoff = now - windowMs
    while (requestTimestamps.isNotEmpty() && requestTimestamps.first() <= cutoff) {
      requestTimestamps.removeFirst()
    }
  }

  private suspend fun applyCooldown(seconds: Long) = rateMutex.withLock {
    val now = clock()
    cooldownUntilEpochMs = maxOf(cooldownUntilEpochMs, now + seconds.coerceIn(5L, 300L) * 1000L)
  }

  private fun parseRetryAfterSeconds(response: Response<*>): Long {
    val header = response.headers()["Retry-After"]?.trim()?.toLongOrNull()
    return header?.coerceIn(5L, 300L) ?: 60L
  }

  private fun unavailableSummary(
    sha256: String,
    permalink: String,
    now: Long,
    reason: String
  ) = VirusTotalSummary(
    sha256 = sha256,
    maliciousCount = 0,
    suspiciousCount = 0,
    harmlessCount = 0,
    undetectedCount = 0,
    permalink = permalink,
    queriedAtEpochMs = now,
    verdict = VirusTotalVerdict.UNAVAILABLE,
    fromCache = false,
    errorNote = reason
  )

  private fun classifyNetworkError(err: Throwable, keyToRedact: String): String {
    val base = when (err) {
      is UnknownHostException -> "Offline or DNS unavailable — could not reach VirusTotal."
      is SocketTimeoutException -> "VirusTotal request timed out."
      is IOException -> "Network error communicating with VirusTotal."
      else -> "Unexpected VirusTotal lookup error."
    }
    val rawDetail = err.message?.replace(keyToRedact, "[REDACTED]")?.take(120)
    return if (!rawDetail.isNullOrBlank() && err !is UnknownHostException && err !is SocketTimeoutException) {
      "$base ($rawDetail)"
    } else {
      base
    }
  }

  companion object {
    private val SHA256_REGEX = Regex("^[a-f0-9]{64}$")
    private const val TEST_KNOWN_EMPTY_SHA256 =
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
  }
}
