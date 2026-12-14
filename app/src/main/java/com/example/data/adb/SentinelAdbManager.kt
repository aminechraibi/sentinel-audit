package com.example.data.adb

import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.os.Build
import android.util.Log
import com.example.domain.model.PrivilegeBackend
import com.example.domain.scanner.CommandResult
import com.example.domain.scanner.ReadOnlyCommandGuard
import com.example.domain.scanner.ShellExecutor
import io.github.muntashirakon.adb.AbsAdbConnectionManager
import java.io.ByteArrayOutputStream
import java.io.File
import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.cert.Certificate
import java.security.cert.CertificateFactory
import java.security.spec.PKCS8EncodedKeySpec
import java.util.Date
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder

sealed class AdbConnectionState {
  data object Disconnected : AdbConnectionState()
  data object Pairing : AdbConnectionState()
  data object Connecting : AdbConnectionState()
  data class Connected(
    val host: String,
    val port: Int,
    val identity: String
  ) : AdbConnectionState()
  data class Error(
    val message: String,
    val recoveryHint: String
  ) : AdbConnectionState()
}

data class DiscoveredAdbService(
  val serviceName: String,
  val host: String,
  val port: Int,
  val isPairing: Boolean
)

/**
 * Embedded Wireless ADB client backed by MuntashirAkon/libadb-android.
 * Generates and persists a local RSA-2048 identity + X.509 certificate for TLSv1.3 ADB pairing.
 */
class SentinelAdbManager private constructor(
  private val appContext: Context
) : AbsAdbConnectionManager(), ShellExecutor {

  override val backend: PrivilegeBackend = PrivilegeBackend.ADB_WIRELESS

  private val mutex = Mutex()
  private val privateKey: PrivateKey
  private val certificate: Certificate

  private val _state = MutableStateFlow<AdbConnectionState>(AdbConnectionState.Disconnected)
  val state: StateFlow<AdbConnectionState> = _state.asStateFlow()

  private val _discoveredPairing = MutableStateFlow<DiscoveredAdbService?>(null)
  val discoveredPairing: StateFlow<DiscoveredAdbService?> = _discoveredPairing.asStateFlow()

  private val _discoveredConnect = MutableStateFlow<DiscoveredAdbService?>(null)
  val discoveredConnect: StateFlow<DiscoveredAdbService?> = _discoveredConnect.asStateFlow()

  private var nsdManager: NsdManager? = null
  private var pairingListener: NsdManager.DiscoveryListener? = null
  private var connectListener: NsdManager.DiscoveryListener? = null
  private val resolveQueue = ConcurrentLinkedQueue<Pair<NsdServiceInfo, Boolean>>()
  private val isResolvingLegacy = AtomicBoolean(false)
  private val nsdExecutor = Executors.newSingleThreadExecutor { r ->
    Thread(r, "SentinelNsdExecutor").apply { isDaemon = true }
  }
  private val watchdogExecutor = Executors.newSingleThreadScheduledExecutor { r ->
    Thread(r, "SentinelAdbWatchdog").apply { isDaemon = true }
  }
  private val activeInfoCallbacks = mutableListOf<Any>()

  private var lastHost: String = "127.0.0.1"
  private var lastPort: Int = 5555

  init {
    setApi(Build.VERSION.SDK_INT)
    val keyPairAndCert = loadOrCreateIdentity(appContext)
    privateKey = keyPairAndCert.first
    certificate = keyPairAndCert.second
  }

  override fun getPrivateKey(): PrivateKey = privateKey

  override fun getCertificate(): Certificate = certificate

  override fun getDeviceName(): String = "SentinelAudit-${Build.MODEL.take(16)}"

  override suspend fun isReady(): Boolean = withContext(Dispatchers.IO) {
    runCatching { isConnected }.getOrDefault(false)
  }

  fun startNsdDiscovery() {
    if (nsdManager != null) return
    val manager = appContext.getSystemService(Context.NSD_SERVICE) as? NsdManager ?: return
    nsdManager = manager

    val pairListener = createDiscoveryListener(isPairing = true)
    val connListener = createDiscoveryListener(isPairing = false)
    pairingListener = pairListener
    connectListener = connListener

    var anyStarted = false
    runCatching {
      manager.discoverServices("_adb-tls-pairing._tcp.", NsdManager.PROTOCOL_DNS_SD, pairListener)
      anyStarted = true
    }.onFailure { Log.w(TAG, "Pairing mDNS discovery failed: ${it.message}") }

    runCatching {
      manager.discoverServices("_adb-tls-connect._tcp.", NsdManager.PROTOCOL_DNS_SD, connListener)
      anyStarted = true
    }.onFailure { Log.w(TAG, "Connect mDNS discovery failed: ${it.message}") }

    if (!anyStarted) {
      pairingListener = null
      connectListener = null
      nsdManager = null
    }
  }

  fun stopNsdDiscovery() {
    val manager = nsdManager ?: return
    pairingListener?.let { runCatching { manager.stopServiceDiscovery(it) } }
    connectListener?.let { runCatching { manager.stopServiceDiscovery(it) } }
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
      synchronized(activeInfoCallbacks) {
        activeInfoCallbacks.forEach { cb ->
          runCatching {
            manager.unregisterServiceInfoCallback(cb as NsdManager.ServiceInfoCallback)
          }
        }
        activeInfoCallbacks.clear()
      }
    }
    resolveQueue.clear()
    isResolvingLegacy.set(false)
    pairingListener = null
    connectListener = null
    nsdManager = null
  }

  private fun createDiscoveryListener(isPairing: Boolean): NsdManager.DiscoveryListener {
    return object : NsdManager.DiscoveryListener {
      override fun onDiscoveryStarted(regType: String) {}
      override fun onServiceFound(service: NsdServiceInfo) {
        resolveDiscoveredService(service, isPairing)
      }
      override fun onServiceLost(service: NsdServiceInfo) {
        if (isPairing) _discoveredPairing.value = null else _discoveredConnect.value = null
      }
      override fun onDiscoveryStopped(serviceType: String) {}
      override fun onStartDiscoveryFailed(serviceType: String, errorCode: Int) {
        Log.w(TAG, "mDNS startDiscoveryFailed($serviceType, code=$errorCode)")
        if (isPairing) pairingListener = null else connectListener = null
        if (pairingListener == null && connectListener == null) {
          nsdManager = null
        }
      }
      override fun onStopDiscoveryFailed(serviceType: String, errorCode: Int) {}
    }
  }

  private fun resolveDiscoveredService(service: NsdServiceInfo, isPairing: Boolean) {
    val manager = nsdManager ?: return
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
      val callback = object : NsdManager.ServiceInfoCallback {
        override fun onServiceInfoCallbackRegistrationFailed(errorCode: Int) {
          Log.w(TAG, "ServiceInfoCallback registration failed: $errorCode")
        }

        override fun onServiceUpdated(serviceInfo: NsdServiceInfo) {
          val host = serviceInfo.hostAddresses.firstOrNull()?.hostAddress ?: "127.0.0.1"
          val port = serviceInfo.port
          val entry = DiscoveredAdbService(serviceInfo.serviceName, host, port, isPairing)
          if (isPairing) _discoveredPairing.value = entry else _discoveredConnect.value = entry
        }

        override fun onServiceLost() {
          if (isPairing) _discoveredPairing.value = null else _discoveredConnect.value = null
        }

        override fun onServiceInfoCallbackUnregistered() {}
      }
      synchronized(activeInfoCallbacks) {
        activeInfoCallbacks += callback
      }
      runCatching {
        manager.registerServiceInfoCallback(service, nsdExecutor, callback)
      }
      return
    }

    resolveQueue.add(service to isPairing)
    drainLegacyResolveQueue()
  }

  @Suppress("DEPRECATION")
  private fun drainLegacyResolveQueue() {
    if (!isResolvingLegacy.compareAndSet(false, true)) return
    val next = resolveQueue.poll()
    if (next == null) {
      isResolvingLegacy.set(false)
      return
    }
    val (service, isPairing) = next
    val manager = nsdManager
    if (manager == null) {
      isResolvingLegacy.set(false)
      return
    }
    runCatching {
      manager.resolveService(
        service,
        object : NsdManager.ResolveListener {
          override fun onResolveFailed(serviceInfo: NsdServiceInfo, errorCode: Int) {
            isResolvingLegacy.set(false)
            drainLegacyResolveQueue()
          }

          override fun onServiceResolved(serviceInfo: NsdServiceInfo) {
            val host = serviceInfo.host?.hostAddress ?: "127.0.0.1"
            val port = serviceInfo.port
            val entry = DiscoveredAdbService(serviceInfo.serviceName, host, port, isPairing)
            if (isPairing) _discoveredPairing.value = entry else _discoveredConnect.value = entry
            isResolvingLegacy.set(false)
            drainLegacyResolveQueue()
          }
        }
      )
    }.onFailure {
      isResolvingLegacy.set(false)
    }
  }

  suspend fun pairDevice(
    host: String,
    pairingPort: Int,
    pairingCode: String
  ): Result<Unit> = withContext(Dispatchers.IO) {
    mutex.withLock {
      _state.value = AdbConnectionState.Pairing
      return@withLock runCatching {
        val cleanHost = host.trim().ifEmpty { "127.0.0.1" }
        val cleanCode = pairingCode.trim()
        val ok = pair(cleanHost, pairingPort, cleanCode)
        if (!ok) {
          throw IllegalStateException("Pairing handshake rejected by adbd on $cleanHost:$pairingPort")
        }
        lastHost = cleanHost
        _state.value = AdbConnectionState.Disconnected
      }.onFailure { err ->
        _state.value = AdbConnectionState.Error(
          message = err.message ?: "Wireless pairing failed",
          recoveryHint = classifyRecoveryHint(err)
        )
      }
    }
  }

  suspend fun connectManual(host: String, port: Int): Result<Unit> = withContext(Dispatchers.IO) {
    mutex.withLock {
      _state.value = AdbConnectionState.Connecting
      return@withLock runCatching {
        val cleanHost = host.trim().ifEmpty { "127.0.0.1" }
        val ok = connect(cleanHost, port)
        if (!ok || !isConnected) {
          throw IllegalStateException("Unable to establish ADB session to $cleanHost:$port")
        }
        lastHost = cleanHost
        lastPort = port
        val id = runShellUnlocked("id", 3000L).trim().ifBlank { "shell (uid=2000)" }
        _state.value = AdbConnectionState.Connected(cleanHost, port, id)
      }.onFailure { err ->
        _state.value = AdbConnectionState.Error(
          message = err.message ?: "ADB connection failed",
          recoveryHint = classifyRecoveryHint(err)
        )
      }
    }
  }

  suspend fun autoConnectLocal(timeoutMs: Long = 5000L): Result<Unit> = withContext(Dispatchers.IO) {
    mutex.withLock {
      _state.value = AdbConnectionState.Connecting
      return@withLock runCatching {
        val ok = autoConnect(appContext, timeoutMs)
        if (!ok || !isConnected) {
          val discovered = _discoveredConnect.value
          if (discovered != null && connect(discovered.host, discovered.port)) {
            lastHost = discovered.host
            lastPort = discovered.port
          } else {
            throw IllegalStateException("No active local Wireless Debugging endpoint found.")
          }
        }
        val id = runShellUnlocked("id", 3000L).trim().ifBlank { "shell (uid=2000)" }
        _state.value = AdbConnectionState.Connected(lastHost, lastPort, id)
      }.onFailure { err ->
        _state.value = AdbConnectionState.Error(
          message = err.message ?: "Auto-connect failed",
          recoveryHint = classifyRecoveryHint(err)
        )
      }
    }
  }

  suspend fun reconnectWithRecovery(): Result<Unit> {
    if (isReady()) return Result.success(Unit)
    closeSession()
    val auto = autoConnectLocal(4500L)
    if (auto.isSuccess) return auto
    return if (lastPort > 0) connectManual(lastHost, lastPort) else auto
  }

  suspend fun closeSession() = withContext(Dispatchers.IO) {
    mutex.withLock {
      runCatching { disconnect() }
      _state.value = AdbConnectionState.Disconnected
    }
  }

  override suspend fun execReadOnly(command: String, timeoutMs: Long): CommandResult =
    withContext(Dispatchers.IO) {
      val validated = ReadOnlyCommandGuard.validate(command)
      if (validated.isFailure) {
        return@withContext CommandResult(
          exitCode = -1,
          stdout = "",
          stderr = validated.exceptionOrNull()?.message ?: "Command rejected",
          backend = backend
        )
      }
      val start = System.currentTimeMillis()
      mutex.withLock {
        runCatching {
          if (!isConnected) {
            throw IllegalStateException("Wireless ADB not connected")
          }
          val out = runShellUnlocked(validated.getOrThrow(), timeoutMs)
          CommandResult(
            exitCode = 0,
            stdout = out,
            backend = backend,
            durationMs = System.currentTimeMillis() - start
          )
        }.getOrElse { err ->
          if (err.message?.contains("closed", true) == true || !runCatching { isConnected }.getOrDefault(false)) {
            _state.value = AdbConnectionState.Error(
              message = "ADB connection dropped: ${err.message}",
              recoveryHint = "Tap 'Reconnect' or verify Wireless Debugging is still enabled in Developer Options."
            )
          }
          CommandResult(
            exitCode = 1,
            stdout = "",
            stderr = err.message ?: "ADB shell execution failed",
            backend = backend,
            durationMs = System.currentTimeMillis() - start
          )
        }
      }
    }

  private fun runShellUnlocked(cmd: String, timeoutMs: Long): String {
    val effectiveTimeout = timeoutMs.coerceIn(1000L, 20_000L)
    val timedOut = AtomicBoolean(false)
    val stream = openStream("shell:$cmd")
    val timeoutTask = watchdogExecutor.schedule(
      {
        timedOut.set(true)
        runCatching { stream.close() }
      },
      effectiveTimeout,
      TimeUnit.MILLISECONDS
    )
    return try {
      stream.use { adbStream ->
        val input = adbStream.openInputStream()
        val buffer = ByteArray(8192)
        val out = ByteArrayOutputStream()
        while (!timedOut.get() && out.size() < 2_000_000) {
          val read = try {
            input.read(buffer)
          } catch (t: Throwable) {
            if (timedOut.get()) -1 else throw t
          }
          if (read == -1) break
          if (read > 0) out.write(buffer, 0, read)
        }
        if (timedOut.get()) {
          throw IllegalStateException("ADB shell command timed out after ${effectiveTimeout}ms")
        }
        out.toString(StandardCharsets.UTF_8.name())
      }
    } finally {
      timeoutTask.cancel(false)
    }
  }

  private fun classifyRecoveryHint(err: Throwable): String {
    val msg = (err.message ?: "").lowercase()
    return when {
      msg.contains("pairing") || msg.contains("auth") || msg.contains("certificate") ->
        "Pair this device again under Developer Options > Wireless debugging > Pair device with pairing code."
      msg.contains("refused") || msg.contains("econnrefused") ->
        "Wireless Debugging port rotated or toggled off. On Samsung One UI, also check Settings > Security and privacy > Auto Blocker (disable while auditing if ADB is blocked)."
      msg.contains("timeout") ->
        "Ensure Wi-Fi is connected and Wireless Debugging is active in Split-Screen / Picture-in-Picture."
      else ->
        "Toggle Wireless Debugging off and back on, confirm Samsung Auto Blocker isn't blocking ADB, and retry auto-connect."
    }
  }

  companion object {
    private const val TAG = "SentinelAdbManager"

    @Volatile
    private var instance: SentinelAdbManager? = null

    fun getInstance(context: Context): SentinelAdbManager =
      instance ?: synchronized(this) {
        instance ?: SentinelAdbManager(context.applicationContext).also { instance = it }
      }

    private fun loadOrCreateIdentity(context: Context): Pair<PrivateKey, Certificate> {
      val dir = File(context.filesDir, "adb_identity").apply { mkdirs() }
      val keyFile = File(dir, "adb_private.pk8")
      val certFile = File(dir, "adb_cert.der")

      if (keyFile.exists() && certFile.exists()) {
        runCatching {
          val keyBytes = keyFile.readBytes()
          val priv = KeyFactory.getInstance("RSA").generatePrivate(PKCS8EncodedKeySpec(keyBytes))
          val cert = CertificateFactory.getInstance("X.509").generateCertificate(certFile.inputStream())
          return priv to cert
        }.onFailure {
          Log.w(TAG, "Regenerating ADB identity after load failure: ${it.message}")
        }
      }

      val kpg = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }
      val kp = kpg.generateKeyPair()
      val now = System.currentTimeMillis()
      val notBefore = Date(now - TimeUnit.DAYS.toMillis(1))
      val notAfter = Date(now + TimeUnit.DAYS.toMillis(3650))
      val subject = X500Name("CN=SentinelAudit, O=SentinelAudit, C=US")
      val serial = BigInteger.valueOf(now)
      val builder = JcaX509v3CertificateBuilder(subject, serial, notBefore, notAfter, subject, kp.public)
      val signer = JcaContentSignerBuilder("SHA256withRSA").build(kp.private)
      val cert = JcaX509CertificateConverter().getCertificate(builder.build(signer))

      keyFile.writeBytes(kp.private.encoded)
      certFile.writeBytes(cert.encoded)
      return kp.private to cert
    }
  }
}
