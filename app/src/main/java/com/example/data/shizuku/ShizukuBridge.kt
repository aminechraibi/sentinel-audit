package com.example.data.shizuku

import android.content.ComponentName
import android.content.Context
import android.content.ServiceConnection
import android.content.pm.PackageManager
import android.os.DeadObjectException
import android.os.IBinder
import android.os.RemoteException
import android.util.Log
import com.example.BuildConfig
import com.example.domain.model.PrivilegeBackend
import com.example.domain.scanner.CommandResult
import com.example.domain.scanner.ReadOnlyCommandGuard
import com.example.domain.scanner.ShellExecutor
import com.example.shizuku.IShellAuditService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import rikka.shizuku.Shizuku

sealed class ShizukuState {
  data object NotInstalled : ShizukuState()
  data object ServiceStopped : ShizukuState()
  data object PermissionRequired : ShizukuState()
  data object Binding : ShizukuState()
  data class Connected(val uid: Int) : ShizukuState()
  data class Error(val message: String) : ShizukuState()
}

object ShizukuBridge : ShellExecutor {

  private const val TAG = "ShizukuBridge"
  private const val REQ_CODE = 4201

  override val backend: PrivilegeBackend = PrivilegeBackend.SHIZUKU

  private lateinit var appContext: Context
  private var initialized = false
  private val mutex = Mutex()

  @Volatile
  private var userService: IShellAuditService? = null

  private val _state = MutableStateFlow<ShizukuState>(ShizukuState.NotInstalled)
  val state: StateFlow<ShizukuState> = _state.asStateFlow()

  private val userServiceArgs by lazy {
    Shizuku.UserServiceArgs(
      ComponentName(appContext.packageName, ShellAuditUserService::class.java.name)
    )
      .daemon(false)
      .processNameSuffix("shizuku_audit")
      .debuggable(BuildConfig.DEBUG)
      .version(BuildConfig.VERSION_CODE)
  }

  private val serviceConnection = object : ServiceConnection {
    override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
      val stub = IShellAuditService.Stub.asInterface(service)
      userService = stub
      val uid = runCatching { stub?.uid ?: -1 }.getOrDefault(-1)
      _state.value = ShizukuState.Connected(uid)
    }

    override fun onServiceDisconnected(name: ComponentName?) {
      userService = null
      refreshStatus()
    }
  }

  private val binderReceivedListener = Shizuku.OnBinderReceivedListener {
    refreshStatus()
  }

  private val binderDeadListener = Shizuku.OnBinderDeadListener {
    userService = null
    refreshStatus()
  }

  private val permissionResultListener =
    Shizuku.OnRequestPermissionResultListener { requestCode, grantResult ->
      if (requestCode == REQ_CODE) {
        if (grantResult == PackageManager.PERMISSION_GRANTED) {
          bindService()
        } else {
          _state.value = ShizukuState.PermissionRequired
        }
      }
    }

  fun initialize(context: Context) {
    if (initialized) return
    appContext = context.applicationContext
    initialized = true
    runCatching {
      Shizuku.addBinderReceivedListenerSticky(binderReceivedListener)
      Shizuku.addBinderDeadListener(binderDeadListener)
      Shizuku.addRequestPermissionResultListener(permissionResultListener)
    }.onFailure { Log.w(TAG, "Shizuku listener init warning: ${it.message}") }
    refreshStatus()
  }

  fun isShizukuAppInstalled(): Boolean {
    if (!initialized) return false
    return runCatching {
      appContext.packageManager.getPackageInfo("moe.shizuku.privileged.api", 0)
      true
    }.getOrDefault(false)
  }

  fun refreshStatus() {
    if (!initialized) return
    if (!isShizukuAppInstalled()) {
      _state.value = ShizukuState.NotInstalled
      return
    }
    val binderAlive = runCatching { Shizuku.pingBinder() }.getOrDefault(false)
    if (!binderAlive) {
      _state.value = ShizukuState.ServiceStopped
      return
    }
    if (runCatching { Shizuku.isPreV11() }.getOrDefault(false)) {
      _state.value = ShizukuState.Error("Shizuku version below v11 is unsupported.")
      return
    }
    val granted = runCatching {
      Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED
    }.getOrDefault(false)
    if (!granted) {
      _state.value = ShizukuState.PermissionRequired
      return
    }
    if (userService != null) {
      val uid = runCatching { userService?.uid ?: -1 }.getOrDefault(-1)
      if (uid >= 0) {
        _state.value = ShizukuState.Connected(uid)
        return
      }
    }
    bindService()
  }

  fun requestPermissionOrBind() {
    if (!initialized) return
    if (!isShizukuAppInstalled()) {
      _state.value = ShizukuState.NotInstalled
      return
    }
    if (!runCatching { Shizuku.pingBinder() }.getOrDefault(false)) {
      _state.value = ShizukuState.ServiceStopped
      return
    }
    val granted = runCatching {
      Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED
    }.getOrDefault(false)
    if (granted) {
      bindService()
    } else {
      runCatching { Shizuku.requestPermission(REQ_CODE) }
        .onFailure { _state.value = ShizukuState.Error(it.message ?: "Shizuku permission prompt failed") }
    }
  }

  private fun bindService() {
    _state.value = ShizukuState.Binding
    runCatching {
      Shizuku.bindUserService(userServiceArgs, serviceConnection)
    }.onFailure { err ->
      _state.value = ShizukuState.Error(err.message ?: "Failed to bind Shizuku UserService")
    }
  }

  override suspend fun isReady(): Boolean = withContext(Dispatchers.IO) {
    userService != null && runCatching { Shizuku.pingBinder() }.getOrDefault(false)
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
      val svc = userService
      if (svc == null) {
        return@withContext CommandResult(
          exitCode = -1,
          stdout = "",
          stderr = "Shizuku UserService is not bound",
          backend = backend
        )
      }
      mutex.withLock {
        runCatching {
          val raw = svc.executeCommand(validated.getOrThrow(), timeoutMs.toInt())
          if (raw.startsWith("__ERR__:")) {
            CommandResult(
              exitCode = 1,
              stdout = "",
              stderr = raw.removePrefix("__ERR__:"),
              backend = backend,
              durationMs = System.currentTimeMillis() - start
            )
          } else {
            CommandResult(
              exitCode = 0,
              stdout = raw,
              backend = backend,
              durationMs = System.currentTimeMillis() - start
            )
          }
        }.getOrElse { err ->
          if (err is DeadObjectException || err is RemoteException) {
            userService = null
            refreshStatus()
          }
          CommandResult(
            exitCode = 1,
            stdout = "",
            stderr = err.message ?: "Shizuku call failed",
            backend = backend,
            durationMs = System.currentTimeMillis() - start
          )
        }
      }
    }
}
