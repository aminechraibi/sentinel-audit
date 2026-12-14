package com.example.data.shizuku

import android.content.Context
import android.os.Process
import androidx.annotation.Keep
import com.example.domain.scanner.ReadOnlyCommandGuard
import com.example.shizuku.IShellAuditService
import java.io.BufferedReader
import java.io.InputStreamReader
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.system.exitProcess

/**
 * Runs inside Shizuku's privileged UserService process (UID 2000 shell or UID 0 root).
 * Strictly enforces ReadOnlyCommandGuard before executing any diagnostic command.
 */
@Keep
class ShellAuditUserService(
  @Suppress("UNUSED_PARAMETER") private val context: Context
) : IShellAuditService.Stub() {

  private val watchdog = Executors.newSingleThreadScheduledExecutor { r ->
    Thread(r, "ShizukuWatchdog").apply { isDaemon = true }
  }

  override fun executeCommand(command: String, timeoutMs: Int): String {
    val validated = ReadOnlyCommandGuard.validate(command)
    if (validated.isFailure) {
      return "__ERR__:${validated.exceptionOrNull()?.message}"
    }
    val effectiveTimeout = timeoutMs.toLong().coerceIn(1000L, 15_000L)
    val timedOut = AtomicBoolean(false)
    return try {
      val proc = ProcessBuilder("sh", "-c", validated.getOrThrow())
        .redirectErrorStream(true)
        .start()
      val killer = watchdog.schedule(
        {
          timedOut.set(true)
          if (proc.isAlive) proc.destroyForcibly()
        },
        effectiveTimeout,
        TimeUnit.MILLISECONDS
      )
      try {
        val sb = StringBuilder()
        BufferedReader(InputStreamReader(proc.inputStream)).use { reader ->
          var chars = 0
          val maxChars = 1_500_000
          var line = reader.readLine()
          while (line != null && chars < maxChars && !timedOut.get()) {
            sb.appendLine(line)
            chars += line.length + 1
            line = reader.readLine()
          }
        }
        proc.waitFor(1000L, TimeUnit.MILLISECONDS)
        if (proc.isAlive) proc.destroyForcibly()
        if (timedOut.get()) {
          "__ERR__:Shizuku command timed out after ${effectiveTimeout}ms"
        } else {
          sb.toString()
        }
      } finally {
        killer.cancel(false)
        if (proc.isAlive) proc.destroyForcibly()
      }
    } catch (t: Throwable) {
      "__ERR__:${t.message}"
    }
  }

  override fun getUid(): Int = Process.myUid()

  override fun destroy() {
    exitProcess(0)
  }
}
