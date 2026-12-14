package com.example.domain.scanner

import com.example.domain.model.PrivilegeBackend

data class CommandResult(
  val exitCode: Int,
  val stdout: String,
  val stderr: String = "",
  val backend: PrivilegeBackend,
  val durationMs: Long = 0L
) {
  val isSuccess: Boolean get() = exitCode == 0
}

interface ShellExecutor {
  val backend: PrivilegeBackend
  suspend fun isReady(): Boolean
  suspend fun execReadOnly(command: String, timeoutMs: Long = 6000L): CommandResult
}

/**
 * Enforces read-only shell diagnostics across Wireless ADB and Shizuku.
 * Prevents any mutating, destructive, or package-modifying commands from ever being dispatched.
 */
object ReadOnlyCommandGuard {

  private val allowedCommands = listOf(
    "pm list packages",
    "pm path ",
    "dumpsys package",
    "dumpsys activity services",
    "dumpsys device_policy",
    "dumpsys accessibility",
    "dumpsys connectivity",
    "dumpsys netstats",
    "getprop",
    "getenforce",
    "settings get ",
    "ss ",
    "ip rule",
    "ip addr",
    "ip route",
    "cat /proc/net/tcp",
    "cat /proc/net/tcp6",
    "cat /proc/net/udp",
    "cat /proc/net/udp6",
    "ls /data/misc/user/",
    "ps -a",
    "ps ",
    "id",
    "uname"
  )

  private val forbiddenTokens = listOf(
    "rm ", "mv ", "cp ", "chmod ", "chown ", "kill ", "pkill ",
    "pm uninstall", "pm disable", "pm enable", "pm install", "pm clear",
    "setprop ", "settings put", "settings delete", "reboot", "su ", "svc ",
    ">", "<", "|", "&", ";", "`", "$(", "\n", "\r", ".."
  )

  fun validate(command: String): Result<String> {
    val normalized = command.trim()
    if (normalized.isEmpty()) {
      return Result.failure(IllegalArgumentException("Empty shell command rejected"))
    }
    val lower = normalized.lowercase()
    for (bad in forbiddenTokens) {
      if (lower.contains(bad)) {
        val display = bad.replace("\n", "\\n").replace("\r", "\\r")
        return Result.failure(SecurityException("Blocked non-read-only token '$display' in command"))
      }
    }
    val allowed = allowedCommands.any { pattern ->
      val base = pattern.trimEnd()
      lower == base || lower.startsWith("$base ")
    }
    return if (allowed) {
      Result.success(normalized)
    } else {
      Result.failure(SecurityException("Command '$normalized' is not in read-only audit allowlist"))
    }
  }
}
