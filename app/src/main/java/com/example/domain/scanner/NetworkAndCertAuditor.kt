package com.example.domain.scanner

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import com.example.domain.ioc.IocIndicator
import com.example.domain.ioc.IocType
import com.example.domain.model.ActiveVpnInfo
import com.example.domain.model.NetworkAndCertInfo
import com.example.domain.model.NetworkConnectionEntry
import com.example.domain.model.PrivilegeBackend
import com.example.domain.model.UserCaCertInfo
import java.security.KeyStore
import java.security.MessageDigest
import java.security.cert.X509Certificate
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

class NetworkAndCertAuditor(private val context: Context) {

  suspend fun audit(
    iocs: List<IocIndicator>,
    executor: ShellExecutor?
  ): NetworkAndCertInfo = withContext(Dispatchers.IO) {
    val activeExecutor = if (executor != null && executor.isReady()) executor else null
    val elevatedReady = activeExecutor != null
    val backendUsed = activeExecutor?.backend ?: PrivilegeBackend.NATIVE

    val userCerts = collectUserCaCerts()
    val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
    val activeVpns = mutableListOf<ActiveVpnInfo>()
    var privateDnsMode: String? = null
    var privateDnsSpecifier: String? = null
    var httpProxy: String? = null

    if (cm != null) {
      @Suppress("DEPRECATION")
      val networks = cm.allNetworks
      for (network in networks) {
        val caps = cm.getNetworkCapabilities(network) ?: continue
        val lp = cm.getLinkProperties(network)
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
          val iface = lp?.interfaceName ?: "tun0"
          activeVpns += ActiveVpnInfo(
            interfaceName = iface,
            transportDescription = "VPN Transport Active",
            ownerPackage = null
          )
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && lp != null) {
          if (lp.isPrivateDnsActive) {
            privateDnsMode = if (lp.privateDnsServerName != null) "Strict / Custom" else "Opportunistic"
            privateDnsSpecifier = lp.privateDnsServerName
          } else if (privateDnsMode == null) {
            privateDnsMode = "Off / Automatic"
          }
        }
        lp?.httpProxy?.let { proxy ->
          if (!proxy.host.isNullOrBlank()) {
            httpProxy = "${proxy.host}:${proxy.port}"
          }
        }
      }
    }

    val connections = mutableListOf<NetworkConnectionEntry>()
    var connectionsAccessible = false
    var connectionsReason: String? = null

    if (activeExecutor != null) {
      val ssTunap = activeExecutor.execReadOnly("ss -tunap", 5000L)
      val ssOut = when {
        ssTunap.isSuccess && ssTunap.stdout.isNotBlank() && ssTunap.stdout.lineSequence().count() > 1 -> ssTunap.stdout
        else -> {
          val ssTuna = activeExecutor.execReadOnly("ss -tuna", 5000L)
          if (ssTuna.isSuccess && ssTuna.stdout.isNotBlank() && ssTuna.stdout.lineSequence().count() > 1) {
            ssTuna.stdout
          } else null
        }
      }

      if (ssOut != null) {
        connectionsAccessible = true
        connections += parseSsOutput(ssOut, iocs)
      } else {
        var anyProcRead = false
        listOf(
          "cat /proc/net/tcp" to "TCP",
          "cat /proc/net/tcp6" to "TCP6",
          "cat /proc/net/udp" to "UDP"
        ).forEach { (cmd, proto) ->
          val res = activeExecutor.execReadOnly(cmd, 4000L)
          if (res.isSuccess && res.stdout.isNotBlank()) {
            anyProcRead = true
            connections += parseProcNetTcp(res.stdout, proto, iocs)
          }
        }
        if (anyProcRead) {
          connectionsAccessible = true
        } else {
          connectionsAccessible = false
          connectionsReason = "Shell socket tools (ss / /proc/net) restricted on this device build."
        }
      }
    } else {
      connectionsReason =
        "Active socket & process enumeration is restricted to non-privileged apps on Android 10+ by SELinux. Pair Wireless ADB or enable Shizuku for live socket auditing (read-only)."
    }

    NetworkAndCertInfo(
      activeVpns = activeVpns,
      userCaCerts = userCerts,
      privateDnsMode = privateDnsMode,
      privateDnsSpecifier = privateDnsSpecifier,
      httpProxy = httpProxy,
      activeConnections = connections.take(160),
      connectionsAccessible = connectionsAccessible,
      connectionsInaccessibleReason = connectionsReason,
      backendUsed = backendUsed
    )
  }

  private fun collectUserCaCerts(): List<UserCaCertInfo> {
    return runCatching {
      val ks = KeyStore.getInstance("AndroidCAStore")
      ks.load(null, null)
      val aliases = ks.aliases()
      val out = mutableListOf<UserCaCertInfo>()
      while (aliases.hasMoreElements()) {
        val alias = aliases.nextElement()
        if (alias.startsWith("user:")) {
          val cert = ks.getCertificate(alias) as? X509Certificate ?: continue
          val sha256 = MessageDigest.getInstance("SHA-256")
            .digest(cert.encoded)
            .joinToString("") { "%02x".format(it) }
          out += UserCaCertInfo(
            alias = alias,
            subjectDn = cert.subjectX500Principal.name,
            issuerDn = cert.issuerX500Principal.name,
            sha256 = sha256,
            source = "AndroidCAStore (User)"
          )
        }
      }
      out
    }.getOrDefault(emptyList())
  }

  internal fun parseSsOutput(output: String, iocs: List<IocIndicator>): List<NetworkConnectionEntry> {
    val ipIocs = iocs.filter { it.type == IocType.IP_ADDRESS }
    return output.lineSequence().drop(1).mapNotNull { line ->
      val parts = line.trim().split(Regex("\\s+"))
      if (parts.size < 6) return@mapNotNull null
      val proto = parts[0]
      val state = parts[1]
      val local = parts[4]
      val remote = parts[5]
      val proc = if (parts.size > 6) parts.drop(6).joinToString(" ") else "unknown"
      val matched = ipIocs.firstOrNull { remote.contains(it.value) }?.family
      NetworkConnectionEntry(proto, local, remote, state, proc, matched)
    }.take(120).toList()
  }

  internal fun parseProcNetTcp(output: String, proto: String, iocs: List<IocIndicator>): List<NetworkConnectionEntry> {
    val ipIocs = iocs.filter { it.type == IocType.IP_ADDRESS }
    return output.lineSequence().drop(1).mapNotNull { line ->
      val parts = line.trim().split(Regex("\\s+"))
      if (parts.size < 8) return@mapNotNull null
      val localDecoded = decodeProcNetEndpoint(parts[1])
      val remoteDecoded = decodeProcNetEndpoint(parts[2])
      val state = decodeTcpState(parts[3])
      val uid = parts[7]
      val matched = ipIocs.firstOrNull { remoteDecoded.contains(it.value) }?.family
      NetworkConnectionEntry(proto, localDecoded, remoteDecoded, state, "uid=$uid", matched)
    }.take(120).toList()
  }

  internal fun decodeProcNetEndpoint(hexEndpoint: String): String {
    val split = hexEndpoint.split(':', limit = 2)
    if (split.size != 2) return hexEndpoint
    val ipHex = split[0].trim()
    val port = split[1].trim().toIntOrNull(16) ?: 0
    val host = when (ipHex.length) {
      8 -> decodeIpv4LittleEndian(ipHex)
      32 -> {
        val tail = ipHex.substring(24, 32)
        val prefix = ipHex.substring(0, 24).uppercase()
        if (prefix == "0000000000000000FFFF0000" || prefix == "00000000000000000000FFFF") {
          decodeIpv4LittleEndian(tail)
        } else {
          decodeIpv6ProcHex(ipHex)
        }
      }
      else -> ipHex
    }
    return "$host:$port"
  }

  private fun decodeIpv4LittleEndian(hex8: String): String {
    return runCatching {
      val b0 = hex8.substring(6, 8).toInt(16)
      val b1 = hex8.substring(4, 6).toInt(16)
      val b2 = hex8.substring(2, 4).toInt(16)
      val b3 = hex8.substring(0, 2).toInt(16)
      "$b0.$b1.$b2.$b3"
    }.getOrDefault(hex8)
  }

  private fun decodeIpv6ProcHex(hex32: String): String {
    return runCatching {
      val bytes = ByteArray(16)
      for (word in 0 until 4) {
        val base = word * 8
        // Linux /proc/net/tcp6 writes four 32-bit little-endian words
        bytes[word * 4 + 0] = hex32.substring(base + 6, base + 8).toInt(16).toByte()
        bytes[word * 4 + 1] = hex32.substring(base + 4, base + 6).toInt(16).toByte()
        bytes[word * 4 + 2] = hex32.substring(base + 2, base + 4).toInt(16).toByte()
        bytes[word * 4 + 3] = hex32.substring(base + 0, base + 2).toInt(16).toByte()
      }
      java.net.InetAddress.getByAddress(bytes).hostAddress ?: hex32
    }.getOrDefault(hex32)
  }

  private fun decodeTcpState(hexState: String): String = when (hexState.uppercase()) {
    "01" -> "ESTABLISHED"
    "02" -> "SYN_SENT"
    "03" -> "SYN_RECV"
    "04" -> "FIN_WAIT1"
    "05" -> "FIN_WAIT2"
    "06" -> "TIME_WAIT"
    "07" -> "CLOSE"
    "08" -> "CLOSE_WAIT"
    "09" -> "LAST_ACK"
    "0A" -> "LISTEN"
    "0B" -> "CLOSING"
    else -> "STATE_$hexState"
  }
}
