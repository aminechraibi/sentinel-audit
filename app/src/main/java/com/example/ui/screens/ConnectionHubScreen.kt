package com.example.ui.screens

import android.content.Intent
import android.provider.Settings
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.AutoFixHigh
import androidx.compose.material.icons.outlined.Cable
import androidx.compose.material.icons.outlined.ExpandLess
import androidx.compose.material.icons.outlined.ExpandMore
import androidx.compose.material.icons.outlined.OpenInNew
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material.icons.outlined.Security
import androidx.compose.material.icons.outlined.Terminal
import androidx.compose.material.icons.outlined.WifiTethering
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import com.example.data.adb.AdbConnectionState
import com.example.data.adb.DiscoveredAdbService
import com.example.data.local.prefs.UserSettings
import com.example.data.shizuku.ShizukuState
import com.example.ui.components.semanticHighColor
import com.example.ui.components.semanticInfoColor
import com.example.ui.components.semanticMediumColor

@Composable
fun ConnectionHubScreen(
  adbState: AdbConnectionState,
  discoveredPairing: DiscoveredAdbService?,
  discoveredConnect: DiscoveredAdbService?,
  shizukuState: ShizukuState,
  settings: UserSettings,
  onStartDiscovery: () -> Unit,
  onStopDiscovery: () -> Unit,
  onPairAdb: (host: String, port: String, code: String) -> Unit,
  onConnectAdb: (host: String, port: String) -> Unit,
  onAutoConnectAdb: () -> Unit,
  onReconnectAdb: () -> Unit,
  onDisconnectAdb: () -> Unit,
  onRefreshShizuku: () -> Unit,
  onRequestShizukuPermission: () -> Unit
) {
  val context = LocalContext.current

  DisposableEffect(Unit) {
    onStartDiscovery()
    onDispose { onStopDiscovery() }
  }

  var host by remember(settings.savedAdbHost) { mutableStateOf(settings.savedAdbHost) }
  var pairingPort by remember { mutableStateOf("") }
  var pairingCode by remember { mutableStateOf("") }
  var connectPort by remember(settings.savedAdbPort) {
    mutableStateOf(if (settings.savedAdbPort > 0) settings.savedAdbPort.toString() else "")
  }
  var showSamsungGuide by remember { mutableStateOf(true) }

  LaunchedEffect(discoveredPairing) {
    discoveredPairing?.let {
      host = it.host
      pairingPort = it.port.toString()
    }
  }
  LaunchedEffect(discoveredConnect) {
    discoveredConnect?.let {
      host = it.host
      connectPort = it.port.toString()
    }
  }

  Box(
    modifier = Modifier.fillMaxSize(),
    contentAlignment = Alignment.TopCenter
  ) {
    LazyColumn(
      modifier = Modifier
        .fillMaxSize()
        .widthIn(max = 840.dp),
      contentPadding = PaddingValues(16.dp),
      verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
      // Embedded Wireless ADB Card
      item {
        Card(
          shape = RoundedCornerShape(20.dp),
          colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
          modifier = Modifier.fillMaxWidth()
        ) {
          Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Row(
              modifier = Modifier.fillMaxWidth(),
              horizontalArrangement = Arrangement.SpaceBetween,
              verticalAlignment = Alignment.CenterVertically
            ) {
              Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Outlined.WifiTethering, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                Spacer(modifier = Modifier.width(10.dp))
                Column {
                  Text("On-Device Wireless ADB (libadb)", style = MaterialTheme.typography.titleMedium)
                  Text(
                    "Android 11+ self-pairing • No PC or root required",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                  )
                }
              }
            }

            // Live ADB Status Banner
            Surface(
              shape = RoundedCornerShape(12.dp),
              color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.6f),
              modifier = Modifier.fillMaxWidth()
            ) {
              Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                val (statusTitle, statusColor) = when (adbState) {
                  is AdbConnectionState.Connected -> "Connected (${adbState.host}:${adbState.port}) • ${adbState.identity}" to semanticInfoColor()
                  AdbConnectionState.Pairing -> "Pairing with local adbd…" to semanticMediumColor()
                  AdbConnectionState.Connecting -> "Establishing TLS ADB session…" to semanticMediumColor()
                  AdbConnectionState.Disconnected -> "Disconnected (Native fallback active)" to MaterialTheme.colorScheme.onSurfaceVariant
                  is AdbConnectionState.Error -> "Connection Error: ${adbState.message}" to semanticHighColor()
                }
                Text(statusTitle, style = MaterialTheme.typography.labelLarge, color = statusColor)
                if (adbState is AdbConnectionState.Error) {
                  Text(adbState.recoveryHint, style = MaterialTheme.typography.bodySmall)
                }
                if (discoveredPairing != null || discoveredConnect != null) {
                  Text(
                    text = "mDNS Detected: " +
                      (discoveredPairing?.let { "Pair port ${it.port}" } ?: "") +
                      (if (discoveredPairing != null && discoveredConnect != null) " • " else "") +
                      (discoveredConnect?.let { "Connect port ${it.port}" } ?: ""),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.primary
                  )
                }
              }
            }

            // Guided Step 1: Open Developer Options
            OutlinedButton(
              onClick = {
                val intent = Intent(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                runCatching { context.startActivity(intent) }
                  .onFailure {
                    context.startActivity(Intent(Settings.ACTION_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                  }
              },
              modifier = Modifier
                .fillMaxWidth()
                .testTag("open_dev_options_button")
            ) {
              Icon(Icons.Outlined.OpenInNew, contentDescription = null, modifier = Modifier.size(18.dp))
              Spacer(modifier = Modifier.width(8.dp))
              Text("Open Developer Options (Use Split-Screen to view code)")
            }

            Text(
              text = "Step 1 — Pair once: Enable Wireless debugging > tap 'Pair device with pairing code' and enter the 5-digit port & 6-digit code below.",
              style = MaterialTheme.typography.bodySmall,
              color = MaterialTheme.colorScheme.onSurfaceVariant
            )

            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
              OutlinedTextField(
                value = host,
                onValueChange = { host = it },
                label = { Text("Host") },
                singleLine = true,
                modifier = Modifier.weight(1.2f)
              )
              OutlinedTextField(
                value = pairingPort,
                onValueChange = { pairingPort = it.filter(Char::isDigit) },
                label = { Text("Pair Port") },
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                singleLine = true,
                modifier = Modifier
                  .weight(1f)
                  .testTag("adb_pairing_port_input")
              )
              OutlinedTextField(
                value = pairingCode,
                onValueChange = { pairingCode = it.filter(Char::isDigit).take(6) },
                label = { Text("6-Digit Code") },
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                singleLine = true,
                modifier = Modifier
                  .weight(1.1f)
                  .testTag("adb_pairing_code_input")
              )
            }

            Button(
              onClick = { onPairAdb(host, pairingPort, pairingCode) },
              modifier = Modifier
                .fillMaxWidth()
                .testTag("adb_pair_button")
            ) {
              Text("Pair Wireless ADB")
            }

            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

            Text(
              text = "Step 2 — Connect / Recover Session: Tap Auto-Connect or enter the port shown on the main Wireless Debugging screen.",
              style = MaterialTheme.typography.bodySmall,
              color = MaterialTheme.colorScheme.onSurfaceVariant
            )

            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
              OutlinedTextField(
                value = connectPort,
                onValueChange = { connectPort = it.filter(Char::isDigit) },
                label = { Text("Connection Port") },
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                singleLine = true,
                modifier = Modifier
                  .weight(1f)
                  .testTag("adb_connect_port_input")
              )
              Button(
                onClick = { onConnectAdb(host, connectPort) },
                modifier = Modifier
                  .align(Alignment.CenterVertically)
                  .testTag("adb_connect_button")
              ) {
                Text("Connect")
              }
            }

            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
              OutlinedButton(
                onClick = onAutoConnectAdb,
                modifier = Modifier
                  .weight(1f)
                  .testTag("adb_auto_connect_button")
              ) {
                Icon(Icons.Outlined.AutoFixHigh, contentDescription = null, modifier = Modifier.size(16.dp))
                Spacer(modifier = Modifier.width(6.dp))
                Text("Auto-Connect")
              }
              if (adbState is AdbConnectionState.Connected) {
                OutlinedButton(
                  onClick = onDisconnectAdb,
                  modifier = Modifier
                    .weight(1f)
                    .testTag("adb_disconnect_button")
                ) {
                  Text("Disconnect")
                }
              } else {
                OutlinedButton(
                  onClick = onReconnectAdb,
                  modifier = Modifier
                    .weight(1f)
                    .testTag("adb_reconnect_button")
                ) {
                  Icon(Icons.Outlined.Refresh, contentDescription = null, modifier = Modifier.size(16.dp))
                  Spacer(modifier = Modifier.width(6.dp))
                  Text("Recover")
                }
              }
            }
          }
        }
      }

      // Samsung Galaxy S25 & Auto Blocker Guide
      item {
        Card(
          shape = RoundedCornerShape(18.dp),
          colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f)),
          modifier = Modifier.fillMaxWidth()
        ) {
          Column(modifier = Modifier.padding(14.dp)) {
            Row(
              modifier = Modifier
                .fillMaxWidth()
                .clickable { showSamsungGuide = !showSamsungGuide },
              horizontalArrangement = Arrangement.SpaceBetween,
              verticalAlignment = Alignment.CenterVertically
            ) {
              Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.weight(1f)) {
                Icon(Icons.Outlined.Security, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                Spacer(modifier = Modifier.width(10.dp))
                Text("Samsung Galaxy S25 / One UI Auto Blocker Guide", style = MaterialTheme.typography.titleSmall)
              }
              Icon(
                imageVector = if (showSamsungGuide) Icons.Outlined.ExpandLess else Icons.Outlined.ExpandMore,
                contentDescription = "Toggle Samsung guide"
              )
            }
            AnimatedVisibility(visible = showSamsungGuide) {
              Column(modifier = Modifier.padding(top = 10.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(
                  "• If ADB pairing or 'pm/dumpsys' commands are rejected on Galaxy S25 / One UI 6.1–7+, check Settings > Security and privacy > Auto Blocker.",
                  style = MaterialTheme.typography.bodySmall
                )
                Text(
                  "• Auto Blocker ('Maximum restrictions' or 'Block commands by USB') can block ADB connections and shell inspection. Temporarily disable Auto Blocker during your forensic scan, then re-enable it afterward.",
                  style = MaterialTheme.typography.bodySmall
                )
                Text(
                  "• Wireless debugging requires an active Wi-Fi connection and refreshes its connection port whenever toggled.",
                  style = MaterialTheme.typography.bodySmall
                )
              }
            }
          }
        }
      }

      // Shizuku Integration Card
      item {
        Card(
          shape = RoundedCornerShape(20.dp),
          colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
          modifier = Modifier.fillMaxWidth()
        ) {
          Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
              Icon(Icons.Outlined.Terminal, contentDescription = null, tint = MaterialTheme.colorScheme.secondary)
              Spacer(modifier = Modifier.width(10.dp))
              Column {
                Text("Shizuku Integration (Optional)", style = MaterialTheme.typography.titleMedium)
                Text(
                  "Uses Shizuku-API UserService for read-only diagnostics",
                  style = MaterialTheme.typography.bodySmall,
                  color = MaterialTheme.colorScheme.onSurfaceVariant
                )
              }
            }

            val (shizukuStatusText, shizukuColor) = when (shizukuState) {
              ShizukuState.NotInstalled -> "Shizuku app is not installed on this device." to MaterialTheme.colorScheme.onSurfaceVariant
              ShizukuState.ServiceStopped -> "Shizuku is installed, but its background service is not running." to semanticMediumColor()
              ShizukuState.PermissionRequired -> "Shizuku is running — grant permission to Sentinel Audit." to semanticMediumColor()
              ShizukuState.Binding -> "Binding privileged read-only UserService…" to MaterialTheme.colorScheme.primary
              is ShizukuState.Connected -> "Shizuku UserService Active (UID ${shizukuState.uid})" to semanticInfoColor()
              is ShizukuState.Error -> "Shizuku Error: ${shizukuState.message}" to semanticHighColor()
            }
            Text(shizukuStatusText, style = MaterialTheme.typography.labelLarge, color = shizukuColor)

            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
              Button(
                onClick = onRequestShizukuPermission,
                enabled = shizukuState != ShizukuState.NotInstalled && shizukuState != ShizukuState.ServiceStopped,
                modifier = Modifier
                  .weight(1f)
                  .testTag("shizuku_grant_button")
              ) {
                Text("Connect / Authorize")
              }
              OutlinedButton(
                onClick = onRefreshShizuku,
                modifier = Modifier
                  .weight(1f)
                  .testTag("shizuku_refresh_button")
              ) {
                Text("Refresh Status")
              }
            }
          }
        }
      }

      // Native vs ADB vs Shizuku Capability Matrix
      item {
        Card(
          shape = RoundedCornerShape(18.dp),
          colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
          modifier = Modifier.fillMaxWidth()
        ) {
          Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
              Icon(Icons.Outlined.Cable, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
              Spacer(modifier = Modifier.width(8.dp))
              Text("Native vs Wireless ADB vs Shizuku", style = MaterialTheme.typography.titleMedium)
            }
            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
            ComparisonRow("APK SHA-256, Certs & Permissions", "Full", "Full", "Full")
            ComparisonRow("Accessibility & Device Admins", "Full", "Full", "Full")
            ComparisonRow("User CA Certs & Active VPNs", "Full", "Full", "Full")
            ComparisonRow("Hidden / Uninstalled User Apps", "Partial", "Full (-u)", "Full (-u)")
            ComparisonRow("Bootloader & SELinux getenforce", "Restricted", "Full", "Full")
            ComparisonRow("Samsung Knox Fuse & Auto Blocker", "Restricted", "Full", "Full")
            ComparisonRow("Live Network Sockets (ss / proc)", "Blocked", "Full", "Full")
            ComparisonRow("Background Running Services", "Own App", "Full", "Full")
          }
        }
      }
    }
  }
}

@Composable
private fun ComparisonRow(
  feature: String,
  nativeCap: String,
  adbCap: String,
  shizukuCap: String
) {
  Row(
    modifier = Modifier
      .fillMaxWidth()
      .padding(vertical = 3.dp),
    verticalAlignment = Alignment.CenterVertically
  ) {
    Text(feature, style = MaterialTheme.typography.bodySmall, modifier = Modifier.weight(1.7f))
    Text(nativeCap, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.weight(0.75f))
    Text(adbCap, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.primary, fontWeight = FontWeight.SemiBold, modifier = Modifier.weight(0.75f))
    Text(shizukuCap, style = MaterialTheme.typography.labelSmall, color = semanticInfoColor(), fontWeight = FontWeight.SemiBold, modifier = Modifier.weight(0.75f))
  }
}
