package com.example.ui.screens

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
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
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Bolt
import androidx.compose.material.icons.outlined.Cable
import androidx.compose.material.icons.outlined.ManageSearch
import androidx.compose.material.icons.outlined.Security
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material.icons.outlined.Tune
import androidx.compose.material.icons.outlined.VerifiedUser
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.data.adb.AdbConnectionState
import com.example.data.local.prefs.UserSettings
import com.example.data.shizuku.ShizukuState
import com.example.domain.model.AppClassification
import com.example.domain.model.CustomScanConfig
import com.example.domain.model.FindingSeverity
import com.example.domain.model.PrivilegeBackend
import com.example.domain.model.ScanMode
import com.example.domain.model.ScanReport
import com.example.domain.scanner.ScanProgress
import com.example.ui.components.BackendBadge
import com.example.ui.components.CapabilityRow
import com.example.ui.components.EmptyAuditState
import com.example.ui.components.RiskPostureGauge
import com.example.ui.components.SeverityBadge
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun DashboardScreen(
  report: ScanReport?,
  isScanning: Boolean,
  scanProgress: ScanProgress?,
  settings: UserSettings,
  adbState: AdbConnectionState,
  shizukuState: ShizukuState,
  iocCount: Int,
  onSelectBackend: (PrivilegeBackend) -> Unit,
  onStartScan: (ScanMode) -> Unit,
  onUpdateCustomConfig: (CustomScanConfig) -> Unit,
  onNavigateToFindings: () -> Unit,
  onNavigateToConnect: () -> Unit,
  onOpenSettings: () -> Unit
) {
  var showCustomOptions by remember { mutableStateOf(false) }

  val adbConnected = adbState is AdbConnectionState.Connected
  val shizukuConnected = shizukuState is ShizukuState.Connected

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
      item {
        // Hero Security Posture Card
        Card(
          shape = RoundedCornerShape(24.dp),
          colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
          modifier = Modifier.fillMaxWidth()
        ) {
          Box(modifier = Modifier.fillMaxWidth()) {
            Image(
              painter = painterResource(id = R.drawable.img_audit_hero),
              contentDescription = null,
              contentScale = ContentScale.Crop,
              modifier = Modifier
                .matchParentSize()
                .alpha(0.32f)
            )
            Box(
              modifier = Modifier
                .matchParentSize()
                .background(
                  Brush.horizontalGradient(
                    listOf(
                      MaterialTheme.colorScheme.surface.copy(alpha = 0.94f),
                      MaterialTheme.colorScheme.surface.copy(alpha = 0.65f)
                    )
                  )
                )
            )
            Column(modifier = Modifier.padding(18.dp)) {
              Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
              ) {
                Column(modifier = Modifier.weight(1f)) {
                  Text(
                    text = "SENTINEL AUDIT",
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.primary
                  )
                  Text(
                    text = if (report != null) "Device Security Posture" else "Ready for Forensic Audit",
                    style = MaterialTheme.typography.headlineSmall
                  )
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                  BackendBadge(
                    backend = settings.preferredBackend,
                    isConnected = when (settings.preferredBackend) {
                      PrivilegeBackend.NATIVE -> true
                      PrivilegeBackend.ADB_WIRELESS -> adbConnected
                      PrivilegeBackend.SHIZUKU -> shizukuConnected
                    }
                  )
                  IconButton(
                    onClick = onOpenSettings,
                    modifier = Modifier.testTag("open_settings_button")
                  ) {
                    Icon(
                      imageVector = Icons.Outlined.Settings,
                      contentDescription = "Open Settings"
                    )
                  }
                }
              }

              Spacer(modifier = Modifier.height(14.dp))

              Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(16.dp)
              ) {
                RiskPostureGauge(
                  riskScore = report?.overallRiskScore ?: 0,
                  severity = report?.overallSeverity ?: FindingSeverity.INFO
                )
                Column(
                  modifier = Modifier.weight(1f),
                  verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                  if (report != null) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                      SeverityBadge(report.overallSeverity)
                      Spacer(modifier = Modifier.width(8.dp))
                      Text(
                        text = "${report.findings.count { !it.isFalsePositiveSuppressed && it.riskPoints > 0 }} active",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                      )
                    }
                    val dateFmt = SimpleDateFormat("MMM d, HH:mm", Locale.getDefault())
                    Text(
                      text = "Last ${report.mode.label} • ${dateFmt.format(Date(report.finishedAtEpochMs))}",
                      style = MaterialTheme.typography.bodySmall,
                      color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Text(
                      text = "${report.totalPackagesAudited} packages • $iocCount offline IOCs",
                      style = MaterialTheme.typography.labelMedium,
                      color = MaterialTheme.colorScheme.onSurface
                    )
                  } else {
                    Text(
                      text = "Read-only local inspection. Run Quick or Deep Scan to audit apps, signatures, Knox, certs & IOCs.",
                      style = MaterialTheme.typography.bodyMedium,
                      color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Text(
                      text = "$iocCount offline spyware IOCs loaded",
                      style = MaterialTheme.typography.labelMedium,
                      color = MaterialTheme.colorScheme.primary
                    )
                  }
                }
              }

              AnimatedVisibility(visible = isScanning && scanProgress != null) {
                Column(modifier = Modifier.padding(top = 14.dp)) {
                  Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween
                  ) {
                    Text(
                      text = scanProgress?.phase ?: "Scanning…",
                      style = MaterialTheme.typography.labelLarge,
                      color = MaterialTheme.colorScheme.primary
                    )
                    Text(
                      text = "${((scanProgress?.fraction ?: 0f) * 100).toInt()}%",
                      style = MaterialTheme.typography.labelMedium
                    )
                  }
                  Spacer(modifier = Modifier.height(6.dp))
                  LinearProgressIndicator(
                    progress = { scanProgress?.fraction ?: 0f },
                    modifier = Modifier
                      .fillMaxWidth()
                      .height(6.dp)
                      .clip(RoundedCornerShape(999.dp))
                  )
                  Spacer(modifier = Modifier.height(4.dp))
                  Text(
                    text = scanProgress?.detail ?: "",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1
                  )
                }
              }

              Spacer(modifier = Modifier.height(14.dp))

              // Backend Selector Chips
              Text(
                text = "Execution Privilege Mode",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
              )
              Spacer(modifier = Modifier.height(6.dp))
              Row(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                modifier = Modifier.fillMaxWidth()
              ) {
                PrivilegeBackend.entries.forEach { backend ->
                  val ready = when (backend) {
                    PrivilegeBackend.NATIVE -> true
                    PrivilegeBackend.ADB_WIRELESS -> adbConnected
                    PrivilegeBackend.SHIZUKU -> shizukuConnected
                  }
                  FilterChip(
                    selected = settings.preferredBackend == backend,
                    onClick = { onSelectBackend(backend) },
                    label = {
                      Text(
                        text = if (ready) backend.badge else "${backend.badge} • Setup",
                        style = MaterialTheme.typography.labelMedium
                      )
                    },
                    modifier = Modifier.testTag("backend_chip_${backend.name.lowercase()}")
                  )
                }
              }
            }
          }
        }
      }

      // Scan Launcher Row
      item {
        Text(
          text = "Audit Modes (Read-Only)",
          style = MaterialTheme.typography.titleMedium
        )
      }

      item {
        Row(
          modifier = Modifier.fillMaxWidth(),
          horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
          ScanModeCard(
            title = "Quick Scan",
            subtitle = "User apps, admins, certs, VPNs",
            icon = Icons.Outlined.Bolt,
            enabled = !isScanning,
            onClick = { onStartScan(ScanMode.QUICK) },
            modifier = Modifier
              .weight(1f)
              .testTag("quick_scan_button")
          )
          ScanModeCard(
            title = "Deep Scan",
            subtitle = "All apps, SHA-256, sockets, Knox",
            icon = Icons.Outlined.ManageSearch,
            enabled = !isScanning,
            highlighted = true,
            onClick = { onStartScan(ScanMode.DEEP) },
            modifier = Modifier
              .weight(1f)
              .testTag("deep_scan_button")
          )
        }
      }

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
                .clickable { showCustomOptions = !showCustomOptions },
              verticalAlignment = Alignment.CenterVertically,
              horizontalArrangement = Arrangement.SpaceBetween
            ) {
              Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Outlined.Tune, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                Spacer(modifier = Modifier.width(10.dp))
                Column {
                  Text("Custom Scan", style = MaterialTheme.typography.titleSmall)
                  Text(
                    "Select audit modules & SHA-256 depth",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                  )
                }
              }
              Button(
                onClick = { onStartScan(ScanMode.CUSTOM) },
                enabled = !isScanning,
                modifier = Modifier.testTag("custom_scan_button")
              ) {
                Text("Run")
              }
            }

            AnimatedVisibility(visible = showCustomOptions) {
              val cfg = settings.customScanConfig
              Column(
                modifier = Modifier.padding(top = 12.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp)
              ) {
                CustomToggleRow("Include System Packages", cfg.includeSystemPackages) {
                  onUpdateCustomConfig(cfg.copy(includeSystemPackages = it))
                }
                CustomToggleRow("Compute APK SHA-256 Digests", cfg.computeApkSha256) {
                  onUpdateCustomConfig(cfg.copy(computeApkSha256 = it))
                }
                CustomToggleRow("Inspect Exported Components", cfg.inspectExportedComponents) {
                  onUpdateCustomConfig(cfg.copy(inspectExportedComponents = it))
                }
                CustomToggleRow("Audit Accessibility & Device Admins", cfg.auditPrivilegeSurface) {
                  onUpdateCustomConfig(cfg.copy(auditPrivilegeSurface = it))
                }
                CustomToggleRow("Audit Firmware, Bootloader & Knox", cfg.auditSystemIntegrity) {
                  onUpdateCustomConfig(cfg.copy(auditSystemIntegrity = it))
                }
                CustomToggleRow("Audit VPNs, User CAs & Sockets", cfg.auditNetworkAndCerts) {
                  onUpdateCustomConfig(cfg.copy(auditNetworkAndCerts = it))
                }
              }
            }
          }
        }
      }

      if (!adbConnected && !shizukuConnected) {
        item {
          Surface(
            shape = RoundedCornerShape(16.dp),
            color = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.4f),
            modifier = Modifier.fillMaxWidth()
          ) {
            Row(
              modifier = Modifier.padding(14.dp),
              verticalAlignment = Alignment.CenterVertically
            ) {
              Icon(
                imageVector = Icons.Outlined.Cable,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary
              )
              Spacer(modifier = Modifier.width(12.dp))
              Column(modifier = Modifier.weight(1f)) {
                Text(
                  text = "Running in Native Android API Fallback",
                  style = MaterialTheme.typography.titleSmall
                )
                Text(
                  text = "Pair on-device Wireless ADB or connect Shizuku to unlock SELinux, Knox e-fuse, hidden apps, and live socket auditing.",
                  style = MaterialTheme.typography.bodySmall,
                  color = MaterialTheme.colorScheme.onSurfaceVariant
                )
              }
              Spacer(modifier = Modifier.width(8.dp))
              OutlinedButton(
                onClick = onNavigateToConnect,
                modifier = Modifier.testTag("dashboard_connect_cta")
              ) {
                Text("Setup")
              }
            }
          }
        }
      }

      if (report == null) {
        item {
          EmptyAuditState(
            title = "No Scan Recorded Yet",
            message = "Tap Quick Scan or Deep Scan above. All inspection happens locally on-device with zero simulated results."
          )
        }
      } else {
        item {
          Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
          ) {
            Text("Scan Telemetry Summary", style = MaterialTheme.typography.titleMedium)
            OutlinedButton(
              onClick = onNavigateToFindings,
              modifier = Modifier.testTag("view_findings_button")
            ) {
              Text("Inspect Findings")
            }
          }
        }

        item {
          Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp)
          ) {
            MetricMiniCard("Audited Apps", "${report.totalPackagesAudited}", Modifier.weight(1f))
            MetricMiniCard("Hidden User", "${report.hiddenPackagesCount}", Modifier.weight(1f))
            MetricMiniCard("Sideloaded", "${report.sideloadedPackagesCount}", Modifier.weight(1f))
            MetricMiniCard("Suppressed", "${report.suppressedFindingsCount}", Modifier.weight(1f))
          }
        }

        item {
          Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
          ) {
            MetricMiniCard(
              "Malicious",
              "${report.packages.count { it.classification == AppClassification.MALICIOUS }}",
              Modifier.weight(1f)
            )
            MetricMiniCard(
              "Suspicious",
              "${report.packages.count { it.classification == AppClassification.SUSPICIOUS }}",
              Modifier.weight(1f)
            )
            MetricMiniCard(
              "Unknown",
              "${report.packages.count { it.classification == AppClassification.UNKNOWN }}",
              Modifier.weight(1f)
            )
            MetricMiniCard(
              "Unverified",
              "${report.packages.count { it.classification == AppClassification.UNVERIFIED }}",
              Modifier.weight(1f)
            )
          }
        }

        item {
          Text(
            text = "Capability Coverage Matrix",
            style = MaterialTheme.typography.titleMedium
          )
        }

        items(report.capabilities, key = { it.checkId }) { cap ->
          CapabilityRow(
            item = cap,
            onUnlockClick = if (cap.unlockHint != null) onNavigateToConnect else null
          )
        }
      }
    }
  }
}

@Composable
private fun ScanModeCard(
  title: String,
  subtitle: String,
  icon: ImageVector,
  enabled: Boolean,
  highlighted: Boolean = false,
  onClick: () -> Unit,
  modifier: Modifier = Modifier
) {
  Card(
    onClick = onClick,
    enabled = enabled,
    shape = RoundedCornerShape(18.dp),
    colors = CardDefaults.cardColors(
      containerColor = if (highlighted) {
        MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.65f)
      } else {
        MaterialTheme.colorScheme.surface
      }
    ),
    modifier = modifier
  ) {
    Column(modifier = Modifier.padding(14.dp)) {
      Icon(
        imageVector = icon,
        contentDescription = title,
        tint = if (highlighted) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.secondary,
        modifier = Modifier.size(26.dp)
      )
      Spacer(modifier = Modifier.height(10.dp))
      Text(text = title, style = MaterialTheme.typography.titleMedium)
      Spacer(modifier = Modifier.height(2.dp))
      Text(
        text = subtitle,
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant
      )
    }
  }
}

@Composable
private fun MetricMiniCard(
  label: String,
  value: String,
  modifier: Modifier = Modifier
) {
  Surface(
    shape = RoundedCornerShape(14.dp),
    color = MaterialTheme.colorScheme.surface,
    modifier = modifier
  ) {
    Column(
      modifier = Modifier.padding(horizontal = 10.dp, vertical = 12.dp),
      horizontalAlignment = Alignment.CenterHorizontally
    ) {
      Text(
        text = value,
        style = MaterialTheme.typography.titleLarge,
        fontWeight = FontWeight.Bold,
        color = MaterialTheme.colorScheme.primary
      )
      Spacer(modifier = Modifier.height(2.dp))
      Text(
        text = label,
        style = MaterialTheme.typography.labelSmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        maxLines = 1
      )
    }
  }
}

@Composable
private fun CustomToggleRow(
  label: String,
  checked: Boolean,
  onCheckedChange: (Boolean) -> Unit
) {
  Row(
    modifier = Modifier
      .fillMaxWidth()
      .padding(vertical = 2.dp),
    verticalAlignment = Alignment.CenterVertically,
    horizontalArrangement = Arrangement.SpaceBetween
  ) {
    Text(text = label, style = MaterialTheme.typography.bodyMedium)
    Switch(checked = checked, onCheckedChange = onCheckedChange)
  }
}
