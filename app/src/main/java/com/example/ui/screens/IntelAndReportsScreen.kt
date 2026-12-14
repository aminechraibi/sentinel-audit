package com.example.ui.screens

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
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
import androidx.compose.material.icons.outlined.CloudSync
import androidx.compose.material.icons.outlined.DeleteOutline
import androidx.compose.material.icons.outlined.Description
import androidx.compose.material.icons.outlined.FileOpen
import androidx.compose.material.icons.outlined.Gavel
import androidx.compose.material.icons.outlined.History
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material.icons.outlined.Share
import androidx.compose.material.icons.outlined.VerifiedUser
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import com.example.data.export.ReportExporter
import com.example.data.local.db.ScanHistoryEntity
import com.example.data.local.prefs.UserSettings
import com.example.domain.ioc.IocIndicator
import com.example.domain.model.AllowlistRule
import com.example.domain.model.ScanReport
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun IntelAndReportsScreen(
  report: ScanReport?,
  settings: UserSettings,
  vtKeyConfigured: Boolean,
  vtKeyMaskedHint: String?,
  iocs: List<IocIndicator>,
  allowlist: List<AllowlistRule>,
  history: List<ScanHistoryEntity>,
  onImportIocFile: (android.net.Uri) -> Unit,
  onSyncIocUrl: (String) -> Unit,
  onClearCustomIocs: () -> Unit,
  onRemoveAllowlistRule: (String) -> Unit,
  onLoadHistoryReport: (ScanHistoryEntity) -> Unit,
  onDeleteHistoryReport: (String) -> Unit,
  onSetVirusTotalEnabled: (Boolean) -> Unit,
  onSetDynamicColorEnabled: (Boolean) -> Unit,
  onOpenSettings: () -> Unit
) {
  val context = LocalContext.current
  var feedUrl by remember(settings.customIocFeedUrl) { mutableStateOf(settings.customIocFeedUrl) }
  var showLicensesDialog by remember { mutableStateOf(false) }

  val iocFileLauncher = rememberLauncherForActivityResult(
    contract = ActivityResultContracts.OpenDocument()
  ) { uri ->
    if (uri != null) onImportIocFile(uri)
  }

  val saveJsonLauncher = rememberLauncherForActivityResult(
    contract = ActivityResultContracts.CreateDocument("application/json")
  ) { uri ->
    if (uri != null && report != null) {
      context.contentResolver.openOutputStream(uri)?.use { out ->
        out.write(ReportExporter.toJsonString(report).toByteArray())
      }
    }
  }

  val saveHtmlLauncher = rememberLauncherForActivityResult(
    contract = ActivityResultContracts.CreateDocument("text/html")
  ) { uri ->
    if (uri != null && report != null) {
      context.contentResolver.openOutputStream(uri)?.use { out ->
        out.write(ReportExporter.toHtmlString(report).toByteArray())
      }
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
      // Export Report Card
      item {
        Card(
          shape = RoundedCornerShape(18.dp),
          colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
          modifier = Modifier.fillMaxWidth()
        ) {
          Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
              Icon(Icons.Outlined.Description, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
              Spacer(modifier = Modifier.width(8.dp))
              Text("Forensic Report Export", style = MaterialTheme.typography.titleMedium)
            }
            if (report == null) {
              Text(
                "Run a scan first to export JSON or HTML forensic reports.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
              )
            } else {
              Text(
                "Active report: ${report.scanId} (${report.mode.label} • ${report.totalPackagesAudited} packages)",
                style = MaterialTheme.typography.bodySmall
              )
              Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                Button(
                  onClick = { saveJsonLauncher.launch("sentinel_audit_${report.scanId}.json") },
                  modifier = Modifier
                    .weight(1f)
                    .testTag("export_json_button")
                ) {
                  Text("Save JSON")
                }
                Button(
                  onClick = { saveHtmlLauncher.launch("sentinel_audit_${report.scanId}.html") },
                  modifier = Modifier
                    .weight(1f)
                    .testTag("export_html_button")
                ) {
                  Text("Save HTML")
                }
              }
              Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                OutlinedButton(
                  onClick = {
                    val intent = ReportExporter.createShareIntent(context, report, asHtml = false)
                    context.startActivity(android.content.Intent.createChooser(intent, "Share JSON Report"))
                  },
                  modifier = Modifier.weight(1f)
                ) {
                  Icon(Icons.Outlined.Share, contentDescription = null, modifier = Modifier.size(16.dp))
                  Spacer(modifier = Modifier.width(6.dp))
                  Text("Share JSON")
                }
                OutlinedButton(
                  onClick = {
                    val intent = ReportExporter.createShareIntent(context, report, asHtml = true)
                    context.startActivity(android.content.Intent.createChooser(intent, "Share HTML Report"))
                  },
                  modifier = Modifier.weight(1f)
                ) {
                  Icon(Icons.Outlined.Share, contentDescription = null, modifier = Modifier.size(16.dp))
                  Spacer(modifier = Modifier.width(6.dp))
                  Text("Share HTML")
                }
              }
            }
          }
        }
      }

      // Spyware IOC Database & Offline Rules
      item {
        Card(
          shape = RoundedCornerShape(18.dp),
          colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
          modifier = Modifier.fillMaxWidth()
        ) {
          Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            val bundledCount = iocs.count { it.isBundled }
            val customCount = iocs.count { !it.isBundled }
            Text("Spyware IOC Database (${iocs.size} active)", style = MaterialTheme.typography.titleMedium)
            Text(
              "Bundled offline baseline: $bundledCount • Imported STIX2/JSON: $customCount. Compatible with MVT (.stix2) and JSON indicator bundles.",
              style = MaterialTheme.typography.bodySmall,
              color = MaterialTheme.colorScheme.onSurfaceVariant
            )

            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
              OutlinedButton(
                onClick = { iocFileLauncher.launch(arrayOf("application/json", "*/*")) },
                modifier = Modifier
                  .weight(1f)
                  .testTag("import_ioc_file_button")
              ) {
                Icon(Icons.Outlined.FileOpen, contentDescription = null, modifier = Modifier.size(16.dp))
                Spacer(modifier = Modifier.width(6.dp))
                Text("Import .stix2/.json")
              }
              if (customCount > 0) {
                OutlinedButton(onClick = onClearCustomIocs, modifier = Modifier.weight(0.7f)) {
                  Text("Reset Custom")
                }
              }
            }

            OutlinedTextField(
              value = feedUrl,
              onValueChange = { feedUrl = it },
              label = { Text("HTTPS STIX2 / JSON IOC Feed URL") },
              singleLine = true,
              modifier = Modifier.fillMaxWidth()
            )
            Button(
              onClick = { onSyncIocUrl(feedUrl) },
              modifier = Modifier
                .fillMaxWidth()
                .testTag("sync_ioc_url_button")
            ) {
              Icon(Icons.Outlined.CloudSync, contentDescription = null, modifier = Modifier.size(18.dp))
              Spacer(modifier = Modifier.width(8.dp))
              Text("Update IOC Database Over HTTPS")
            }

            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
            Text("Offline Detection Policy", style = MaterialTheme.typography.titleSmall)
            Text(
              "• Apps are NEVER classified as malware solely for requesting sensitive permissions (Camera, Mic, Location, SMS). Multi-signal corroboration (IOCs, hidden launcher-less presence, debug/test-key signing, sideloaded Accessibility/Admin abuse) is required.",
              style = MaterialTheme.typography.bodySmall,
              color = MaterialTheme.colorScheme.onSurfaceVariant
            )
          }
        }
      }

      // Privacy & Optional VirusTotal Settings
      item {
        Card(
          shape = RoundedCornerShape(18.dp),
          colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
          modifier = Modifier.fillMaxWidth()
        ) {
          Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
              Icon(Icons.Outlined.VerifiedUser, contentDescription = null, tint = MaterialTheme.colorScheme.secondary)
              Spacer(modifier = Modifier.width(8.dp))
              Text("Privacy, VirusTotal & Appearance", style = MaterialTheme.typography.titleMedium)
            }
            Row(
              modifier = Modifier.fillMaxWidth(),
              horizontalArrangement = Arrangement.SpaceBetween,
              verticalAlignment = Alignment.CenterVertically
            ) {
              Column(modifier = Modifier.weight(1f)) {
                Text("Auto-Check Suspicious Hashes on VirusTotal", style = MaterialTheme.typography.bodyMedium)
                Text(
                  text = if (vtKeyConfigured) {
                    "Configured (${vtKeyMaskedHint ?: "Stored"}): Sends only SHA-256 hashes of suspicious non-system APKs."
                  } else {
                    "Optional: No API key configured. Local scanning works offline; configure your own key in Settings."
                  },
                  style = MaterialTheme.typography.bodySmall,
                  color = MaterialTheme.colorScheme.onSurfaceVariant
                )
              }
              Switch(
                checked = settings.virusTotalEnabled,
                onCheckedChange = onSetVirusTotalEnabled,
                modifier = Modifier.testTag("vt_opt_in_switch")
              )
            }
            OutlinedButton(
              onClick = onOpenSettings,
              modifier = Modifier
                .fillMaxWidth()
                .testTag("intel_open_settings_button")
            ) {
              Icon(Icons.Outlined.Settings, contentDescription = null, modifier = Modifier.size(16.dp))
              Spacer(modifier = Modifier.width(8.dp))
              Text("Configure VirusTotal Key & App Settings")
            }
            Row(
              modifier = Modifier.fillMaxWidth(),
              horizontalArrangement = Arrangement.SpaceBetween,
              verticalAlignment = Alignment.CenterVertically
            ) {
              Column(modifier = Modifier.weight(1f)) {
                Text("Material You Dynamic Color (Android 12+)", style = MaterialTheme.typography.bodyMedium)
                Text(
                  "Blend system wallpaper colors while preserving risk badge contrast.",
                  style = MaterialTheme.typography.bodySmall,
                  color = MaterialTheme.colorScheme.onSurfaceVariant
                )
              }
              Switch(
                checked = settings.dynamicColorEnabled,
                onCheckedChange = onSetDynamicColorEnabled
              )
            }
            OutlinedButton(
              onClick = { showLicensesDialog = true },
              modifier = Modifier
                .fillMaxWidth()
                .testTag("open_licenses_button")
            ) {
              Icon(Icons.Outlined.Gavel, contentDescription = null, modifier = Modifier.size(16.dp))
              Spacer(modifier = Modifier.width(8.dp))
              Text("Open Source Licenses & Studied Projects")
            }
          }
        }
      }

      // False-Positive Allowlist
      item {
        Text("False-Positive Allowlist (${allowlist.size})", style = MaterialTheme.typography.titleMedium)
      }
      if (allowlist.isEmpty()) {
        item {
          Text(
            "No suppressed findings. You can mark benign findings as false positives from the Findings screen.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
          )
        }
      } else {
        items(allowlist, key = { it.id }) { rule ->
          Surface(
            shape = RoundedCornerShape(12.dp),
            color = MaterialTheme.colorScheme.surface,
            modifier = Modifier.fillMaxWidth()
          ) {
            Row(
              modifier = Modifier.padding(12.dp),
              verticalAlignment = Alignment.CenterVertically
            ) {
              Column(modifier = Modifier.weight(1f)) {
                Text(rule.packageName, style = MaterialTheme.typography.labelLarge)
                Text("${rule.ruleId ?: "All rules"} • ${rule.reason}", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
              }
              IconButton(onClick = { onRemoveAllowlistRule(rule.id) }) {
                Icon(Icons.Outlined.DeleteOutline, contentDescription = "Remove allowlist rule")
              }
            }
          }
        }
      }

      // Scan History
      item {
        Row(verticalAlignment = Alignment.CenterVertically) {
          Icon(Icons.Outlined.History, contentDescription = null, modifier = Modifier.size(18.dp))
          Spacer(modifier = Modifier.width(6.dp))
          Text("Scan History (${history.size})", style = MaterialTheme.typography.titleMedium)
        }
      }
      items(history, key = { it.scanId }) { item ->
        val fmt = SimpleDateFormat("MMM d, yyyy HH:mm", Locale.getDefault())
        Surface(
          shape = RoundedCornerShape(12.dp),
          color = MaterialTheme.colorScheme.surface,
          modifier = Modifier.fillMaxWidth()
        ) {
          Row(
            modifier = Modifier.padding(12.dp),
            verticalAlignment = Alignment.CenterVertically
          ) {
            Column(modifier = Modifier.weight(1f)) {
              Text("${item.modeName} • ${item.scanId} (${item.overallSeverityName})", style = MaterialTheme.typography.titleSmall)
              Text(
                "${fmt.format(Date(item.startedAtEpochMs))} • ${item.totalPackages} apps • ${item.activeFindingsCount} findings",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
              )
            }
            TextButton(onClick = { onLoadHistoryReport(item) }) { Text("Load") }
            IconButton(onClick = { onDeleteHistoryReport(item.scanId) }) {
              Icon(Icons.Outlined.DeleteOutline, contentDescription = "Delete scan")
            }
          }
        }
      }
    }
  }

  if (showLicensesDialog) {
    AlertDialog(
      onDismissRequest = { showLicensesDialog = false },
      title = { Text("Licenses & Attribution") },
      text = {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
          Text("Embedded Libraries:", style = MaterialTheme.typography.titleSmall)
          Text("• libadb-android (MuntashirAkon) — Dual GPL-3.0-or-later / Apache-2.0", style = MaterialTheme.typography.bodySmall)
          Text("• Shizuku-API (RikkaApps) — MIT License", style = MaterialTheme.typography.bodySmall)
          Text("• Conscrypt & BouncyCastle — Apache-2.0 / MIT", style = MaterialTheme.typography.bodySmall)
          Text("• AndroidX Jetpack, Room, Navigation, Retrofit, Moshi — Apache-2.0", style = MaterialTheme.typography.bodySmall)
          Spacer(modifier = Modifier.height(4.dp))
          Text("Studied Architecture & Forensic References (Clean-Room Kotlin):", style = MaterialTheme.typography.titleSmall)
          Text("• AppManager (GPL-3.0) — APK signing & component auditing concepts", style = MaterialTheme.typography.bodySmall)
          Text("• uad-shizuku (GPL-3.0) — Shizuku package inspection patterns", style = MaterialTheme.typography.bodySmall)
          Text("• MVT (MVT License) — STIX2 IOC schema & forensic methodology", style = MaterialTheme.typography.bodySmall)
          Text("• PCAPdroid (GPL-3.0) & AOSP (Apache-2.0) — Rootless network & security APIs", style = MaterialTheme.typography.bodySmall)
        }
      },
      confirmButton = {
        TextButton(onClick = { showLicensesDialog = false }) { Text("Close") }
      }
    )
  }
}
