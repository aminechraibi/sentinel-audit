package com.example.ui.screens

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
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.CloudUpload
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material.icons.outlined.FilterList
import androidx.compose.material.icons.outlined.Info
import androidx.compose.material.icons.outlined.Search
import androidx.compose.material.icons.outlined.VisibilityOff
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.SecondaryTabRow
import androidx.compose.material3.Surface
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.domain.model.AppClassification
import com.example.domain.model.AuditFinding
import com.example.domain.model.FindingSeverity
import com.example.domain.model.PackageAuditInfo
import com.example.domain.model.ScanReport
import com.example.domain.model.VirusTotalVerdict
import com.example.ui.components.AppClassificationBadge
import com.example.ui.components.EmptyAuditState
import com.example.ui.components.SeverityBadge
import com.example.ui.components.semanticHighColor
import com.example.ui.components.semanticInfoColor
import com.example.ui.components.semanticMediumColor

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun FindingsScreen(
  report: ScanReport?,
  vtKeyConfigured: Boolean,
  vtLoadingPkg: String?,
  onSuppressFalsePositive: (AuditFinding, String) -> Unit,
  onCheckPackageVirusTotal: (packageName: String, sha256: String) -> Unit,
  onNavigateToConnect: () -> Unit,
  onOpenSettings: () -> Unit
) {
  var selectedTab by remember { mutableIntStateOf(0) }
  val tabs = listOf("Findings", "Packages", "Firmware", "Network")

  var selectedPackage by remember { mutableStateOf<PackageAuditInfo?>(null) }
  var findingToSuppress by remember { mutableStateOf<AuditFinding?>(null) }
  var suppressionReason by remember { mutableStateOf("") }

  Box(
    modifier = Modifier.fillMaxSize(),
    contentAlignment = Alignment.TopCenter
  ) {
    Column(
      modifier = Modifier
        .fillMaxSize()
        .widthIn(max = 840.dp)
    ) {
      SecondaryTabRow(selectedTabIndex = selectedTab) {
        tabs.forEachIndexed { index, title ->
          Tab(
            selected = selectedTab == index,
            onClick = { selectedTab = index },
            text = { Text(title, maxLines = 1, overflow = TextOverflow.Ellipsis) },
            modifier = Modifier.testTag("findings_tab_${title.lowercase()}")
          )
        }
      }

      if (report == null) {
        EmptyAuditState(
          title = "No Audit Data Available",
          message = "Run a Quick or Deep Scan from the Dashboard tab to inspect findings, packages, firmware integrity, and network state."
        )
      } else {
        when (selectedTab) {
          0 -> FindingsTabContent(
            findings = report.findings,
            onSuppressClick = { f ->
              suppressionReason = "Verified legitimate / expected behavior"
              findingToSuppress = f
            }
          )
          1 -> PackagesTabContent(
            packages = report.packages,
            onSelectPackage = { selectedPackage = it }
          )
          2 -> FirmwareTabContent(
            report = report,
            onNavigateToConnect = onNavigateToConnect
          )
          3 -> NetworkTabContent(
            report = report,
            onNavigateToConnect = onNavigateToConnect
          )
        }
      }
    }
  }

  // Package Forensic Detail Sheet
  selectedPackage?.let { pkg ->
    val livePkg = report?.packages?.firstOrNull { it.packageName == pkg.packageName } ?: pkg
    ModalBottomSheet(onDismissRequest = { selectedPackage = null }) {
      PackageDetailSheet(
        pkg = livePkg,
        vtKeyConfigured = vtKeyConfigured,
        vtLoading = vtLoadingPkg == livePkg.packageName,
        onCheckVirusTotal = { sha -> onCheckPackageVirusTotal(livePkg.packageName, sha) },
        onOpenSettings = {
          selectedPackage = null
          onOpenSettings()
        }
      )
    }
  }

  // False-Positive Suppression Dialog
  findingToSuppress?.let { finding ->
    AlertDialog(
      onDismissRequest = { findingToSuppress = null },
      title = { Text("Mark as False Positive") },
      text = {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
          Text(
            text = "Allowlist '${finding.appLabel ?: finding.packageName}' for rule ${finding.ruleId}. Audit evidence remains preserved.",
            style = MaterialTheme.typography.bodySmall
          )
          OutlinedTextField(
            value = suppressionReason,
            onValueChange = { suppressionReason = it },
            label = { Text("Reason") },
            singleLine = false,
            modifier = Modifier.fillMaxWidth()
          )
        }
      },
      confirmButton = {
        Button(
          onClick = {
            onSuppressFalsePositive(finding, suppressionReason)
            findingToSuppress = null
          },
          modifier = Modifier.testTag("confirm_suppress_button")
        ) {
          Text("Suppress")
        }
      },
      dismissButton = {
        TextButton(onClick = { findingToSuppress = null }) { Text("Cancel") }
      }
    )
  }
}

@Composable
private fun FindingsTabContent(
  findings: List<AuditFinding>,
  onSuppressClick: (AuditFinding) -> Unit
) {
  var filter by remember { mutableStateOf("ACTIVE") }
  val filtered = remember(findings, filter) {
    when (filter) {
      "HIGH" -> findings.filter { !it.isFalsePositiveSuppressed && (it.severity == FindingSeverity.CRITICAL || it.severity == FindingSeverity.HIGH) }
      "MED_LOW" -> findings.filter { !it.isFalsePositiveSuppressed && (it.severity == FindingSeverity.MEDIUM || it.severity == FindingSeverity.LOW) }
      "INFO" -> findings.filter { !it.isFalsePositiveSuppressed && it.severity == FindingSeverity.INFO }
      "SUPPRESSED" -> findings.filter { it.isFalsePositiveSuppressed }
      else -> findings.filter { !it.isFalsePositiveSuppressed }
    }
  }

  LazyColumn(
    contentPadding = PaddingValues(16.dp),
    verticalArrangement = Arrangement.spacedBy(10.dp),
    modifier = Modifier.fillMaxSize()
  ) {
    item {
      LazyRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        item { FilterChip(selected = filter == "ACTIVE", onClick = { filter = "ACTIVE" }, label = { Text("Active (${findings.count { !it.isFalsePositiveSuppressed }})") }) }
        item { FilterChip(selected = filter == "HIGH", onClick = { filter = "HIGH" }, label = { Text("Critical/High") }) }
        item { FilterChip(selected = filter == "MED_LOW", onClick = { filter = "MED_LOW" }, label = { Text("Med/Low") }) }
        item { FilterChip(selected = filter == "INFO", onClick = { filter = "INFO" }, label = { Text("Info") }) }
        item { FilterChip(selected = filter == "SUPPRESSED", onClick = { filter = "SUPPRESSED" }, label = { Text("Suppressed (${findings.count { it.isFalsePositiveSuppressed }})") }) }
      }
    }

    if (filtered.isEmpty()) {
      item {
        EmptyAuditState(
          title = "No Findings in This Filter",
          message = "No indicators or anomalies matched this severity tier."
        )
      }
    } else {
      items(filtered, key = { it.id }) { f ->
        Card(
          shape = RoundedCornerShape(16.dp),
          colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
          modifier = Modifier.fillMaxWidth()
        ) {
          Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(
              modifier = Modifier.fillMaxWidth(),
              horizontalArrangement = Arrangement.SpaceBetween,
              verticalAlignment = Alignment.CenterVertically
            ) {
              SeverityBadge(f.severity)
              Text(
                text = "+${f.riskPoints} pts • ${f.category.label}",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
              )
            }
            Text(text = f.title, style = MaterialTheme.typography.titleMedium)
            if (f.packageName != null) {
              Text(
                text = f.packageName,
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.primary
              )
            }
            Text(text = f.summary, style = MaterialTheme.typography.bodyMedium)

            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
            f.evidence.forEach { ev ->
              Column {
                Text(
                  text = "• [${ev.source.badge}] ${ev.signal}",
                  style = MaterialTheme.typography.labelLarge
                )
                Text(
                  text = ev.detail,
                  style = MaterialTheme.typography.bodySmall,
                  color = MaterialTheme.colorScheme.onSurfaceVariant
                )
              }
            }

            Surface(
              shape = RoundedCornerShape(10.dp),
              color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.6f),
              modifier = Modifier.fillMaxWidth()
            ) {
              Text(
                text = "Recommendation: ${f.recommendation}",
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.padding(10.dp)
              )
            }

            if (f.isFalsePositiveSuppressed) {
              Text(
                text = "Suppressed: ${f.suppressionReason}",
                style = MaterialTheme.typography.labelMedium,
                color = semanticInfoColor()
              )
            } else if (f.packageName != null && f.riskPoints > 0) {
              Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                TextButton(
                  onClick = { onSuppressClick(f) },
                  modifier = Modifier.testTag("suppress_fp_${f.packageName}")
                ) {
                  Icon(Icons.Outlined.VisibilityOff, contentDescription = null, modifier = Modifier.size(16.dp))
                  Spacer(modifier = Modifier.width(6.dp))
                  Text("Mark False Positive")
                }
              }
            }
          }
        }
      }
    }
  }
}

@Composable
private fun PackagesTabContent(
  packages: List<PackageAuditInfo>,
  onSelectPackage: (PackageAuditInfo) -> Unit
) {
  var query by remember { mutableStateOf("") }
  var pkgFilter by remember { mutableStateOf("ALL") }

  val filtered = remember(packages, query, pkgFilter) {
    packages.filter { p ->
      val matchesQuery = query.isBlank() ||
        p.appLabel.contains(query, ignoreCase = true) ||
        p.packageName.contains(query, ignoreCase = true)
      val matchesFilter = when (pkgFilter) {
        "MALICIOUS" -> p.classification == AppClassification.MALICIOUS
        "SUSPICIOUS" -> p.classification == AppClassification.SUSPICIOUS
        "UNKNOWN" -> p.classification == AppClassification.UNKNOWN
        "UNVERIFIED" -> p.classification == AppClassification.UNVERIFIED
        "HIDDEN" -> !p.isSystemApp && (!p.hasLauncherActivity || p.isHiddenOrUninstalledForUser)
        "SIDELOADED" -> !p.isSystemApp && !p.installerTrusted
        "PRIVILEGED" -> p.isActiveAccessibilityService || p.isActiveDeviceAdmin
        else -> true
      }
      matchesQuery && matchesFilter
    }
  }

  LazyColumn(
    contentPadding = PaddingValues(16.dp),
    verticalArrangement = Arrangement.spacedBy(10.dp),
    modifier = Modifier.fillMaxSize()
  ) {
    item {
      OutlinedTextField(
        value = query,
        onValueChange = { query = it },
        leadingIcon = { Icon(Icons.Outlined.Search, contentDescription = null) },
        placeholder = { Text("Search package ID or app name…") },
        singleLine = true,
        modifier = Modifier
          .fillMaxWidth()
          .testTag("packages_search_input")
      )
    }
    item {
      LazyRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        item { FilterChip(selected = pkgFilter == "ALL", onClick = { pkgFilter = "ALL" }, label = { Text("All (${packages.size})") }) }
        item { FilterChip(selected = pkgFilter == "MALICIOUS", onClick = { pkgFilter = "MALICIOUS" }, label = { Text("Malicious") }) }
        item { FilterChip(selected = pkgFilter == "SUSPICIOUS", onClick = { pkgFilter = "SUSPICIOUS" }, label = { Text("Suspicious") }) }
        item { FilterChip(selected = pkgFilter == "UNKNOWN", onClick = { pkgFilter = "UNKNOWN" }, label = { Text("Unknown") }) }
        item { FilterChip(selected = pkgFilter == "UNVERIFIED", onClick = { pkgFilter = "UNVERIFIED" }, label = { Text("Unverified") }) }
        item { FilterChip(selected = pkgFilter == "HIDDEN", onClick = { pkgFilter = "HIDDEN" }, label = { Text("Hidden / No Icon") }) }
        item { FilterChip(selected = pkgFilter == "SIDELOADED", onClick = { pkgFilter = "SIDELOADED" }, label = { Text("Sideloaded") }) }
        item { FilterChip(selected = pkgFilter == "PRIVILEGED", onClick = { pkgFilter = "PRIVILEGED" }, label = { Text("Admin / Acc") }) }
      }
    }

    items(filtered, key = { it.packageName }) { pkg ->
      Card(
        onClick = { onSelectPackage(pkg) },
        shape = RoundedCornerShape(14.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        modifier = Modifier
          .fillMaxWidth()
          .testTag("pkg_card_${pkg.packageName}")
      ) {
        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
          Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
          ) {
            Column(modifier = Modifier.weight(1f)) {
              Text(
                text = pkg.appLabel,
                style = MaterialTheme.typography.titleSmall,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
              )
              Text(
                text = pkg.packageName,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
              )
            }
            Spacer(modifier = Modifier.width(8.dp))
            AppClassificationBadge(pkg.classification)
          }
          Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            Text(
              text = "Risk: ${pkg.riskScore} (${pkg.severity.label})",
              style = MaterialTheme.typography.labelMedium,
              color = MaterialTheme.colorScheme.primary
            )
            Text(
              text = if (pkg.isSystemApp) "System" else if (pkg.installerTrusted) "Store" else "Sideloaded",
              style = MaterialTheme.typography.labelSmall,
              color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            if (!pkg.hasLauncherActivity && !pkg.isSystemApp) {
              Text("No Icon", style = MaterialTheme.typography.labelSmall, color = semanticHighColor())
            }
            if (pkg.isActiveAccessibilityService) {
              Text("Accessibility", style = MaterialTheme.typography.labelSmall, color = semanticHighColor())
            }
            if (pkg.isActiveDeviceAdmin) {
              Text("Admin", style = MaterialTheme.typography.labelSmall, color = semanticHighColor())
            }
          }
        }
      }
    }
  }
}

@Composable
private fun PackageDetailSheet(
  pkg: PackageAuditInfo,
  vtKeyConfigured: Boolean,
  vtLoading: Boolean,
  onCheckVirusTotal: (String) -> Unit,
  onOpenSettings: () -> Unit
) {
  val clipboard = LocalClipboardManager.current
  LazyColumn(
    contentPadding = PaddingValues(horizontal = 20.dp, vertical = 12.dp),
    verticalArrangement = Arrangement.spacedBy(12.dp),
    modifier = Modifier.fillMaxWidth()
  ) {
    item {
      Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
      ) {
        Column(modifier = Modifier.weight(1f)) {
          Text(pkg.appLabel, style = MaterialTheme.typography.titleLarge)
          Text(
            pkg.packageName,
            style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.primary
          )
        }
        AppClassificationBadge(pkg.classification)
      }
      Spacer(modifier = Modifier.height(6.dp))
      Text(
        text = pkg.classificationReason,
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant
      )
    }

    item {
      Surface(
        shape = RoundedCornerShape(14.dp),
        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.6f),
        modifier = Modifier.fillMaxWidth()
      ) {
        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
          Text("Version: ${pkg.versionName} (${pkg.versionCode}) • UID ${pkg.uid} • Target SDK ${pkg.targetSdk}", style = MaterialTheme.typography.bodySmall)
          Text("Installer: ${pkg.installerPackage ?: "Unknown / Manual Sideload"} (Trusted=${pkg.installerTrusted})", style = MaterialTheme.typography.bodySmall)
          Text("Flags: Debuggable=${pkg.isDebuggable}, TestOnly=${pkg.isTestOnly}, LauncherIcon=${pkg.hasLauncherActivity}", style = MaterialTheme.typography.bodySmall)
          Text("Inspected by: ${pkg.inspectedBy.displayName}", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.primary)
        }
      }
    }

    item {
      Text("APK SHA-256 Digest", style = MaterialTheme.typography.titleSmall)
      if (pkg.apkSha256 != null) {
        Row(verticalAlignment = Alignment.CenterVertically) {
          Text(
            text = pkg.apkSha256,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.primary,
            modifier = Modifier.weight(1f)
          )
          IconButton(onClick = { clipboard.setText(AnnotatedString(pkg.apkSha256)) }) {
            Icon(Icons.Outlined.ContentCopy, contentDescription = "Copy SHA-256")
          }
        }
        Spacer(modifier = Modifier.height(6.dp))
        if (vtKeyConfigured) {
          OutlinedButton(
            onClick = { onCheckVirusTotal(pkg.apkSha256) },
            enabled = !vtLoading,
            modifier = Modifier.fillMaxWidth()
          ) {
            Icon(Icons.Outlined.CloudUpload, contentDescription = null, modifier = Modifier.size(18.dp))
            Spacer(modifier = Modifier.width(8.dp))
            Text(if (vtLoading) "Querying VirusTotal…" else "Lookup SHA-256 on VirusTotal")
          }
        } else {
          OutlinedButton(
            onClick = onOpenSettings,
            modifier = Modifier.fillMaxWidth()
          ) {
            Icon(Icons.Outlined.CloudUpload, contentDescription = null, modifier = Modifier.size(18.dp))
            Spacer(modifier = Modifier.width(8.dp))
            Text("Configure Optional VirusTotal Key in Settings")
          }
        }
        pkg.virusTotalSummary?.let { vt ->
          Spacer(modifier = Modifier.height(6.dp))
          val verdictColor = when (vt.verdict) {
            VirusTotalVerdict.MALICIOUS, VirusTotalVerdict.SUSPICIOUS -> semanticHighColor()
            VirusTotalVerdict.UNKNOWN_HASH, VirusTotalVerdict.UNAVAILABLE -> semanticMediumColor()
            VirusTotalVerdict.CLEAN_REPUTATION -> semanticInfoColor()
            VirusTotalVerdict.NOT_QUERIED -> MaterialTheme.colorScheme.onSurfaceVariant
          }
          val cacheTag = if (vt.fromCache) " • Cached" else ""
          Text(
            text = if (vt.verdict == VirusTotalVerdict.CLEAN_REPUTATION || vt.verdict == VirusTotalVerdict.MALICIOUS || vt.verdict == VirusTotalVerdict.SUSPICIOUS) {
              "VirusTotal [${vt.verdict.label}$cacheTag]: ${vt.maliciousCount} malicious, ${vt.suspiciousCount} suspicious, ${vt.harmlessCount} harmless"
            } else {
              "VirusTotal [${vt.verdict.label}]: ${vt.errorNote ?: "Unavailable — never treated as evidence of safety."}"
            },
            style = MaterialTheme.typography.bodySmall,
            color = verdictColor
          )
        }
      } else {
        Text(
          text = "Not computed (run Deep Scan or enable APK SHA-256 in Custom Scan; some APEX/system partitions restrict direct file read).",
          style = MaterialTheme.typography.bodySmall,
          color = MaterialTheme.colorScheme.onSurfaceVariant
        )
      }
    }

    if (pkg.signingCerts.isNotEmpty()) {
      item {
        Text("Signing Certificates (${pkg.signingCerts.size})", style = MaterialTheme.typography.titleSmall)
        pkg.signingCerts.forEach { cert ->
          Surface(
            shape = RoundedCornerShape(12.dp),
            color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f),
            modifier = Modifier
              .fillMaxWidth()
              .padding(top = 6.dp)
          ) {
            Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(3.dp)) {
              Text("Subject: ${cert.subjectDn}", style = MaterialTheme.typography.bodySmall)
              Text("Issuer: ${cert.issuerDn}", style = MaterialTheme.typography.bodySmall)
              Text("SHA-256: ${cert.sha256}", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.primary)
              if (cert.isDebugOrTestCert) {
                Text("WARNING: Debug / AOSP Test-Key Certificate", style = MaterialTheme.typography.labelMedium, color = semanticHighColor())
              }
            }
          }
        }
      }
    }

    item {
      Text(
        "Granted Dangerous Permissions (${pkg.grantedDangerousPermissions.size})",
        style = MaterialTheme.typography.titleSmall
      )
      if (pkg.grantedDangerousPermissions.isEmpty()) {
        Text("None granted.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
      } else {
        Text(
          text = pkg.grantedDangerousPermissions.joinToString("\n") { "• ${it.substringAfterLast('.')}" },
          style = MaterialTheme.typography.bodySmall
        )
      }
    }

    if (pkg.unguardedExportedComponents.isNotEmpty()) {
      item {
        Text("Unguarded Exported Components (${pkg.unguardedExportedComponents.size})", style = MaterialTheme.typography.titleSmall)
        Text(
          text = pkg.unguardedExportedComponents.take(15).joinToString("\n") { "• $it" },
          style = MaterialTheme.typography.labelSmall,
          color = MaterialTheme.colorScheme.onSurfaceVariant
        )
      }
    }
    item { Spacer(modifier = Modifier.height(24.dp)) }
  }
}

@Composable
private fun FirmwareTabContent(
  report: ScanReport,
  onNavigateToConnect: () -> Unit
) {
  val sys = report.systemIntegrity
  val priv = report.privilegeSurface
  LazyColumn(
    contentPadding = PaddingValues(16.dp),
    verticalArrangement = Arrangement.spacedBy(10.dp),
    modifier = Modifier.fillMaxSize()
  ) {
    if (sys == null) {
      item {
        EmptyAuditState(
          title = "Firmware Module Skipped",
          message = "System Integrity was disabled in your Custom Scan options."
        )
      }
    } else {
      item {
        KeyValueCard(
          title = "Device & Build Integrity (${sys.backendUsed.badge})",
          rows = listOf(
            "Device" to sys.deviceModel,
            "Android / SDK" to "Android ${sys.androidVersion} (API ${sys.sdkInt})",
            "Security Patch" to sys.securityPatch,
            "Build Tags" to sys.buildTags,
            "Verified Boot" to (sys.verifiedBootState ?: "Inaccessible (needs ADB/Shizuku)"),
            "Flash Locked" to (sys.flashLocked ?: "Inaccessible (needs ADB/Shizuku)"),
            "VBMeta State" to (sys.vbmetaState ?: "Inaccessible (needs ADB/Shizuku)"),
            "SELinux Mode" to (sys.selinuxMode ?: "Inaccessible (needs ADB/Shizuku)"),
            "Storage Encrypted" to if (sys.deviceEncrypted) "Yes (File-Based Encryption)" else "No / Unknown",
            "USB / Wireless ADB" to "USB=${sys.adbEnabled ?: "?"} / WiFi=${sys.wirelessAdbEnabled ?: "Inaccessible"}"
          )
        )
      }

      if (sys.isSamsungDevice) {
        item {
          KeyValueCard(
            title = "Samsung Knox & One UI Indicators",
            rows = listOf(
              "Knox Warranty Bit" to (sys.knoxWarrantyBit ?: "Inaccessible (needs ADB/Shizuku)"),
              "Knox Version" to (sys.knoxSupportVersion ?: "Unavailable"),
              "Auto Blocker" to (sys.samsungAutoBlockerState ?: "Inaccessible (needs ADB/Shizuku)"),
              "CSC Region Code" to (sys.cscSalesCode ?: "Unavailable")
            )
          )
        }
      }

      if (sys.inaccessibleFields.isNotEmpty()) {
        item {
          Surface(
            shape = RoundedCornerShape(14.dp),
            color = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.35f),
            modifier = Modifier.fillMaxWidth()
          ) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
              Text("Inaccessible System Checks", style = MaterialTheme.typography.titleSmall)
              sys.inaccessibleFields.forEach {
                Text("• $it", style = MaterialTheme.typography.bodySmall)
              }
              OutlinedButton(onClick = onNavigateToConnect) {
                Text("Unlock with Wireless ADB or Shizuku")
              }
            }
          }
        }
      }
    }

    if (priv != null) {
      item {
        KeyValueCard(
          title = "Accessibility & Device Administrators",
          rows = listOf(
            "Enabled Accessibility Services" to "${priv.accessibilityServices.count { it.isEnabled }} of ${priv.accessibilityServices.size} installed",
            "Active Device Admins" to "${priv.deviceAdmins.size}",
            "Live Background Services" to if (priv.runningServicesAccessible) "${priv.runningServices.size} captured" else "Inaccessible in Native mode"
          )
        )
      }
      if (!priv.runningServicesAccessible && priv.runningServicesNote != null) {
        item {
          Text(
            text = priv.runningServicesNote,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
          )
        }
      }
    }
  }
}

@Composable
private fun NetworkTabContent(
  report: ScanReport,
  onNavigateToConnect: () -> Unit
) {
  val net = report.networkAndCerts
  LazyColumn(
    contentPadding = PaddingValues(16.dp),
    verticalArrangement = Arrangement.spacedBy(10.dp),
    modifier = Modifier.fillMaxSize()
  ) {
    if (net == null) {
      item {
        EmptyAuditState(
          title = "Network Module Skipped",
          message = "Network & Certificates module was disabled in Custom Scan options."
        )
      }
    } else {
      item {
        KeyValueCard(
          title = "Network & DNS Posture",
          rows = listOf(
            "Active VPN Tunnels" to if (net.activeVpns.isEmpty()) "None" else net.activeVpns.joinToString { it.interfaceName },
            "User-Installed Root CAs" to "${net.userCaCerts.size}",
            "Private DNS" to listOfNotNull(net.privateDnsMode, net.privateDnsSpecifier).joinToString(" • ").ifEmpty { "Unknown" },
            "Global HTTP Proxy" to (net.httpProxy ?: "None")
          )
        )
      }

      if (net.userCaCerts.isNotEmpty()) {
        item {
          Text("User CA Certificates (${net.userCaCerts.size})", style = MaterialTheme.typography.titleSmall)
        }
        items(net.userCaCerts) { cert ->
          Card(
            shape = RoundedCornerShape(14.dp),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
            modifier = Modifier.fillMaxWidth()
          ) {
            Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(3.dp)) {
              Text(cert.subjectDn, style = MaterialTheme.typography.titleSmall, color = semanticHighColor())
              Text("Issuer: ${cert.issuerDn}", style = MaterialTheme.typography.bodySmall)
              Text("SHA-256: ${cert.sha256}", style = MaterialTheme.typography.labelSmall)
            }
          }
        }
      }

      item {
        Text("Live Network Sockets", style = MaterialTheme.typography.titleSmall)
      }
      if (!net.connectionsAccessible) {
        item {
          Surface(
            shape = RoundedCornerShape(14.dp),
            color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.6f),
            modifier = Modifier.fillMaxWidth()
          ) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
              Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Outlined.Info, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                Spacer(modifier = Modifier.width(8.dp))
                Text("Socket Audit Unavailable in Native Mode", style = MaterialTheme.typography.titleSmall)
              }
              Text(
                text = net.connectionsInaccessibleReason ?: "Requires ADB or Shizuku.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
              )
              OutlinedButton(onClick = onNavigateToConnect) {
                Text("Connect Wireless ADB / Shizuku")
              }
            }
          }
        }
      } else if (net.activeConnections.isEmpty()) {
        item {
          Text("No active non-loopback sockets reported.", style = MaterialTheme.typography.bodySmall)
        }
      } else {
        items(net.activeConnections) { conn ->
          Surface(
            shape = RoundedCornerShape(12.dp),
            color = MaterialTheme.colorScheme.surface,
            modifier = Modifier.fillMaxWidth()
          ) {
            Column(modifier = Modifier.padding(10.dp)) {
              Text(
                text = "${conn.protocol} [${conn.state}] ${conn.localAddress} -> ${conn.remoteAddress}",
                style = MaterialTheme.typography.labelMedium
              )
              Text(
                text = conn.processInfo + (conn.matchedIoc?.let { " • IOC MATCH: $it" } ?: ""),
                style = MaterialTheme.typography.bodySmall,
                color = if (conn.matchedIoc != null) semanticHighColor() else MaterialTheme.colorScheme.onSurfaceVariant
              )
            }
          }
        }
      }
    }
  }
}

@Composable
private fun KeyValueCard(
  title: String,
  rows: List<Pair<String, String>>
) {
  Card(
    shape = RoundedCornerShape(16.dp),
    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
    modifier = Modifier.fillMaxWidth()
  ) {
    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
      Text(title, style = MaterialTheme.typography.titleMedium)
      HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
      rows.forEach { (k, v) ->
        Row(
          modifier = Modifier.fillMaxWidth(),
          horizontalArrangement = Arrangement.SpaceBetween,
          verticalAlignment = Alignment.Top
        ) {
          Text(
            text = k,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.weight(0.42f)
          )
          Spacer(modifier = Modifier.width(8.dp))
          Text(
            text = v,
            style = MaterialTheme.typography.labelMedium,
            modifier = Modifier.weight(0.58f)
          )
        }
      }
    }
  }
}
