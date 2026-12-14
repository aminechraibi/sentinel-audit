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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.outlined.CheckCircle
import androidx.compose.material.icons.outlined.DeleteOutline
import androidx.compose.material.icons.outlined.ErrorOutline
import androidx.compose.material.icons.outlined.Key
import androidx.compose.material.icons.outlined.LocalCafe
import androidx.compose.material.icons.outlined.NetworkCheck
import androidx.compose.material.icons.outlined.Palette
import androidx.compose.material.icons.outlined.Security
import androidx.compose.material.icons.outlined.Visibility
import androidx.compose.material.icons.outlined.VisibilityOff
import androidx.compose.material.icons.outlined.WarningAmber
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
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
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import com.example.data.local.prefs.UserSettings
import com.example.data.remote.VtConnectionTestResult
import com.example.data.remote.VtRateLimitStatus
import com.example.ui.components.semanticHighColor
import com.example.ui.components.semanticInfoColor
import com.example.ui.components.semanticMediumColor
import com.example.ui.viewmodel.VtTestUiState

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SettingsScreen(
  settings: UserSettings,
  vtKeyConfigured: Boolean,
  vtKeyMaskedHint: String?,
  vtCacheCount: Int,
  vtRateLimitStatus: VtRateLimitStatus,
  vtConnectionTestState: VtTestUiState,
  onSaveApiKey: (String, onSaved: () -> Unit) -> Unit,
  onClearApiKey: () -> Unit,
  onTestConnection: (String?) -> Unit,
  onClearVtCache: () -> Unit,
  onSetVirusTotalEnabled: (Boolean) -> Unit,
  onSetDarkThemeEnabled: (Boolean) -> Unit = {},
  onSetDynamicColorEnabled: (Boolean) -> Unit,
  onBack: () -> Unit
) {
  val uriHandler = LocalUriHandler.current
  var keyInput by remember { mutableStateOf("") }
  var showKeyWhileTyping by remember { mutableStateOf(false) }

  Column(modifier = Modifier.fillMaxSize()) {
    TopAppBar(
      title = { Text("Settings") },
      navigationIcon = {
        IconButton(
          onClick = onBack,
          modifier = Modifier.testTag("settings_back_button")
        ) {
          Icon(
            imageVector = Icons.AutoMirrored.Outlined.ArrowBack,
            contentDescription = "Back"
          )
        }
      }
    )

    Box(
      modifier = Modifier.fillMaxSize(),
      contentAlignment = Alignment.TopCenter
    ) {
      LazyColumn(
        modifier = Modifier
          .fillMaxSize()
          .widthIn(max = 840.dp)
          .testTag("settings_list"),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
      ) {
        // VirusTotal Optional API Configuration
        item {
          Card(
            shape = RoundedCornerShape(20.dp),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
            modifier = Modifier.fillMaxWidth()
          ) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
              Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Outlined.Key, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                Spacer(modifier = Modifier.width(8.dp))
                Column(modifier = Modifier.weight(1f)) {
                  Text("VirusTotal Cloud Intel (Optional)", style = MaterialTheme.typography.titleMedium)
                  Text(
                    text = if (vtKeyConfigured) {
                      "Encrypted key stored (${vtKeyMaskedHint ?: "Configured"})"
                    } else {
                      "Not configured — local scanning operates fully offline"
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = if (vtKeyConfigured) semanticInfoColor() else MaterialTheme.colorScheme.onSurfaceVariant
                  )
                }
              }

              Surface(
                shape = RoundedCornerShape(12.dp),
                color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f),
                modifier = Modifier.fillMaxWidth()
              ) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                  Text(
                    "Local-First Guarantee",
                    style = MaterialTheme.typography.labelLarge
                  )
                  Text(
                    "All local security scanning (packages, IOCs, hidden apps, APK hashes, certificates, Knox & network) works without VirusTotal. Unavailable or unconfigured lookups are never treated as evidence that an application is safe.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                  )
                }
              }

              Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
              ) {
                Column(modifier = Modifier.weight(1f)) {
                  Text("Auto-Check Suspicious APK Hashes", style = MaterialTheme.typography.bodyMedium)
                  Text(
                    "During Deep or Custom Scan, query SHA-256 hashes of suspicious/sideloaded apps.",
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

              HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

              OutlinedTextField(
                value = keyInput,
                onValueChange = { keyInput = it },
                label = { Text("Personal VirusTotal v3 API Key") },
                placeholder = { Text("Paste 64-character VirusTotal API key") },
                singleLine = true,
                visualTransformation = if (showKeyWhileTyping) VisualTransformation.None else PasswordVisualTransformation(),
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                trailingIcon = {
                  IconButton(onClick = { showKeyWhileTyping = !showKeyWhileTyping }) {
                    Icon(
                      imageVector = if (showKeyWhileTyping) Icons.Outlined.VisibilityOff else Icons.Outlined.Visibility,
                      contentDescription = if (showKeyWhileTyping) "Hide key" else "Show key"
                    )
                  }
                },
                modifier = Modifier
                  .fillMaxWidth()
                  .testTag("vt_api_key_input")
              )

              Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                Button(
                  onClick = {
                    onSaveApiKey(keyInput) {
                      keyInput = ""
                      showKeyWhileTyping = false
                    }
                  },
                  enabled = keyInput.isNotBlank(),
                  modifier = Modifier
                    .weight(1f)
                    .testTag("vt_save_key_button")
                ) {
                  Text("Save Key")
                }

                OutlinedButton(
                  onClick = { onTestConnection(keyInput.takeIf { it.isNotBlank() }) },
                  enabled = (keyInput.isNotBlank() || vtKeyConfigured) && vtConnectionTestState !is VtTestUiState.Testing,
                  modifier = Modifier
                    .weight(1f)
                    .testTag("vt_test_connection_button")
                ) {
                  if (vtConnectionTestState is VtTestUiState.Testing) {
                    CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("Testing…")
                  } else {
                    Icon(Icons.Outlined.NetworkCheck, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("Test API")
                  }
                }
              }

              if (vtKeyConfigured) {
                TextButton(
                  onClick = onClearApiKey,
                  modifier = Modifier
                    .align(Alignment.End)
                    .testTag("vt_clear_key_button")
                ) {
                  Icon(Icons.Outlined.DeleteOutline, contentDescription = null, modifier = Modifier.size(16.dp))
                  Spacer(modifier = Modifier.width(6.dp))
                  Text("Remove Stored API Key")
                }
              }

              if (vtConnectionTestState is VtTestUiState.Completed) {
                val res = vtConnectionTestState.result
                val (icon, color, message) = when (res) {
                  is VtConnectionTestResult.Success -> Triple(Icons.Outlined.CheckCircle, semanticInfoColor(), res.message)
                  is VtConnectionTestResult.InvalidKey -> Triple(Icons.Outlined.ErrorOutline, semanticHighColor(), res.message)
                  is VtConnectionTestResult.RateLimited -> Triple(Icons.Outlined.WarningAmber, semanticMediumColor(), res.message)
                  is VtConnectionTestResult.NetworkError -> Triple(Icons.Outlined.ErrorOutline, semanticHighColor(), res.message)
                }
                Surface(
                  shape = RoundedCornerShape(12.dp),
                  color = color.copy(alpha = 0.14f),
                  modifier = Modifier.fillMaxWidth()
                ) {
                  Row(
                    modifier = Modifier.padding(12.dp),
                    verticalAlignment = Alignment.CenterVertically
                  ) {
                    Icon(icon, contentDescription = null, tint = color, modifier = Modifier.size(18.dp))
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(message, style = MaterialTheme.typography.bodySmall, color = color)
                  }
                }
              }

              HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

              Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
              ) {
                Column(modifier = Modifier.weight(1f)) {
                  Text(
                    "VT Cache & Rate Limiter",
                    style = MaterialTheme.typography.labelLarge
                  )
                  Text(
                    "Cached hashes: $vtCacheCount (24h TTL) • Window: ${vtRateLimitStatus.requestsUsedInWindow}/${vtRateLimitStatus.maxRequestsPerWindow} req/min" +
                      if (vtRateLimitStatus.cooldownRemainingSeconds > 0) " • Cooldown ${vtRateLimitStatus.cooldownRemainingSeconds}s" else "",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                  )
                }
                OutlinedButton(
                  onClick = onClearVtCache,
                  enabled = vtCacheCount > 0,
                  modifier = Modifier.testTag("vt_clear_cache_button")
                ) {
                  Text("Clear Cache")
                }
              }

              Row(verticalAlignment = Alignment.Top) {
                Icon(
                  Icons.Outlined.Security,
                  contentDescription = null,
                  tint = MaterialTheme.colorScheme.secondary,
                  modifier = Modifier
                    .padding(top = 2.dp)
                    .size(16.dp)
                )
                Spacer(modifier = Modifier.width(6.dp))
                Text(
                  "Your API key is encrypted locally via Android Keystore (AES-256-GCM), never compiled into app code, never written to logs, and never included in exported JSON/HTML reports.",
                  style = MaterialTheme.typography.bodySmall,
                  color = MaterialTheme.colorScheme.onSurfaceVariant
                )
              }
            }
          }
        }

        // Appearance Card
        item {
          Card(
            shape = RoundedCornerShape(20.dp),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
            modifier = Modifier.fillMaxWidth()
          ) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
              Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Outlined.Palette, contentDescription = null, tint = MaterialTheme.colorScheme.secondary)
                Spacer(modifier = Modifier.width(8.dp))
                Text("Appearance", style = MaterialTheme.typography.titleMedium)
              }
              Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
              ) {
                Column(modifier = Modifier.weight(1f)) {
                  Text("Dark Theme", style = MaterialTheme.typography.bodyMedium)
                  Text(
                    "Light Forensic Slate is enabled by default; switch to Obsidian Dark mode anytime.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                  )
                }
                Switch(
                  checked = settings.darkThemeEnabled,
                  onCheckedChange = onSetDarkThemeEnabled,
                  modifier = Modifier.testTag("dark_theme_switch")
                )
              }
              HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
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
                  onCheckedChange = onSetDynamicColorEnabled,
                  modifier = Modifier.testTag("dynamic_color_switch")
                )
              }
            }
          }
        }

        // Support Card
        item {
          Card(
            shape = RoundedCornerShape(20.dp),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
            modifier = Modifier.fillMaxWidth()
          ) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
              Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Outlined.LocalCafe, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                Spacer(modifier = Modifier.width(8.dp))
                Text("Support", style = MaterialTheme.typography.titleMedium)
              }
              Text(
                text = "Found Sentinel Audit useful? A coffee goes a long way to support ongoing anti-spyware research and offline IOC updates.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
              )
              Button(
                onClick = { uriHandler.openUri("https://ko-fi.com/P5P21ZQGK2") },
                modifier = Modifier
                  .fillMaxWidth()
                  .testTag("support_kofi_button")
              ) {
                Icon(Icons.Outlined.LocalCafe, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(modifier = Modifier.width(8.dp))
                Text("Buy Me a Coffee on Ko-fi")
              }
            }
          }
        }
      }
    }
  }
}
