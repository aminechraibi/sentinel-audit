package com.example

import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.assertIsOff
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.performTextInput
import com.example.data.adb.AdbConnectionState
import com.example.data.local.prefs.UserSettings
import com.example.data.remote.VtConnectionTestResult
import com.example.data.remote.VtRateLimitStatus
import com.example.data.shizuku.ShizukuState
import com.example.domain.model.PrivilegeBackend
import com.example.domain.model.ScanMode
import com.example.ui.screens.DashboardScreen
import com.example.ui.screens.SettingsScreen
import com.example.ui.theme.SentinelAuditTheme
import com.example.ui.viewmodel.VtTestUiState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], qualifiers = "w412dp-h915dp")
class ComposeUiRobolectricTest {

  @get:Rule
  val composeRule = createComposeRule()

  @Test
  fun dashboardScreen_rendersNativeFallbackAndTriggersScanAndSettingsActions() {
    var startedMode: ScanMode? = null
    var openedSettings = false
    var selectedBackend: PrivilegeBackend? = null

    composeRule.setContent {
      SentinelAuditTheme {
        DashboardScreen(
          report = null,
          isScanning = false,
          scanProgress = null,
          settings = UserSettings(),
          adbState = AdbConnectionState.Disconnected,
          shizukuState = ShizukuState.NotInstalled,
          iocCount = 24,
          onSelectBackend = { selectedBackend = it },
          onStartScan = { startedMode = it },
          onUpdateCustomConfig = {},
          onNavigateToFindings = {},
          onNavigateToConnect = {},
          onOpenSettings = { openedSettings = true }
        )
      }
    }
    composeRule.waitForIdle()

    composeRule.onNodeWithText("Running in Native Android API Fallback").assertExists()
    composeRule.onNodeWithTag("quick_scan_button").performClick()
    composeRule.waitForIdle()
    assertEquals(ScanMode.QUICK, startedMode)

    composeRule.onNodeWithTag("deep_scan_button").performClick()
    composeRule.waitForIdle()
    assertEquals(ScanMode.DEEP, startedMode)

    composeRule.onNodeWithTag("backend_chip_adb_wireless").performClick()
    composeRule.waitForIdle()
    assertEquals(PrivilegeBackend.ADB_WIRELESS, selectedBackend)

    composeRule.onNodeWithTag("open_settings_button").performClick()
    composeRule.waitForIdle()
    assertTrue(openedSettings)
  }

  @Test
  fun settingsScreen_handlesOptionalVirusTotalKeyDarkThemeToggleAndSupportCard() {
    var savedKey: String? = null
    var testedWithKey: String? = null
    var clearedKey = false
    var toggledDarkTheme: Boolean? = null

    val sampleKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

    val defaultSettings = UserSettings(virusTotalEnabled = false)
    assertTrue(!defaultSettings.darkThemeEnabled)

    composeRule.setContent {
      SentinelAuditTheme {
        SettingsScreen(
          settings = defaultSettings,
          vtKeyConfigured = false,
          vtKeyMaskedHint = null,
          vtCacheCount = 0,
          vtRateLimitStatus = VtRateLimitStatus(0, 4, 0),
          vtConnectionTestState = VtTestUiState.Completed(
            VtConnectionTestResult.Success("Connected to VirusTotal v3 API cleanly (HTTP 200).")
          ),
          onSaveApiKey = { raw, onDone ->
            savedKey = raw
            onDone()
          },
          onClearApiKey = { clearedKey = true },
          onTestConnection = { testedWithKey = it },
          onClearVtCache = {},
          onSetVirusTotalEnabled = {},
          onSetDarkThemeEnabled = { toggledDarkTheme = it },
          onSetDynamicColorEnabled = {},
          onBack = {}
        )
      }
    }
    composeRule.waitForIdle()

    // Save & Test disabled when input is empty and no stored key
    composeRule.onNodeWithTag("vt_save_key_button").assertIsNotEnabled()
    composeRule.onNodeWithTag("vt_test_connection_button").assertIsNotEnabled()
    composeRule.onNodeWithText("Local-First Guarantee").assertExists()

    // Type user API key -> Test API & Save Key become enabled
    composeRule.onNodeWithTag("vt_api_key_input").performTextInput(sampleKey)
    composeRule.waitForIdle()

    composeRule.onNodeWithTag("vt_test_connection_button").assertIsEnabled().performClick()
    composeRule.waitForIdle()
    assertEquals(sampleKey, testedWithKey)

    composeRule.onNodeWithTag("vt_save_key_button").assertIsEnabled().performClick()
    composeRule.waitForIdle()
    assertEquals(sampleKey, savedKey)
    assertTrue(!clearedKey)

    // Scroll LazyColumn to Dark Theme switch -> default Off (Light theme default) -> toggles to true
    composeRule.onNodeWithTag("settings_list").performScrollToNode(hasTestTag("dark_theme_switch"))
    composeRule.onNodeWithTag("dark_theme_switch").assertIsOff().performClick()
    composeRule.waitForIdle()
    assertEquals(true, toggledDarkTheme)

    // Scroll LazyColumn to Support Ko-fi button
    composeRule.onNodeWithTag("settings_list").performScrollToNode(hasTestTag("support_kofi_button"))
    composeRule.onNodeWithTag("support_kofi_button").assertExists()
  }
}
