package com.example

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Cable
import androidx.compose.material.icons.filled.FolderSpecial
import androidx.compose.material.icons.filled.Policy
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.outlined.Cable
import androidx.compose.material.icons.outlined.FolderSpecial
import androidx.compose.material.icons.outlined.Policy
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.navigation.NavDestination.Companion.hasRoute
import androidx.navigation.NavGraph.Companion.findStartDestination
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import com.example.ui.screens.ConnectionHubScreen
import com.example.ui.screens.DashboardScreen
import com.example.ui.screens.FindingsScreen
import com.example.ui.screens.IntelAndReportsScreen
import com.example.ui.screens.SettingsScreen
import com.example.ui.theme.SentinelAuditTheme
import com.example.ui.viewmodel.SentinelViewModel
import kotlinx.serialization.Serializable

@Serializable data object DashboardRoute
@Serializable data object FindingsRoute
@Serializable data object ConnectRoute
@Serializable data object IntelRoute
@Serializable data object SettingsRoute

private data class NavDestinationItem<T : Any>(
  val route: T,
  val label: String,
  val selectedIcon: ImageVector,
  val unselectedIcon: ImageVector,
  val tag: String
)

class MainActivity : ComponentActivity() {
  override fun onCreate(savedInstanceState: Bundle?) {
    super.onCreate(savedInstanceState)
    enableEdgeToEdge()
    setContent {
      val vm: SentinelViewModel = viewModel()
      val settings by vm.settings.collectAsStateWithLifecycle()

      SentinelAuditTheme(
        darkTheme = settings.darkThemeEnabled,
        dynamicColor = settings.dynamicColorEnabled
      ) {
        SentinelAppShell(vm = vm)
      }
    }
  }
}

@Composable
private fun SentinelAppShell(vm: SentinelViewModel) {
  val navController = rememberNavController()
  val snackbarHostState = remember { SnackbarHostState() }

  val report by vm.currentReport.collectAsStateWithLifecycle()
  val isScanning by vm.isScanning.collectAsStateWithLifecycle()
  val scanProgress by vm.scanProgress.collectAsStateWithLifecycle()
  val settings by vm.settings.collectAsStateWithLifecycle()
  val adbState by vm.adbState.collectAsStateWithLifecycle()
  val discoveredPairing by vm.discoveredPairing.collectAsStateWithLifecycle()
  val discoveredConnect by vm.discoveredConnect.collectAsStateWithLifecycle()
  val shizukuState by vm.shizukuState.collectAsStateWithLifecycle()
  val iocs by vm.iocs.collectAsStateWithLifecycle()
  val allowlist by vm.allowlist.collectAsStateWithLifecycle()
  val history by vm.scanHistory.collectAsStateWithLifecycle()
  val statusMessage by vm.statusMessage.collectAsStateWithLifecycle()
  val vtLoadingPkg by vm.vtLookupLoadingPkg.collectAsStateWithLifecycle()
  val vtKeyConfigured by vm.vtKeyConfigured.collectAsStateWithLifecycle()
  val vtKeyMaskedHint by vm.vtKeyMaskedHint.collectAsStateWithLifecycle()
  val vtCacheCount by vm.vtCacheCount.collectAsStateWithLifecycle()
  val vtConnectionTestState by vm.vtConnectionTestState.collectAsStateWithLifecycle()
  val vtRateLimitStatus by vm.vtRateLimitStatus.collectAsStateWithLifecycle()

  LaunchedEffect(statusMessage) {
    statusMessage?.let { msg ->
      snackbarHostState.showSnackbar(msg)
      vm.clearStatusMessage()
    }
  }

  val navItems = remember {
    listOf(
      NavDestinationItem(DashboardRoute, "Audit", Icons.Filled.Shield, Icons.Outlined.Shield, "nav_audit"),
      NavDestinationItem(FindingsRoute, "Findings", Icons.Filled.Policy, Icons.Outlined.Policy, "nav_findings"),
      NavDestinationItem(ConnectRoute, "Connect", Icons.Filled.Cable, Icons.Outlined.Cable, "nav_connect"),
      NavDestinationItem(IntelRoute, "Reports", Icons.Filled.FolderSpecial, Icons.Outlined.FolderSpecial, "nav_reports")
    )
  }

  val backStackEntry by navController.currentBackStackEntryAsState()
  val currentDest = backStackEntry?.destination
  val isSettingsScreen = currentDest?.hasRoute(SettingsRoute::class) == true

  fun navigateTop(route: Any) {
    navController.navigate(route) {
      popUpTo(navController.graph.findStartDestination().id) { saveState = true }
      launchSingleTop = true
      restoreState = true
    }
  }

  BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
    val useNavRail = maxWidth >= 600.dp

    Scaffold(
      contentWindowInsets = WindowInsets.safeDrawing,
      snackbarHost = { SnackbarHost(snackbarHostState) },
      bottomBar = {
        if (!useNavRail && !isSettingsScreen) {
          NavigationBar {
            navItems.forEach { item ->
              val selected = currentDest?.hasRoute(item.route::class) == true
              NavigationBarItem(
                selected = selected,
                onClick = { navigateTop(item.route) },
                icon = {
                  Icon(
                    imageVector = if (selected) item.selectedIcon else item.unselectedIcon,
                    contentDescription = item.label
                  )
                },
                label = { Text(item.label) },
                modifier = Modifier.testTag(item.tag)
              )
            }
          }
        }
      }
    ) { innerPadding ->
      Row(
        modifier = Modifier
          .fillMaxSize()
          .padding(innerPadding)
      ) {
        if (useNavRail && !isSettingsScreen) {
          NavigationRail {
            navItems.forEach { item ->
              val selected = currentDest?.hasRoute(item.route::class) == true
              NavigationRailItem(
                selected = selected,
                onClick = { navigateTop(item.route) },
                icon = {
                  Icon(
                    imageVector = if (selected) item.selectedIcon else item.unselectedIcon,
                    contentDescription = item.label
                  )
                },
                label = { Text(item.label) },
                modifier = Modifier.testTag(item.tag)
              )
            }
          }
        }

        NavHost(
          navController = navController,
          startDestination = DashboardRoute,
          modifier = Modifier.weight(1f)
        ) {
          composable<DashboardRoute> {
            DashboardScreen(
              report = report,
              isScanning = isScanning,
              scanProgress = scanProgress,
              settings = settings,
              adbState = adbState,
              shizukuState = shizukuState,
              iocCount = iocs.size,
              onSelectBackend = vm::selectBackend,
              onStartScan = vm::startScan,
              onUpdateCustomConfig = vm::updateCustomScanConfig,
              onNavigateToFindings = { navigateTop(FindingsRoute) },
              onNavigateToConnect = { navigateTop(ConnectRoute) },
              onOpenSettings = { navController.navigate(SettingsRoute) }
            )
          }
          composable<FindingsRoute> {
            FindingsScreen(
              report = report,
              vtKeyConfigured = vtKeyConfigured,
              vtLoadingPkg = vtLoadingPkg,
              onSuppressFalsePositive = vm::suppressFindingAsFalsePositive,
              onCheckPackageVirusTotal = vm::checkSinglePackageVirusTotal,
              onNavigateToConnect = { navigateTop(ConnectRoute) },
              onOpenSettings = { navController.navigate(SettingsRoute) }
            )
          }
          composable<ConnectRoute> {
            ConnectionHubScreen(
              adbState = adbState,
              discoveredPairing = discoveredPairing,
              discoveredConnect = discoveredConnect,
              shizukuState = shizukuState,
              settings = settings,
              onStartDiscovery = vm::startNsdDiscovery,
              onStopDiscovery = vm::stopNsdDiscovery,
              onPairAdb = vm::pairAdb,
              onConnectAdb = vm::connectAdb,
              onAutoConnectAdb = vm::autoConnectAdb,
              onReconnectAdb = vm::reconnectAdb,
              onDisconnectAdb = vm::disconnectAdb,
              onRefreshShizuku = vm::refreshShizuku,
              onRequestShizukuPermission = vm::requestShizukuPermission
            )
          }
          composable<IntelRoute> {
            IntelAndReportsScreen(
              report = report,
              settings = settings,
              vtKeyConfigured = vtKeyConfigured,
              vtKeyMaskedHint = vtKeyMaskedHint,
              iocs = iocs,
              allowlist = allowlist,
              history = history,
              onImportIocFile = vm::importIocFile,
              onSyncIocUrl = vm::syncIocFromUrl,
              onClearCustomIocs = vm::clearCustomIocs,
              onRemoveAllowlistRule = vm::removeAllowlistRule,
              onLoadHistoryReport = { entity ->
                vm.loadHistoryReport(entity)
                navigateTop(FindingsRoute)
              },
              onDeleteHistoryReport = vm::deleteHistoryReport,
              onSetVirusTotalEnabled = vm::setVirusTotalEnabled,
              onSetDynamicColorEnabled = vm::setDynamicColorEnabled,
              onOpenSettings = { navController.navigate(SettingsRoute) }
            )
          }
          composable<SettingsRoute> {
            SettingsScreen(
              settings = settings,
              vtKeyConfigured = vtKeyConfigured,
              vtKeyMaskedHint = vtKeyMaskedHint,
              vtCacheCount = vtCacheCount,
              vtRateLimitStatus = vtRateLimitStatus,
              vtConnectionTestState = vtConnectionTestState,
              onSaveApiKey = vm::saveVirusTotalApiKey,
              onClearApiKey = vm::clearVirusTotalApiKey,
              onTestConnection = vm::testVirusTotalConnection,
              onClearVtCache = vm::clearVirusTotalCache,
              onSetVirusTotalEnabled = vm::setVirusTotalEnabled,
              onSetDarkThemeEnabled = vm::setDarkThemeEnabled,
              onSetDynamicColorEnabled = vm::setDynamicColorEnabled,
              onBack = { navController.popBackStack() }
            )
          }
        }
      }
    }
  }
}
