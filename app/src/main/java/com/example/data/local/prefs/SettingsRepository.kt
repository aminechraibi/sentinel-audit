package com.example.data.local.prefs

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.longPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import com.example.domain.model.CustomScanConfig
import com.example.domain.model.PrivilegeBackend
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map

private val Context.dataStore: DataStore<Preferences> by preferencesDataStore(name = "sentinel_prefs")

data class UserSettings(
  val preferredBackend: PrivilegeBackend = PrivilegeBackend.NATIVE,
  val virusTotalEnabled: Boolean = false,
  val darkThemeEnabled: Boolean = false,
  val dynamicColorEnabled: Boolean = false,
  val customIocFeedUrl: String = "https://raw.githubusercontent.com/mvt-project/mvt-indicators/main/2021-07-18_pegasus/pegasus.stix2",
  val lastIocSyncEpochMs: Long = 0L,
  val savedAdbHost: String = "127.0.0.1",
  val savedAdbPort: Int = 5555,
  val customScanConfig: CustomScanConfig = CustomScanConfig()
)

class SettingsRepository(private val context: Context) {

  private object Keys {
    val PREFERRED_BACKEND = stringPreferencesKey("preferred_backend")
    val VT_ENABLED = booleanPreferencesKey("vt_enabled")
    val DARK_THEME = booleanPreferencesKey("dark_theme")
    val DYNAMIC_COLOR = booleanPreferencesKey("dynamic_color")
    val IOC_FEED_URL = stringPreferencesKey("ioc_feed_url")
    val LAST_IOC_SYNC = longPreferencesKey("last_ioc_sync")
    val ADB_HOST = stringPreferencesKey("adb_host")
    val ADB_PORT = intPreferencesKey("adb_port")
    val CUSTOM_SYS = booleanPreferencesKey("custom_sys")
    val CUSTOM_SHA = booleanPreferencesKey("custom_sha")
    val CUSTOM_COMP = booleanPreferencesKey("custom_comp")
    val CUSTOM_PRIV = booleanPreferencesKey("custom_priv")
    val CUSTOM_INT = booleanPreferencesKey("custom_int")
    val CUSTOM_NET = booleanPreferencesKey("custom_net")
    val CUSTOM_VT = booleanPreferencesKey("custom_vt")
  }

  val settings: Flow<UserSettings> = context.dataStore.data.map { prefs ->
    val backend = runCatching {
      PrivilegeBackend.valueOf(prefs[Keys.PREFERRED_BACKEND] ?: PrivilegeBackend.NATIVE.name)
    }.getOrDefault(PrivilegeBackend.NATIVE)

    UserSettings(
      preferredBackend = backend,
      virusTotalEnabled = prefs[Keys.VT_ENABLED] ?: false,
      darkThemeEnabled = prefs[Keys.DARK_THEME] ?: false,
      dynamicColorEnabled = prefs[Keys.DYNAMIC_COLOR] ?: false,
      customIocFeedUrl = prefs[Keys.IOC_FEED_URL]
        ?: "https://raw.githubusercontent.com/mvt-project/mvt-indicators/main/2021-07-18_pegasus/pegasus.stix2",
      lastIocSyncEpochMs = prefs[Keys.LAST_IOC_SYNC] ?: 0L,
      savedAdbHost = prefs[Keys.ADB_HOST] ?: "127.0.0.1",
      savedAdbPort = prefs[Keys.ADB_PORT] ?: 5555,
      customScanConfig = CustomScanConfig(
        includeSystemPackages = prefs[Keys.CUSTOM_SYS] ?: false,
        computeApkSha256 = prefs[Keys.CUSTOM_SHA] ?: true,
        inspectExportedComponents = prefs[Keys.CUSTOM_COMP] ?: true,
        auditPrivilegeSurface = prefs[Keys.CUSTOM_PRIV] ?: true,
        auditSystemIntegrity = prefs[Keys.CUSTOM_INT] ?: true,
        auditNetworkAndCerts = prefs[Keys.CUSTOM_NET] ?: true,
        queryVirusTotalForSuspicious = prefs[Keys.CUSTOM_VT] ?: false
      )
    )
  }

  suspend fun setPreferredBackend(backend: PrivilegeBackend) {
    context.dataStore.edit { it[Keys.PREFERRED_BACKEND] = backend.name }
  }

  suspend fun setVirusTotalEnabled(enabled: Boolean) {
    context.dataStore.edit { it[Keys.VT_ENABLED] = enabled }
  }

  suspend fun setDarkThemeEnabled(enabled: Boolean) {
    context.dataStore.edit { it[Keys.DARK_THEME] = enabled }
  }

  suspend fun setDynamicColorEnabled(enabled: Boolean) {
    context.dataStore.edit { it[Keys.DYNAMIC_COLOR] = enabled }
  }

  suspend fun setCustomIocFeedUrl(url: String) {
    context.dataStore.edit { it[Keys.IOC_FEED_URL] = url.trim() }
  }

  suspend fun recordIocSync(epochMs: Long) {
    context.dataStore.edit { it[Keys.LAST_IOC_SYNC] = epochMs }
  }

  suspend fun saveAdbEndpoint(host: String, port: Int) {
    context.dataStore.edit {
      it[Keys.ADB_HOST] = host
      it[Keys.ADB_PORT] = port
    }
  }

  suspend fun updateCustomScanConfig(config: CustomScanConfig) {
    context.dataStore.edit {
      it[Keys.CUSTOM_SYS] = config.includeSystemPackages
      it[Keys.CUSTOM_SHA] = config.computeApkSha256
      it[Keys.CUSTOM_COMP] = config.inspectExportedComponents
      it[Keys.CUSTOM_PRIV] = config.auditPrivilegeSurface
      it[Keys.CUSTOM_INT] = config.auditSystemIntegrity
      it[Keys.CUSTOM_NET] = config.auditNetworkAndCerts
      it[Keys.CUSTOM_VT] = config.queryVirusTotalForSuspicious
    }
  }
}
