package com.example

import android.app.Application
import android.util.Log
import com.example.data.shizuku.ShizukuBridge
import java.security.Security
import org.conscrypt.Conscrypt

class SentinelApplication : Application() {
  override fun onCreate() {
    super.onCreate()
    try {
      // Install Conscrypt provider so libadb-android has full TLSv1.3 support on Android 11+
      if (Security.getProvider("Conscrypt") == null) {
        Security.insertProviderAt(Conscrypt.newProvider(), 1)
      }
    } catch (t: Throwable) {
      Log.w("SentinelApplication", "Conscrypt provider setup skipped: ${t.message}")
    }
    ShizukuBridge.initialize(this)
  }
}
