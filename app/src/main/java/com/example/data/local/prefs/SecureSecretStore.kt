package com.example.data.local.prefs

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.nio.charset.StandardCharsets
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

interface ApiKeyStore {
  fun getVirusTotalApiKey(): String?
  fun saveVirusTotalApiKey(rawKey: String): Result<Unit>
  fun clearVirusTotalApiKey()
  fun isVirusTotalKeyConfigured(): Boolean = !getVirusTotalApiKey().isNullOrBlank()
  fun getMaskedKeyHint(): String?
}

/**
 * Encrypts user-configured API keys using an Android Keystore AES-256-GCM key
 * and stores only the IV + ciphertext in private app storage.
 * Keys are never compiled into BuildConfig, logged, or exported in reports.
 */
class AndroidKeystoreApiKeyStore(context: Context) : ApiKeyStore {

  private val prefs = context.applicationContext
    .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

  @Synchronized
  override fun getVirusTotalApiKey(): String? {
    val encoded = prefs.getString(KEY_VT_CIPHER, null) ?: return null
    val parts = encoded.split(":", limit = 2)
    if (parts.size != 2) return null
    return runCatching {
      val iv = Base64.decode(parts[0], Base64.NO_WRAP)
      val cipherBytes = Base64.decode(parts[1], Base64.NO_WRAP)
      val cipher = Cipher.getInstance(TRANSFORMATION)
      cipher.init(Cipher.DECRYPT_MODE, getOrCreateSecretKey(), GCMParameterSpec(GCM_TAG_BITS, iv))
      val plain = cipher.doFinal(cipherBytes)
      String(plain, StandardCharsets.UTF_8).takeIf { it.isNotBlank() }
    }.getOrNull()
  }

  @Synchronized
  override fun saveVirusTotalApiKey(rawKey: String): Result<Unit> = runCatching {
    val clean = validateApiKeyFormat(rawKey).getOrThrow()
    val cipher = Cipher.getInstance(TRANSFORMATION)
    cipher.init(Cipher.ENCRYPT_MODE, getOrCreateSecretKey())
    val iv = cipher.iv
    val cipherBytes = cipher.doFinal(clean.toByteArray(StandardCharsets.UTF_8))
    val payload = Base64.encodeToString(iv, Base64.NO_WRAP) + ":" +
      Base64.encodeToString(cipherBytes, Base64.NO_WRAP)
    prefs.edit().putString(KEY_VT_CIPHER, payload).apply()
  }

  @Synchronized
  override fun clearVirusTotalApiKey() {
    prefs.edit().remove(KEY_VT_CIPHER).apply()
  }

  override fun getMaskedKeyHint(): String? {
    val key = getVirusTotalApiKey() ?: return null
    return if (key.length >= 12) "••••${key.takeLast(4)}" else "Configured"
  }

  private fun getOrCreateSecretKey(): SecretKey {
    val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
    (ks.getKey(KEYSTORE_ALIAS, null) as? SecretKey)?.let { return it }

    val keyGen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
    val spec = KeyGenParameterSpec.Builder(
      KEYSTORE_ALIAS,
      KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
    )
      .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
      .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
      .setKeySize(256)
      .build()
    keyGen.init(spec)
    return keyGen.generateKey()
  }

  companion object {
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private const val KEYSTORE_ALIAS = "sentinel_vt_api_aes_gcm"
    private const val PREFS_NAME = "sentinel_secure_vault"
    private const val KEY_VT_CIPHER = "vt_api_key_v1"
    private const val TRANSFORMATION = "AES/GCM/NoPadding"
    private const val GCM_TAG_BITS = 128

    fun validateApiKeyFormat(rawKey: String): Result<String> {
      val trimmed = rawKey.trim()
      if (trimmed.isEmpty()) {
        return Result.failure(IllegalArgumentException("API key cannot be empty."))
      }
      if (trimmed.length !in 16..256) {
        return Result.failure(IllegalArgumentException("VirusTotal API keys are typically 64 hex characters."))
      }
      if (!trimmed.all { it.isLetterOrDigit() || it == '-' || it == '_' }) {
        return Result.failure(IllegalArgumentException("API key contains invalid whitespace or special characters."))
      }
      return Result.success(trimmed)
    }
  }
}

class InMemoryApiKeyStore(initialKey: String? = null) : ApiKeyStore {
  private var storedKey: String? = initialKey?.trim()?.takeIf { it.isNotEmpty() }

  override fun getVirusTotalApiKey(): String? = storedKey

  override fun saveVirusTotalApiKey(rawKey: String): Result<Unit> =
    AndroidKeystoreApiKeyStore.validateApiKeyFormat(rawKey).map { valid ->
      storedKey = valid
    }

  override fun clearVirusTotalApiKey() {
    storedKey = null
  }

  override fun getMaskedKeyHint(): String? =
    storedKey?.let { if (it.length >= 12) "••••${it.takeLast(4)}" else "Configured" }
}
