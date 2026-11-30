package ai.zero.app.data

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * A small Android Keystore AES-256-GCM wrapper.
 *
 * Nothing in this class logs, prints, or writes a plaintext value anywhere but
 * the caller's value. Each write gets a fresh 12-byte IV; the stored form is
 * `base64(iv):base64(ciphertext)`. The key never leaves the Keystore.
 */
class KeystoreCipher(private val alias: String = DEFAULT_ALIAS) {
    private val lock = Any()

    private fun keyStore(): KeyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

    private fun key(): SecretKey = synchronized(lock) {
        val store = keyStore()
        val existing = store.getEntry(alias, null) as? KeyStore.SecretKeyEntry
        existing?.secretKey ?: run {
            val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
            generator.init(
                KeyGenParameterSpec.Builder(
                    alias,
                    KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
                )
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(256)
                    .setRandomizedEncryptionRequired(true)
                    .build(),
            )
            generator.generateKey()
        }
    }

    fun encrypt(plaintext: String): String {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, key())
        val ciphertext = cipher.doFinal(plaintext.toByteArray(Charsets.UTF_8))
        val iv = Base64.encodeToString(cipher.iv, Base64.NO_WRAP)
        val body = Base64.encodeToString(ciphertext, Base64.NO_WRAP)
        return "$iv:$body"
    }

    fun decrypt(stored: String): String {
        val separator = stored.indexOf(':')
        require(separator > 0) { "stored value is not a ciphertext envelope" }
        val iv = Base64.decode(stored.substring(0, separator), Base64.NO_WRAP)
        val body = Base64.decode(stored.substring(separator + 1), Base64.NO_WRAP)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, iv))
        return String(cipher.doFinal(body), Charsets.UTF_8)
    }

    private companion object {
        const val ANDROID_KEYSTORE = "AndroidKeyStore"
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val DEFAULT_ALIAS = "ai.zero.app.secure-prefs.v1"
    }
}

/**
 * Token storage backed by the Keystore. A value that cannot be decrypted (for
 * example after the Keystore was reset) is removed rather than returned as
 * garbage. Only ciphertext ever reaches SharedPreferences.
 */
class SecurePrefs(
    context: Context,
    fileName: String = "zero_secure",
    private val cipher: KeystoreCipher = KeystoreCipher(),
) {
    private val prefs = context.applicationContext.getSharedPreferences(fileName, Context.MODE_PRIVATE)

    @Synchronized
    fun getString(key: String): String? {
        val stored = prefs.getString(key, null) ?: return null
        return try {
            cipher.decrypt(stored)
        } catch (_: Exception) {
            prefs.edit().remove(key).apply()
            null
        }
    }

    @Synchronized
    fun putString(key: String, value: String) {
        prefs.edit().putString(key, cipher.encrypt(value)).apply()
    }

    @Synchronized
    fun remove(key: String) {
        prefs.edit().remove(key).apply()
    }

    @Synchronized
    fun clear() {
        prefs.edit().clear().apply()
    }

    fun contains(key: String): Boolean = prefs.contains(key)
}
