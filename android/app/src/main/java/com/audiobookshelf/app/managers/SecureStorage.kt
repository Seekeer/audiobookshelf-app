package com.audiobookshelf.app.managers

import android.annotation.SuppressLint
import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.util.Base64
import android.util.Log
import java.security.KeyStore
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

class SecureStorage(private val context: Context) {
    companion object {
        private const val TAG = "SecureStorage"
        private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
        private const val KEY_ALIAS = "AudiobookshelfRefreshTokens"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val IV_LENGTH = 12
        private const val TAG_LENGTH = 128
        private const val MAX_ATTEMPTS = 3
        private const val RETRY_DELAY_MS = 100L
    }

    /** A refresh token is stored but could not be read right now, e.g. the Android keystore is unavailable */
    class UnreadableTokenException(cause: Exception) : Exception("Stored refresh token could not be read", cause)

    private val keyStore = KeyStore.getInstance(KEYSTORE_PROVIDER).apply {
        load(null)
    }

    /**
     * Encrypts and stores a refresh token for a specific server connection
     *
     * Blocks until the token is written to disk. The server replaces the refresh token on every refresh, so if the
     * process is killed before the new one is saved the user has to log in again.
     */
    @SuppressLint("ApplySharedPref")
    fun storeRefreshToken(serverConnectionId: String, refreshToken: String): Boolean {
        return try {
            val encoded = withKeystoreRetry {
                val cipher = Cipher.getInstance(TRANSFORMATION)
                cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())

                val encryptedBytes = cipher.doFinal(refreshToken.toByteArray(Charsets.UTF_8))
                Base64.encodeToString(cipher.iv + encryptedBytes, Base64.DEFAULT)
            }

            val sharedPrefs = context.getSharedPreferences("SecureStorage", Context.MODE_PRIVATE)
            val stored = sharedPrefs.edit().putString("refresh_token_$serverConnectionId", encoded).commit()

            Log.d(TAG, "Stored encrypted refresh token for server: $serverConnectionId (success=$stored)")
            stored
        } catch (e: Exception) {
            Log.e(TAG, "Failed to store refresh token for server: $serverConnectionId", e)
            false
        }
    }

    /**
     * Retrieves and decrypts a refresh token for a specific server connection
     *
     * @return the refresh token, or null if there is none or it can never be decrypted again (user has to log in)
     * @throws UnreadableTokenException if the token exists but could not be read right now
     */
    @Throws(UnreadableTokenException::class)
    fun getRefreshToken(serverConnectionId: String): String? {
        val sharedPrefs = context.getSharedPreferences("SecureStorage", Context.MODE_PRIVATE)
        val encoded = sharedPrefs.getString("refresh_token_$serverConnectionId", null) ?: return null

        return try {
            val combined = Base64.decode(encoded, Base64.DEFAULT)
            val iv = combined.copyOfRange(0, IV_LENGTH)
            val encryptedBytes = combined.copyOfRange(IV_LENGTH, combined.size)

            withKeystoreRetry {
                // Do not create a key here. Without the original key the token cannot be decrypted
                val key = keyStore.getKey(KEY_ALIAS, null) as? SecretKey
                if (key == null) {
                    Log.e(TAG, "No key to decrypt refresh token for server: $serverConnectionId")
                    return null
                }
                val cipher = Cipher.getInstance(TRANSFORMATION)
                cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_LENGTH, iv))
                String(cipher.doFinal(encryptedBytes), Charsets.UTF_8)
            }
        } catch (e: Exception) {
            Log.e(TAG, "Failed to retrieve refresh token for server: $serverConnectionId", e)
            if (isPermanentFailure(e)) null else throw UnreadableTokenException(e)
        }
    }

    /**
     * Removes a refresh token for a specific server connection
     */
    fun removeRefreshToken(serverConnectionId: String): Boolean {
        return try {
            val sharedPrefs = context.getSharedPreferences("SecureStorage", Context.MODE_PRIVATE)
            sharedPrefs.edit().remove("refresh_token_$serverConnectionId").apply()
            Log.d(TAG, "Successfully removed refresh token for server: $serverConnectionId")
            true
        } catch (e: Exception) {
            Log.e(TAG, "Failed to remove refresh token for server: $serverConnectionId", e)
            false
        }
    }

    /**
     * Checks if a refresh token exists for a specific server connection
     */
    fun hasRefreshToken(serverConnectionId: String): Boolean {
        val sharedPrefs = context.getSharedPreferences("SecureStorage", Context.MODE_PRIVATE)
        return sharedPrefs.contains("refresh_token_$serverConnectionId")
    }

    /** Android keystore operations can fail temporarily, so try again before giving up */
    private inline fun <T> withKeystoreRetry(block: () -> T): T {
        var attempt = 1
        while (true) {
            try {
                return block()
            } catch (e: Exception) {
                if (attempt >= MAX_ATTEMPTS || isPermanentFailure(e)) throw e
                Log.w(TAG, "Keystore operation failed (attempt $attempt of $MAX_ATTEMPTS)", e)
                attempt++
                Thread.sleep(RETRY_DELAY_MS)
            }
        }
    }

    /** Token was encrypted with another key (e.g. restored from a backup) or the stored value is corrupt */
    private fun isPermanentFailure(e: Exception): Boolean {
        return e is AEADBadTagException ||
                e is KeyPermanentlyInvalidatedException ||
                e is IllegalArgumentException ||
                e is IndexOutOfBoundsException
    }

    private fun getOrCreateKey(): SecretKey {
        return if (keyStore.containsAlias(KEY_ALIAS)) {
            keyStore.getKey(KEY_ALIAS, null) as SecretKey
        } else {
            createKey()
        }
    }

    private fun createKey(): SecretKey {
        val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER)
        val keyGenSpec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setUserAuthenticationRequired(false)
            .setRandomizedEncryptionRequired(true)
            .build()

        keyGenerator.init(keyGenSpec)
        return keyGenerator.generateKey()
    }
}
