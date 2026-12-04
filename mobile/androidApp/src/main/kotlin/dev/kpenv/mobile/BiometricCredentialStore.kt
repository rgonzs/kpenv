package dev.kpenv.mobile

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.util.Base64
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import dev.kpenv.protocol.CredentialId
import java.security.KeyStore
import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Per-vault, auth-per-use keys. Plaintext is passed only to a bounded operation. */
class BiometricCredentialStore(private val activity: FragmentActivity) {
    private val records = activity.getSharedPreferences("credentials-v1", Context.MODE_PRIVATE)
    private var prompt: BiometricPrompt? = null
    private var generation = 0
    private var pendingSecret: ByteArray? = null
    var busy = false
        private set

    fun available(): Boolean = BiometricManager.from(activity).canAuthenticate(
        BiometricManager.Authenticators.BIOMETRIC_STRONG
    ) == BiometricManager.BIOMETRIC_SUCCESS

    fun contains(id: CredentialId): Boolean = records.contains(id.storageId)
    fun count(): Int = records.all.size
    private fun alias(id: CredentialId): String = "kpenv.v1." + MessageDigest.getInstance("SHA-256")
        .digest(id.storageId.toByteArray(Charsets.UTF_8)).joinToString("") { "%02x".format(it) }
    private fun key(id: CredentialId): SecretKey? = KeyStore.getInstance("AndroidKeyStore").run {
        load(null)
        getKey(alias(id), null) as? SecretKey
    }
    private fun createKey(id: CredentialId): SecretKey = KeyGenerator.getInstance(
        KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore"
    ).run {
        init(KeyGenParameterSpec.Builder(alias(id), KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setUserAuthenticationRequired(true)
            .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
            .setInvalidatedByBiometricEnrollment(true)
            .build())
        generateKey()
    }

    fun enroll(id: CredentialId, plaintext: ByteArray, done: (Boolean, String) -> Unit) {
        if (busy) { plaintext.fill(0); done(false, "Hay otra operación pendiente."); return }
        if (contains(id)) { plaintext.fill(0); done(false, "Ya existe; elimínala antes de registrar otra."); return }
        if (!available()) { plaintext.fill(0); done(false, "Configura biometría fuerte para guardar contraseñas."); return }
        if (plaintext.size > 4096) { plaintext.fill(0); done(false, "Contraseña demasiado larga."); return }
        pendingSecret = plaintext
        try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, key(id) ?: createKey(id))
            authorize(cipher, "Guardar contraseña", { ok, message ->
                pendingSecret?.fill(0); pendingSecret = null; done(ok,message)
            }) { authenticated ->
                val encrypted = authenticated.doFinal(plaintext)
                val encoded = Base64.encodeToString(authenticated.iv, Base64.NO_WRAP) + ":" +
                    Base64.encodeToString(encrypted, Base64.NO_WRAP)
                check(records.edit().putString(id.storageId, encoded).commit())
                "Contraseña guardada con biometría."
            }
        } catch (_: Exception) {
            pendingSecret?.fill(0); pendingSecret = null
            done(false, "No se pudo preparar la clave protegida.")
        }
    }

    fun withCredential(id: CredentialId, operation: (ByteArray) -> Unit, onInvalidated: () -> Unit = {}, done: (Boolean, String) -> Unit) {
        if (busy) { done(false,"Hay otra operación pendiente."); return }
        try {
            val encoded = records.getString(id.storageId, null)
            if (encoded == null) { done(false, "No hay credencial para este PC y bóveda."); return }
            val parts = encoded.split(":")
            require(parts.size == 2)
            val existingKey = key(id) ?: error("Missing key")
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, existingKey,
                GCMParameterSpec(128, Base64.decode(parts[0], Base64.NO_WRAP)))
            val ciphertext = Base64.decode(parts[1], Base64.NO_WRAP)
            authorize(cipher, "Autorizar envío de contraseña", done, onInvalidated) { authenticated ->
                val plaintext = authenticated.doFinal(ciphertext)
                try { operation(plaintext) } finally { plaintext.fill(0) }
                "Contraseña autorizada."
            }
        } catch (error: Exception) {
            if (isBiometricKeyInvalidated(error)) {
                onInvalidated()
                done(false, activity.getString(R.string.biometric_credential_invalidated))
            } else done(false, "Credencial no disponible. Elimínala y vuelve a registrarla.")
        }
    }

    // Fixed test wrappers do not receive actual user credentials.
    fun enrollDemo(id: CredentialId, done: (Boolean,String) -> Unit) = enroll(id,"kpenv-demo-only".toByteArray(),done)
    fun verifyDemo(id: CredentialId, done: (Boolean,String) -> Unit) = withCredential(id,{ plaintext ->
        val expected="kpenv-demo-only".toByteArray()
        try { check(MessageDigest.isEqual(plaintext,expected)) } finally { expected.fill(0) }
    },done = done)

    fun delete(id: CredentialId): Boolean {
        if (busy) return false
        // Remove the key first: a failed preference deletion must not leave readable data.
        KeyStore.getInstance("AndroidKeyStore").run { load(null); deleteEntry(alias(id)) }
        return records.edit().remove(id.storageId).commit()
    }

    private fun authorize(cipher: Cipher, title: String, done: (Boolean, String) -> Unit,
                          onInvalidated: () -> Unit = {},
                          operation: (Cipher) -> String) {
        if (!available()) { done(false, "Configura una huella fuerte en Ajustes del emulador o dispositivo."); return }
        busy = true
        val current = ++generation
        prompt = BiometricPrompt(activity, ContextCompat.getMainExecutor(activity),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    if (current != generation) return
                    busy = false
                    prompt = null
                    try {
                        val authenticated = result.cryptoObject?.cipher ?: error("Missing CryptoObject")
                        done(true, operation(authenticated))
                    } catch (error: Exception) {
                        if (isBiometricKeyInvalidated(error)) {
                            onInvalidated()
                            done(false, activity.getString(R.string.biometric_credential_invalidated))
                        } else done(false, "La operación protegida no pudo completarse.")
                    }
                }
                override fun onAuthenticationError(code: Int, message: CharSequence) {
                    if (current != generation) return
                    busy = false
                    prompt = null
                    done(false, biometricErrorMessage(code))
                }
            })
        try {
            prompt!!.authenticate(BiometricPrompt.PromptInfo.Builder()
                .setTitle(title)
                .setSubtitle("kpenv · autorización por operación")
                .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                .setNegativeButtonText("Cancelar")
                .build(), BiometricPrompt.CryptoObject(cipher))
        } catch (_: Exception) {
            cancel()
            done(false, "No se pudo iniciar la autenticación protegida.")
        }
    }

    fun cancel() {
        pendingSecret?.fill(0)
        pendingSecret = null
        generation++
        prompt?.cancelAuthentication()
        prompt = null
        busy = false
    }
}

/** Only a permanent Keystore invalidation permits offering biometric recovery. */
internal fun isBiometricKeyInvalidated(error: Throwable): Boolean {
    val visited = java.util.Collections.newSetFromMap(java.util.IdentityHashMap<Throwable, Boolean>())
    var cause: Throwable? = error
    while (cause != null && visited.add(cause)) {
        if (cause is KeyPermanentlyInvalidatedException) return true
        cause = cause.cause
    }
    return false
}

internal fun biometricErrorMessage(code: Int): String = when (code) {
    BiometricPrompt.ERROR_USER_CANCELED, BiometricPrompt.ERROR_NEGATIVE_BUTTON, BiometricPrompt.ERROR_CANCELED ->
        "Cancelaste la verificación. No se envió nada; aún puedes aprobar."
    BiometricPrompt.ERROR_LOCKOUT -> "La biometría está bloqueada temporalmente. Espera e inténtalo de nuevo o usa el desbloqueo manual en el PC."
    BiometricPrompt.ERROR_LOCKOUT_PERMANENT -> "La biometría está bloqueada. Desbloquea el teléfono y vuelve a intentarlo o usa el desbloqueo manual en el PC."
    BiometricPrompt.ERROR_NO_BIOMETRICS -> "Configura biometría fuerte en los ajustes del teléfono para continuar."
    BiometricPrompt.ERROR_HW_UNAVAILABLE, BiometricPrompt.ERROR_HW_NOT_PRESENT -> "La biometría no está disponible en este momento. Inténtalo de nuevo."
    else -> "No se pudo completar la verificación biométrica. Inténtalo de nuevo."
}
