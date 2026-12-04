package dev.kpenv.mobile

import android.content.Context
import android.util.Base64
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.test.ext.junit.runners.AndroidJUnit4
import dev.kpenv.protocol.CredentialId
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import java.security.KeyStore
import java.security.MessageDigest
import java.util.UUID
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Requires an enrolled disposable emulator and host-side fingerprint events. */
@RunWith(AndroidJUnit4::class)
class BiometricStoreTest {
    @get:Rule val ui = createAndroidComposeRule<MainActivity>()

    @Test fun protectedRoundTripAndVaultIsolation() {
        val store = BiometricCredentialStore(ui.activity)
        assumeTrue("Requires enrolled strong biometry", store.available())
        val id = CredentialId("d".repeat(64), UUID.randomUUID().toString())
        try {
            val saved = CountDownLatch(1)
            var savedOk = false
            ui.runOnUiThread { store.enrollDemo(id) { ok, _ -> savedOk = ok; saved.countDown() } }
            assertTrue("Approve the save prompt with emulator finger 1", saved.await(30, TimeUnit.SECONDS))
            assertTrue("Biometric save failed", savedOk)
            assertTrue(store.contains(id))

            // A fresh cryptographic operation must fail without its own biometric approval.
            val record = ui.activity.getSharedPreferences("credentials-v1", Context.MODE_PRIVATE)
                .getString(id.storageId, null)!!.split(":")
            val alias = "kpenv.v1." + MessageDigest.getInstance("SHA-256")
                .digest(id.storageId.toByteArray(Charsets.UTF_8)).joinToString("") { "%02x".format(it) }
            val key = KeyStore.getInstance("AndroidKeyStore").run {
                load(null); getKey(alias, null) as SecretKey
            }
            var denied = false
            try {
                val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(Cipher.DECRYPT_MODE, key,
                    GCMParameterSpec(128, Base64.decode(record[0], Base64.NO_WRAP)))
                cipher.doFinal(Base64.decode(record[1], Base64.NO_WRAP))
            } catch (_: java.security.GeneralSecurityException) { denied = true }
            assertTrue("Keystore allowed decryption without per-operation approval", denied)

            val unknown = id.copy(vaultId = UUID.randomUUID().toString())
            var unknownOk = true
            ui.runOnUiThread { store.verifyDemo(unknown) { ok, _ -> unknownOk = ok } }
            assertFalse("Unknown vault was accepted", unknownOk)

            val recovered = CountDownLatch(1)
            var recoveredOk = false
            ui.runOnUiThread { store.verifyDemo(id) { ok, _ -> recoveredOk = ok; recovered.countDown() } }
            assertTrue("Approve the read prompt with emulator finger 1", recovered.await(30, TimeUnit.SECONDS))
            assertTrue("Biometric read failed", recoveredOk)
        } finally {
            ui.runOnUiThread { store.cancel(); store.delete(id) }
        }
        assertFalse(store.contains(id))
    }
}
