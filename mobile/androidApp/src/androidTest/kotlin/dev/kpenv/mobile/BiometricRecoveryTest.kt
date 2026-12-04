package dev.kpenv.mobile

import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.UserNotAuthenticatedException
import androidx.compose.runtime.*
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class BiometricRecoveryTest {
    @get:Rule val ui = createComposeRule()

    @Test fun onlyPermanentInvalidationOffersRecovery() {
        assertTrue(isBiometricKeyInvalidated(KeyPermanentlyInvalidatedException()))
        assertTrue(isBiometricKeyInvalidated(java.security.InvalidKeyException(
            "wrapped", KeyPermanentlyInvalidatedException())))
        assertFalse(isBiometricKeyInvalidated(UserNotAuthenticatedException()))
        assertFalse(isBiometricKeyInvalidated(IllegalStateException("Missing key")))
        assertFalse(isBiometricKeyInvalidated(java.util.concurrent.CancellationException()))
        assertFalse(isBiometricKeyInvalidated(javax.crypto.AEADBadTagException()))
    }

    @Test fun cancellingRecoveryDoesNotDelete() {
        var removed = 0
        var visible by mutableStateOf(true)
        ui.setContent { KpenvTheme {
            if (visible) InvalidatedCredentialDialog(
                onDismiss = { visible = false }, onConfirm = { removed++ })
        } }
        ui.onNodeWithText("La protección biométrica cambió").assertIsDisplayed()
        ui.onNodeWithText("Cancelar").performClick()
        ui.runOnIdle { assertEquals(0, removed) }
        ui.onNodeWithText("Eliminar credencial").assertDoesNotExist()
    }

    @Test fun deletionRequiresExplicitConfirmation() {
        var removed = 0
        ui.setContent { KpenvTheme {
            InvalidatedCredentialDialog(onDismiss = {}, onConfirm = { removed++ })
        } }
        ui.runOnIdle { assertEquals(0, removed) }
        ui.onNodeWithText("Eliminar credencial").performClick()
        ui.runOnIdle { assertEquals(1, removed) }
    }
    @Test fun errorsDoNotInventLockoutDurationsOrMisclassifyIdentity() {
        val canceled = biometricErrorMessage(androidx.biometric.BiometricPrompt.ERROR_USER_CANCELED)
        assertTrue(canceled.contains("Cancelaste"))
        val locked = biometricErrorMessage(androidx.biometric.BiometricPrompt.ERROR_LOCKOUT)
        assertTrue(locked.contains("temporalmente"))
        assertFalse(locked.contains("30"))
        assertTrue(isPcIdentityMismatch(javax.net.ssl.SSLHandshakeException("failed").apply { initCause(PcIdentityMismatch()) }))
        assertFalse(isPcIdentityMismatch(java.net.SocketTimeoutException()))
    }

}
