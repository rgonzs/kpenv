package dev.kpenv.mobile

import android.graphics.Bitmap
import androidx.compose.runtime.*
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import dev.kpenv.protocol.CredentialId
import dev.kpenv.protocol.UnlockRequest
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File

/** Presentation fixtures never access the credential store, camera or network. */
@RunWith(AndroidJUnit4::class)
class ScreenDesignTest {
    @get:Rule val ui = createComposeRule()
    private val pc = Pc("a".repeat(64), "MacBook personal")
    private val vault = Vault(pc.id, "03d26e95-c117-44b3-b2c2-1872d4f16ae4", "Personal")
    private var removed = 0
    private var approved = 0
    private var phase by mutableStateOf(UnlockPhase.Pending)
    private var result by mutableStateOf<UnlockResult?>(null)
    private var flow by mutableStateOf<FlowScreen?>(null)
    private var pairCancelled = false

    private fun render(paired: Boolean = true, dark: Boolean = false, request: UnlockRequest? = null, statusOverride: String? = null) {
        ui.setContent {
            KpenvTheme(dark = dark) {
                MobileScreen(
                    status = statusOverride ?: if (request == null) "Escanea el QR de emparejamiento del PC para comenzar." else "Revisa la solicitud y aprueba con huella.",
                    busy = request != null,
                    discoveryStatus = "Buscando solicitudes en tu red local…", discovered = emptyList(),
                    pcs = if (paired) listOf(pc) else emptyList(), vaults = if (paired) listOf(vault) else emptyList(),
                    registration = null, password = "", request = request,
                    onPasswordChange = {}, onScan = {}, onQr = {}, onDiscover = {}, onEnroll = {},
                    onCancelEnrollment = {}, onApprove = { approved++; phase = UnlockPhase.Authenticating }, onDecline = {},
                    unlockPhase = phase, unlockResult = result, onDismissUnlockResult = { result = null },
                    flowScreen = flow, onDismissFlow = { flow = null }, onCancelPairing = { pairCancelled = true; flow = null },
                    onRemovePc = { removed++ }, onRemoveVault = { removed++ }
                )
            }
        }
    }

    private fun snapshot(name: String) {
        ui.mainClock.advanceTimeBy(500)
        ui.waitForIdle()
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val directory = File(context.getExternalFilesDir(null), "design-previews").apply { mkdirs() }
        ui.onRoot().captureToImage().asAndroidBitmap().let { bitmap ->
            File(directory, "$name.png").outputStream().use { bitmap.compress(Bitmap.CompressFormat.PNG, 100, it) }
        }
    }

    @Test fun firstRunKeepsQrPrimaryAndManualEntryOptional() {
        render(paired = false)
        ui.onNodeWithText("Escanear QR").assertIsDisplayed()
        ui.onNodeWithText("Contenido del QR (opcional)").assertDoesNotExist()
        snapshot("onboarding")
        ui.onNodeWithText("Pegar contenido del QR").performScrollTo().performClick()
        ui.onNodeWithText("Contenido del QR (opcional)").performScrollTo().assertIsDisplayed()
        ui.onNodeWithText("Usar contenido del QR").assertIsNotEnabled()
    }

    @Test fun removingComputerRequiresExplicitConfirmation() {
        render()
        snapshot("home")
        ui.onNodeWithText("Equipos").performClick()
        ui.onNodeWithText(pc.label).assertIsDisplayed()
        snapshot("devices")
        ui.onNodeWithText("Eliminar autorización").performScrollTo().performClick()
        assertEquals(0, removed)
        ui.onNodeWithText("Cancelar").performClick()
        assertEquals(0, removed)
        ui.onNodeWithText("Eliminar autorización").performScrollTo().performClick()
        ui.onNodeWithText("Eliminar").performClick()
        assertEquals(1, removed)
        ui.onNodeWithText("Tú tienes la llave.").performScrollTo().assertIsDisplayed()
    }

    @Test fun vaultManagementWorksInDarkTheme() {
        render(dark = true)
        ui.onNodeWithText("Bóvedas").performClick()
        ui.onNodeWithText(vault.label).assertIsDisplayed()
        snapshot("vaults-dark")
        ui.onNodeWithText("Eliminar contraseña").performScrollTo().performClick()
        assertEquals(0, removed)
        ui.onNodeWithText("Eliminar").performClick()
        assertEquals(1, removed)
    }

    @Test fun verifiedRequestShowsDestinationAndPreventsDoubleApproval() {
        render(request = UnlockRequest(1, "b".repeat(64), CredentialId(pc.id, vault.id), vault.label, 60))
        ui.onNodeWithText("Solicitud verificada").assertIsDisplayed()
        ui.onNodeWithText(vault.label).assertIsDisplayed()
        ui.onNodeWithText("Bóvedas").assertDoesNotExist()
        ui.onNodeWithText("Enviar contraseña").assertIsDisplayed()
        snapshot("approval")
        ui.onNodeWithText("Aprobar con huella").performScrollTo().performClick()
        ui.onNodeWithText("Autorizando…").assertIsNotEnabled()
        assertEquals(1, approved)
    }
    @Test fun unconfirmedDeliveryExplainsUncertaintyAndCanBeDismissed() {
        result = UnlockResult(UnlockOutcome.Unconfirmed, vault.label, pc.label, 0L)
        render(statusOverride = "")
        ui.onNodeWithText("No pudimos confirmar la entrega").assertIsDisplayed()
        ui.onNodeWithText("No recibimos la confirmación del PC. La contraseña puede haberse enviado y no se reenvía automáticamente.").assertIsDisplayed()
        ui.onNodeWithText("Entendido").performScrollTo().performClick()
        ui.onNodeWithText("Tú tienes la llave.").assertIsDisplayed()
        ui.onNodeWithTag("operational-status").assertDoesNotExist()
    }

    @Test fun pairingWaitCanBeCancelled() {
        flow = FlowScreen(FlowKind.Pairing, "Teléfono")
        render()
        ui.onNodeWithText("Confirma en la terminal del PC").assertIsDisplayed()
        ui.onNodeWithText("Cancelar emparejamiento").performScrollTo().performClick()
        ui.runOnIdle { org.junit.Assert.assertTrue(pairCancelled) }
        ui.onNodeWithText("Tú tienes la llave.").assertIsDisplayed()
    }

    @Test fun identityMismatchDoesNotOfferUnsafeContinuation() {
        flow = FlowScreen(FlowKind.IdentityMismatch)
        render()
        ui.onNodeWithText("Este equipo no es el que emparejaste").assertIsDisplayed()
        ui.onNodeWithText("Cerrar").assertIsDisplayed()
        ui.onNodeWithText("Continuar").assertDoesNotExist()
    }

    @Test fun connectingShowsStableScreenBeforeVerifiedRequest() {
        flow = FlowScreen(FlowKind.Connecting)
        render(request = UnlockRequest(1, "b".repeat(64), CredentialId(pc.id, vault.id), vault.label, 60))
        ui.onNodeWithText("Conectando al PC…").assertIsDisplayed()
        ui.onNodeWithText("Tú tienes la llave.").assertDoesNotExist()
        ui.onNodeWithText("Aprobar con huella").assertDoesNotExist()
        ui.runOnIdle { flow = null }
        ui.onNodeWithText("Solicitud verificada").assertIsDisplayed()
        ui.onNodeWithText("Aprobar con huella").performScrollTo().assertIsDisplayed()
    }

}
