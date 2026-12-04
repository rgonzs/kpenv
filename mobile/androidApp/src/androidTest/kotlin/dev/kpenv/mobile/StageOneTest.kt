package dev.kpenv.mobile

import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class StageOneTest {
    @get:Rule val ui = createAndroidComposeRule<MainActivity>()
    @Test fun startsWithPairingControls() {
        ui.onNodeWithText("Escanear QR").assertIsDisplayed()
        ui.onNodeWithText("Equipos").performClick()
        ui.onNodeWithText("Computadoras autorizadas").assertIsDisplayed()
    }
    @Test fun invalidQrDoesNotConnect() {
        ui.onNodeWithText("Pegar contenido del QR").performScrollTo().performClick()
        ui.onNodeWithText("Contenido del QR (opcional)").performScrollTo().performTextReplacement("invalid")
        ui.onNodeWithText("Usar contenido del QR").performScrollTo().performClick()
        ui.onNodeWithText("QR inválido o versión no compatible.").performScrollTo().assertIsDisplayed()
    }
    @Test fun unknownPcCannotRegisterVault() {
        val qr="""{"protocol":"kpenv-register","version":1,"pc_spki_sha256":"${"f".repeat(64)}","vault_id":"03d26e95-c117-44b3-b2c2-1872d4f16ae4","vault_label":"Unknown"}"""
        ui.onNodeWithText("Pegar contenido del QR").performScrollTo().performClick()
        ui.onNodeWithText("Contenido del QR (opcional)").performScrollTo().performTextReplacement(qr)
        ui.onNodeWithText("Usar contenido del QR").performScrollTo().performClick()
        ui.onNodeWithText("Primero empareja esta computadora.").performScrollTo().assertIsDisplayed()
    }
}
