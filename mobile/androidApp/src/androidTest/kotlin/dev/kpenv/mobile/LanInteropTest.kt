package dev.kpenv.mobile

import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import dev.kpenv.protocol.*
import kotlinx.serialization.json.*
import org.junit.*
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.runner.RunWith
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/** Host orchestrates a disposable Rust CLI, pairing confirmation and sensor events. */
@RunWith(AndroidJUnit4::class)
class LanInteropTest {
    @get:Rule val ui=createAndroidComposeRule<MainActivity>()
    private fun progress(stage: String) {
        InstrumentationRegistry.getInstrumentation().sendStatus(0,android.os.Bundle().apply {putString("stream","kpenv-test: $stage\n")})
    }
    private fun waitFor(text: String) {
        ui.waitUntil(30_000) { ui.onAllNodesWithText(text).fetchSemanticsNodes().isNotEmpty() }
        ui.onNodeWithText(text).performScrollTo().assertIsDisplayed()
    }
    private fun uiWorkflow(qr: String,hint: JsonObject) {
        ui.onNodeWithText("Pegar contenido del QR").performScrollTo().performClick()
        ui.onNodeWithText("Contenido del QR (opcional)").performScrollTo().performTextReplacement(qr)
        ui.onNodeWithText("Usar contenido del QR").performScrollTo().performClick()
        when(hint.string("protocol")) {
            "kpenv-pair" -> { waitFor("Escanear QR de bóveda"); ui.onNodeWithText("Ahora no").performClick() }
            "kpenv-register" -> {
                val password=when(hint.string("vault_label")) {"personal"->"fixture-password";"work"->"other-password";else->error("Only fixtures")}
                ui.onNodeWithText("Contraseña de la bóveda").performScrollTo().performTextReplacement(password)
                ui.onNodeWithText("Guardar con huella").performScrollTo().performClick()
                waitFor("Contraseña guardada con biometría.")
            }
            "kpenv-unlock" -> {
                ui.waitUntil(15_000) {ui.onAllNodesWithText("Aprobar con huella").fetchSemanticsNodes().isNotEmpty()}
                ui.onNodeWithText("Aprobar con huella").performScrollTo().performClick()
                waitFor("Contraseña entregada")
            }
        }
    }
    private fun discoveredWorkflow() {
        val found=hasText("Ver solicitud",substring=true)
        ui.waitUntil(25_000) {ui.onAllNodes(found).fetchSemanticsNodes().isNotEmpty()}
        ui.onAllNodes(found).onFirst().performScrollTo().performClick()
        ui.waitUntil(15_000) {ui.onAllNodesWithText("Aprobar con huella").fetchSemanticsNodes().isNotEmpty()}
        ui.onNodeWithText("Aprobar con huella").performScrollTo().performClick()
        waitFor("Contraseña entregada")
    }
    @Test fun wireWorkflow() {
        val args=InstrumentationRegistry.getArguments()
        if(args.getString("discovery")=="true") {discoveredWorkflow();return}
        val qr=args.getString("qr")
        assumeTrue("Host-driven LAN interop test only",qr!=null)
        val hint=Wire.hint(qr!!)
        if(args.getString("ui")=="true") {
            uiWorkflow(qr,hint)
            return
        }
        val repo=MobileRepository(ui.activity)
        val store=BiometricCredentialStore(ui.activity)
        val pc=hint.string("pc_spki_sha256")
        when(hint.string("protocol")) {
            "kpenv-pair" -> { progress("connecting TLS")
                LanClient().connect(hint).use {c ->
                progress("TLS connected")
                c.send(buildJsonObject {put("version",1);put("type","pair_request");put("pairing_token",hint.string("pairing_token"));put("mobile_label","kpenv disposable Android")})
                progress("pair request sent")
                val reply=c.read();progress("pair result received");assertEquals("accepted",reply.string("status"))
                repo.addPc(pc,"Disposable CLI")
            } }
            "kpenv-register" -> {
                assertTrue(repo.trusted(pc))
                val v=Vault(pc,hint.string("vault_id"),hint.string("vault_label"))
                val password=when(v.label) {"personal" -> "fixture-password";"work" -> "other-password";else -> error("Only disposable fixtures allowed")}
                if(store.contains(v.credential))ui.runOnUiThread {store.delete(v.credential)}
                val latch=CountDownLatch(1);var ok=false
                ui.runOnUiThread {store.enroll(v.credential,password.toByteArray()) {success,_ -> ok=success;latch.countDown()}}
                assertTrue(latch.await(30,TimeUnit.SECONDS));assertTrue(ok);repo.addVault(v)
            }
            "kpenv-unlock" -> {
                assertTrue(repo.trusted(pc))
                LanClient().connect(hint).use {c ->
                    val request=Wire.request(c.read(),pc);c.limit(request.expiresInSeconds)
                    val reply=args.getString("reply")
                    if(reply!=null) {
                        require(reply in setOf("rejected","credential_unavailable"))
                        c.decline(request,reply)
                        return@use
                    }
                    val session=UnlockSession(request,android.os.SystemClock.elapsedRealtime())
                    val latch=CountDownLatch(1);var success=false;var bytes:ByteArray?=null
                    ui.runOnUiThread {store.withCredential(request.credential,{secret -> bytes=secret.copyOf()}) {ok,_ ->success=ok;latch.countDown()}}
                    assertTrue(latch.await(30,TimeUnit.SECONDS));assertTrue(success)
                    assertTrue(session.consume(request.requestId,request.credential,android.os.SystemClock.elapsedRealtime()))
                    try {c.approved(request,bytes!!)} finally {bytes?.fill(0)}
                    val ack=c.read();assertEquals("received",ack.string("status"));assertEquals(request.requestId,ack.string("request_id"))
                }
            }
        }
    }
}
