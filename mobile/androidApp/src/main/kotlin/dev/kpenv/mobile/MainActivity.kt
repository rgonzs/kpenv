package dev.kpenv.mobile

import android.os.Bundle
import android.os.SystemClock
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.compose.runtime.*
import androidx.fragment.app.FragmentActivity
import com.journeyapps.barcodescanner.ScanContract
import com.google.zxing.client.android.Intents
import dev.kpenv.protocol.*
import kotlinx.serialization.json.*
import java.util.concurrent.Executors

class MainActivity : FragmentActivity() {
    private lateinit var store: BiometricCredentialStore
    private lateinit var repository: MobileRepository
    private lateinit var discovery: LanDiscovery
    private var foreground=false
    private var discoveryEpoch=0
    private var discoveryStatus by mutableStateOf("Abre la app para buscar solicitudes en la LAN.")
    private var discovered by mutableStateOf(emptyList<DiscoveryOffer>())
    private val io=Executors.newSingleThreadExecutor()
    private var status by mutableStateOf("Escanea el QR de emparejamiento del PC para comenzar.")
    private var busy by mutableStateOf(false)
    private var pcs by mutableStateOf(emptyList<Pc>())
    private var vaults by mutableStateOf(emptyList<Vault>())
    private var registration by mutableStateOf<Vault?>(null)
    private var password by mutableStateOf("")
    private var request by mutableStateOf<UnlockRequest?>(null)
    private var flowScreen by mutableStateOf<FlowScreen?>(null)
    private var unlockPhase by mutableStateOf(UnlockPhase.Pending)
    private var unlockResult by mutableStateOf<UnlockResult?>(null)
    private var unlockDeadline by mutableLongStateOf(0L)
    private var unlockMessage by mutableStateOf<String?>(null)
    private var invalidatedCredential by mutableStateOf<CredentialId?>(null)
    private var session: UnlockSession?=null
    @Volatile private var connection: LanSession?=null
    @Volatile private var generation=0
    private val scanner=registerForActivityResult(ScanContract()) { result ->
        val contents=result.contents
        if(contents!=null) processQr(contents)
        else status=if(result.originalIntent?.getBooleanExtra(Intents.Scan.MISSING_CAMERA_PERMISSION,false)==true)
            "Se necesita permiso de cámara para escanear. Puedes habilitarlo en Ajustes o pegar el contenido del QR."
        else ""
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        store=BiometricCredentialStore(this); repository=MobileRepository(this);discovery=LanDiscovery(this);refresh()
        setContent {
            KpenvTheme {
                MobileScreen(
                    status = status,
                    busy = busy,
                    discoveryStatus = discoveryStatus,
                    discovered = discovered,
                    pcs = pcs,
                    vaults = vaults,
                    registration = registration,
                    password = password,
                    flowScreen = flowScreen, onDismissFlow = { flowScreen = null },
                    onScanFromFlow = { flowScreen = null; scanner.launch(qrScanOptions()) },
                    onCancelPairing = ::cancelPairing,
                    request = request, unlockPhase = unlockPhase, unlockResult = unlockResult,
                    unlockDeadline = unlockDeadline, unlockMessage = unlockMessage,
                    onDismissUnlockResult = { unlockResult = null },
                    onPasswordChange = { password = it },
                    onScan = { scanner.launch(qrScanOptions()) },
                    onQr = ::processQr,
                    onDiscover = ::startDiscovery,
                    onEnroll = {
                        registration?.let { v ->
                            busy = true
                            val bytes = password.encodeToByteArray()
                            password = ""
                            store.enroll(v.credential, bytes) { ok, message ->
                                busy = false
                                status = message
                                if (ok) { repository.addVault(v); registration = null; refresh() }
                            }
                        }
                    },
                    onCancelEnrollment = { password = ""; registration = null },
                    onApprove = ::approve,
                    onDecline = ::decline,
                    onRemovePc = { pc ->
                        vaults.filter { it.pc == pc.id }.forEach {
                            store.delete(it.credential); repository.removeVault(it)
                        }
                        repository.removePc(pc.id)
                        refresh()
                        status = "Autorización local eliminada. Revócala también en el PC."
                    },
                    onRemoveVault = { v ->
                        store.delete(v.credential); repository.removeVault(v); refresh()
                        status = "Contraseña eliminada. Escanea su QR de registro para actualizarla."
                    }
                )
                invalidatedCredential?.let { id ->
                    InvalidatedCredentialDialog(
                        onDismiss = { invalidatedCredential = null },
                        onConfirm = {
                            val removed = runCatching { store.delete(id) }.getOrDefault(false)
                            if (removed) {
                                vaults.filter { it.credential == id }.forEach(repository::removeVault)
                                invalidatedCredential = null
                                refresh()
                                status = getString(R.string.biometric_credential_removed)
                            } else status = getString(R.string.biometric_credential_remove_failed)
                        }
                    )
                }
            }
        }
    }

    private fun refresh() {
        pcs=repository.pcs();vaults=repository.vaults()
        if(foreground)startDiscovery()
    }
    private fun startDiscovery() {
        discovery.stop();val current=++discoveryEpoch
        if(!foreground)return
        if(pcs.isEmpty()) {discoveryStatus="Empareja primero una computadora para encontrar sus solicitudes.";return}
        discoveryStatus="Iniciando búsqueda en la red local…"
        io.execute {
            val identity=runCatching {LanClient().deviceIdentity()}.getOrNull()
            runOnUiThread {
                if(foreground && current==discoveryEpoch) {
                    if(identity==null)discoveryStatus="No se pudo iniciar la búsqueda. Usa el QR."
                    else discovery.start(identity,pcs.map {it.id}.toSet(),{discovered=it},{discoveryStatus=it})
                }
            }
        }
    }
    override fun onStart() {
        super.onStart();foreground=true;startDiscovery()
    }
    private fun processQr(text: String) {
        if(busy)return
        val hint=try {Wire.hint(text)} catch(_:Exception) {status="No reconocemos este QR. Usa uno generado por kpenv; si cambió la versión, actualiza la app.";return}
        val pc=hint.string("pc_spki_sha256")
        when(hint.string("protocol")) {
            "kpenv-register" -> {
                if(!repository.trusted(pc)){flowScreen=FlowScreen(FlowKind.Unpaired);return}
                registration=Vault(pc,hint.string("vault_id"),hint.string("vault_label"));status="Registra la contraseña de esta bóveda."
            }
            "kpenv-pair","kpenv-unlock" -> {
                if(hint.string("protocol")=="kpenv-unlock" && !repository.trusted(pc)) {flowScreen=FlowScreen(FlowKind.Unpaired);return}
                busy=true;status="";flowScreen=FlowScreen(FlowKind.Connecting);val current=++generation
                io.execute {
                    try {
                        val c=LanClient().connect(hint)
                        if(current!=generation) {c.close();return@execute}
                        connection=c
                        if(hint.string("protocol")=="kpenv-pair") {
                            c.send(buildJsonObject {put("version",1);put("type","pair_request");put("pairing_token",hint.string("pairing_token"));put("mobile_label",android.os.Build.MODEL.take(80))})
                            runOnUiThread {if(current==generation) { status=""; flowScreen=FlowScreen(FlowKind.Pairing, android.os.Build.MODEL.take(80)) }}
                            val reply=c.read();check(reply.string("type")=="pair_result" && reply.string("status")=="accepted")
                            runOnUiThread {
                                if(current==generation) {val label=hint["pc_label"]?.let { hint.string("pc_label") } ?: "PC ${pc.take(8)}";repository.addPc(pc,label);refresh();finish("");flowScreen=FlowScreen(FlowKind.Paired, label)}
                            }
                        } else {
                            val wire=c.read();check(wire.string("type")=="unlock_request")
                            val r=Wire.request(wire,pc);c.limit(r.expiresInSeconds)
                            if(!repository.trusted(pc)) error("Revoked")
                            if(!store.contains(r.credential)) {
                                runCatching { c.decline(r,"credential_unavailable") }
                                runOnUiThread {if(current==generation) { finish(""); flowScreen=FlowScreen(FlowKind.MissingCredential, r.vaultLabel, pcs.firstOrNull { it.id==pc }?.label ?: "PC autorizado") }}
                            } else runOnUiThread {
                                if(current==generation) {
                                    request=r; flowScreen=null; val started=SystemClock.elapsedRealtime(); session=UnlockSession(r,started)
                                    unlockDeadline=started+r.expiresInSeconds*1000L; unlockPhase=UnlockPhase.Pending; unlockMessage=null; unlockResult=null; status="Revisa la solicitud y aprueba con huella."
                                    android.os.Handler(mainLooper).postDelayed({
                                        if(current==generation && request?.requestId==r.requestId && unlockPhase != UnlockPhase.Delivering && unlockPhase != UnlockPhase.Rejecting) {
                                            store.cancel();finishUnlock(r, UnlockOutcome.Expired)
                                        }
                                    },r.expiresInSeconds*1000L)
                                }
                            }
                        }
                    } catch(error:Exception) {runOnUiThread {if(current==generation) { finish(""); flowScreen=FlowScreen(if (isPcIdentityMismatch(error)) FlowKind.IdentityMismatch else FlowKind.ConnectionFailed) }}}
                }
            }
        }
    }
    private fun cancelPairing() {
        generation++; connection?.close(); connection=null; busy=false; flowScreen=null; status=""
    }
    private fun approve(r: UnlockRequest) {
        val active=session ?: return
        val c=connection ?: return
        if(active.stateAt(SystemClock.elapsedRealtime())!=SessionState.Pending) {finishUnlock(r, UnlockOutcome.Expired);return}
        unlockPhase=UnlockPhase.Authenticating; unlockMessage=null
        val current=generation
        store.withCredential(r.credential,{ plaintext ->
            check(active.consume(r.requestId,r.credential,SystemClock.elapsedRealtime()))
            unlockPhase=UnlockPhase.Delivering
            val copy=plaintext.copyOf()
            io.execute {
                try {
                    check(current==generation && repository.trusted(r.credential.pcIdentity))
                    c.approved(r,copy)
                    val ack=c.read()
                    check(ack.string("type")=="unlock_result" && ack.string("request_id")==r.requestId && ack.string("vault_id")==r.credential.vaultId && ack.string("status")=="received")
                    runOnUiThread {if(current==generation)finishUnlock(r, UnlockOutcome.Delivered)}
                } catch(_:Exception) {runOnUiThread {if(current==generation)finishUnlock(r, UnlockOutcome.Unconfirmed)}}
                finally {copy.fill(0)}
            }
        }, onInvalidated = { invalidatedCredential = r.credential }) {ok,message ->
            if(!ok && current==generation && request?.requestId==r.requestId) {
                unlockPhase=UnlockPhase.Pending; unlockMessage=message
            }
        }
    }
    private fun decline(r: UnlockRequest) {
        if (session?.reject(SystemClock.elapsedRealtime()) != true) { finishUnlock(r, UnlockOutcome.Expired); return }
        unlockPhase=UnlockPhase.Rejecting
        store.cancel()
        val c=connection;val current=generation
        io.execute {runCatching {c?.decline(r,"rejected")};runOnUiThread {if(current==generation)finishUnlock(r, UnlockOutcome.Rejected)}}
    }
    private fun finishUnlock(r: UnlockRequest, outcome: UnlockOutcome) {
        unlockResult=UnlockResult(outcome, vaults.firstOrNull { it.credential==r.credential }?.label ?: r.vaultLabel,
            pcs.firstOrNull { it.id==r.credential.pcIdentity }?.label ?: "PC autorizado", System.currentTimeMillis())
        finish("")
    }
    private fun finish(message: String) {connection?.close();connection=null;request=null;session=null;busy=false;status=message}
    override fun onStop() {
        // QR scanner runs in another Activity; no pending network operation exists then.
        foreground=false;discoveryEpoch++;discovery.stop()
        generation++;store.cancel();password="";session?.cancel(SystemClock.elapsedRealtime())
        if(busy) {
            flowScreen=null
            val activeRequest=request
            if (activeRequest != null && unlockPhase==UnlockPhase.Delivering) finishUnlock(activeRequest, UnlockOutcome.Unconfirmed)
            else finish("Operación cancelada al salir de la app.")
        }
        super.onStop()
    }
    override fun onDestroy() {connection?.close();io.shutdownNow();super.onDestroy()}
}
