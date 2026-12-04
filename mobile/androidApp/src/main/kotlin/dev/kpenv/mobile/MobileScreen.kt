package dev.kpenv.mobile

import android.os.SystemClock
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextAlign
import java.text.DateFormat
import java.util.Date
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.ScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.PathFillType
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.vector.path
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import dev.kpenv.protocol.DiscoveryOffer
import dev.kpenv.protocol.UnlockRequest
import kotlinx.coroutines.delay

internal enum class FlowKind { Connecting, Pairing, Paired, ConnectionFailed, IdentityMismatch, Unpaired, MissingCredential }
internal data class FlowScreen(val kind: FlowKind, val name: String = "", val pc: String = "")

internal enum class UnlockPhase { Pending, Authenticating, Delivering, Rejecting }
internal enum class UnlockOutcome { Delivered, Rejected, Expired, Unconfirmed }
internal data class UnlockResult(val outcome: UnlockOutcome, val vault: String, val pc: String, val time: Long)

private enum class Destination(val label: String, val icon: Glyph) {
    Home("Inicio", Glyph.Home), Vaults("Bóvedas", Glyph.Lock), Devices("Equipos", Glyph.Computer)
}
private enum class Glyph { Home, Lock, Computer, Qr, Shield, Refresh }

// Small local vectors keep the UI independent of an additional icon library.
private val glyphs = Glyph.entries.associateWith { glyph ->
    ImageVector.Builder(glyph.name, 24.dp, 24.dp, 24f, 24f).apply {
        path(fill = null, stroke = SolidColor(Color.Black), strokeLineWidth = 1.7f,
            strokeLineCap = StrokeCap.Round, strokeLineJoin = StrokeJoin.Round,
            pathFillType = PathFillType.NonZero) {
            when (glyph) {
                Glyph.Home -> {
                    moveTo(3f, 10f); lineTo(12f, 3f); lineTo(21f, 10f)
                    moveTo(5f, 9f); lineTo(5f, 21f); lineTo(10f, 21f); lineTo(10f, 15f)
                    lineTo(14f, 15f); lineTo(14f, 21f); lineTo(19f, 21f); lineTo(19f, 9f)
                }
                Glyph.Lock -> {
                    moveTo(7f, 10f); lineTo(7f, 7f); curveTo(7f, 0.5f, 17f, 0.5f, 17f, 7f); lineTo(17f, 10f)
                    moveTo(5f, 10f); lineTo(19f, 10f); lineTo(19f, 21f); lineTo(5f, 21f); close()
                    moveTo(12f, 14f); lineTo(12f, 17f)
                }
                Glyph.Computer -> {
                    moveTo(3f, 4f); lineTo(21f, 4f); lineTo(21f, 16f); lineTo(3f, 16f); close()
                    moveTo(12f, 16f); lineTo(12f, 21f); moveTo(7f, 21f); lineTo(17f, 21f)
                }
                Glyph.Qr -> {
                    moveTo(3f, 8f); lineTo(3f, 3f); lineTo(8f, 3f)
                    moveTo(16f, 3f); lineTo(21f, 3f); lineTo(21f, 8f)
                    moveTo(21f, 16f); lineTo(21f, 21f); lineTo(16f, 21f)
                    moveTo(8f, 21f); lineTo(3f, 21f); lineTo(3f, 16f)
                    moveTo(7f, 7f); lineTo(10f, 7f); lineTo(10f, 10f); lineTo(7f, 10f); close()
                    moveTo(14f, 7f); lineTo(17f, 7f); lineTo(17f, 10f); lineTo(14f, 10f); close()
                    moveTo(7f, 14f); lineTo(10f, 14f); lineTo(10f, 17f); lineTo(7f, 17f); close()
                    moveTo(14f, 14f); lineTo(17f, 14f); lineTo(17f, 17f); lineTo(14f, 17f)
                }
                Glyph.Shield -> {
                    moveTo(12f, 2f); lineTo(21f, 6f); lineTo(20f, 14f)
                    curveTo(19f, 18f, 15f, 21f, 12f, 22f)
                    curveTo(9f, 21f, 5f, 18f, 4f, 14f); lineTo(3f, 6f); close()
                    moveTo(8f, 12f); lineTo(11f, 15f); lineTo(16f, 9f)
                }
                Glyph.Refresh -> {
                    moveTo(20f, 10f); curveTo(19f, 3f, 10f, 1f, 5f, 7f)
                    moveTo(20f, 4f); lineTo(20f, 10f); lineTo(14f, 10f)
                    moveTo(4f, 14f); curveTo(5f, 21f, 14f, 23f, 19f, 17f)
                    moveTo(4f, 20f); lineTo(4f, 14f); lineTo(10f, 14f)
                }
            }
        }
    }.build()
}

@Composable
private fun Symbol(glyph: Glyph, modifier: Modifier = Modifier, description: String? = null) {
    Icon(glyphs.getValue(glyph), description, modifier.size(24.dp))
}

@Composable
internal fun MobileScreen(
    status: String, busy: Boolean, discoveryStatus: String,
    discovered: List<DiscoveryOffer>, pcs: List<Pc>, vaults: List<Vault>,
    registration: Vault?, password: String, request: UnlockRequest?,
    onPasswordChange: (String) -> Unit, onScan: () -> Unit, onQr: (String) -> Unit,
    onDiscover: () -> Unit, onEnroll: () -> Unit, onCancelEnrollment: () -> Unit,
    onApprove: (UnlockRequest) -> Unit, onDecline: (UnlockRequest) -> Unit,
    onRemovePc: (Pc) -> Unit, onRemoveVault: (Vault) -> Unit,
    unlockPhase: UnlockPhase = UnlockPhase.Pending, unlockResult: UnlockResult? = null,
    unlockDeadline: Long = 0L, unlockMessage: String? = null, onDismissUnlockResult: () -> Unit = {},
    flowScreen: FlowScreen? = null, onDismissFlow: () -> Unit = {},
    onScanFromFlow: () -> Unit = {}, onCancelPairing: () -> Unit = {}
) {
    if (flowScreen != null) {
        FlowResultScreen(flowScreen, onDismissFlow, onScanFromFlow, onCancelPairing)
        return
    }
    if (unlockResult != null || request != null) {
        UnlockScreen(request, pcs, vaults, unlockPhase, unlockResult, unlockDeadline, unlockMessage,
            onApprove, onDecline, onDismissUnlockResult)
        return
    }
    var destination by rememberSaveable { mutableStateOf(Destination.Home) }
    var manualQr by rememberSaveable { mutableStateOf(false) }
    // Pairing tokens and passwords must not enter saved-instance state.
    var qr by remember { mutableStateOf("") }
    var removePc by remember { mutableStateOf<Pc?>(null) }
    var removeVault by remember { mutableStateOf<Vault?>(null) }
    val idle = !busy && registration == null
    val scrollState = remember(destination) { ScrollState(0) }
    val scan = { destination = Destination.Home; onScan() }
    LaunchedEffect(request, registration, status, scrollState) {
        if (request != null || registration != null) destination = Destination.Home
        if (request != null || registration != null || status != "Escanea el QR de emparejamiento del PC para comenzar.") {
            scrollState.scrollTo(0)
        }
    }
    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        bottomBar = {
            Column {
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                NavigationBar(containerColor = MaterialTheme.colorScheme.surface, tonalElevation = 0.dp) {
                    Destination.entries.forEach { item ->
                        NavigationBarItem(
                            selected = destination == item, onClick = { destination = item },
                            enabled = idle || item == Destination.Home,
                            icon = { Symbol(item.icon) }, label = { Text(item.label) },
                            colors = NavigationBarItemDefaults.colors(
                                selectedIconColor = MaterialTheme.colorScheme.primary,
                                selectedTextColor = MaterialTheme.colorScheme.primary,
                                indicatorColor = Color.Transparent,
                                unselectedIconColor = MaterialTheme.colorScheme.onSurfaceVariant,
                                unselectedTextColor = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        )
                    }
                }
            }
        }
    ) { insets ->
        Box(Modifier.fillMaxSize().padding(insets), contentAlignment = Alignment.TopCenter) {
            Column(
                Modifier.widthIn(max = 640.dp).fillMaxSize().verticalScroll(scrollState)
                    .imePadding().padding(horizontal = 24.dp).padding(top = 16.dp, bottom = 28.dp),
                verticalArrangement = Arrangement.spacedBy(20.dp)
            ) {
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween) {
                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp), verticalAlignment = Alignment.CenterVertically) {
                        Surface(color = MaterialTheme.colorScheme.primary, shape = MaterialTheme.shapes.extraSmall) {
                            Box(Modifier.size(36.dp), contentAlignment = Alignment.Center) { Symbol(Glyph.Lock) }
                        }
                        Text("kpenv", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
                    }
                    Surface(color = MaterialTheme.colorScheme.secondaryContainer, shape = MaterialTheme.shapes.extraSmall) {
                        Text("VISTA PREVIA", Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
                            style = MaterialTheme.typography.labelSmall)
                    }
                }
                when (destination) {
                    Destination.Home -> {
                        Heading(if (pcs.isEmpty()) "Tu PC. Tu huella." else "Tú tienes la llave.",
                            "Aprueba desde tu teléfono. Continúa en tu PC.")
                        if (request != null) {
                            ApprovalCard(request, pcs, vaults, onApprove, onDecline)
                        } else if (registration != null) {
                            EnrollmentCard(registration, pcs, password, busy, onPasswordChange, onEnroll, onCancelEnrollment)
                        } else if (pcs.isEmpty()) {
                            Panel(color = MaterialTheme.colorScheme.primaryContainer) {
                                IconTile(Glyph.Shield)
                                Text("Conecta tu primera computadora", style = MaterialTheme.typography.headlineSmall,
                                    fontWeight = FontWeight.SemiBold)
                                Text("Empareja una vez y autoriza cada envío de contraseña con tu huella.")
                                Step("01", "Empareja tu PC", "Abre el QR de emparejamiento en la terminal.")
                                Step("02", "Registra una bóveda", "Escanea su QR y guarda la contraseña con huella.")
                                Button(shape = MaterialTheme.shapes.small, onClick = scan, enabled = idle, modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp)) {
                                    Symbol(Glyph.Qr); Spacer(Modifier.width(10.dp)); Text("Escanear QR")
                                }
                            }
                        }
                        // Keep operational feedback close to the current task, including QR errors.
                        if ((busy && request == null) || (status.isNotBlank() && status != "Escanea el QR de emparejamiento del PC para comenzar." &&
                            status != "Revisa la solicitud y aprueba con huella.")) {
                            Surface(modifier = Modifier.testTag("operational-status"), color = MaterialTheme.colorScheme.secondaryContainer, shape = MaterialTheme.shapes.medium) {
                                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                                    if (busy && request == null) LinearProgressIndicator(Modifier.fillMaxWidth())
                                    Text(status, style = MaterialTheme.typography.bodyMedium)
                                }
                            }
                        }
                        if (pcs.isNotEmpty() && request == null && registration == null) {
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp),
                                verticalAlignment = Alignment.CenterVertically) {
                                Symbol(Glyph.Shield)
                                Text("${pcs.size} ${if (pcs.size == 1) "equipo autorizado" else "equipos autorizados"}",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                        }
                        if (request == null && registration == null) {
                            if (pcs.isNotEmpty()) {
                                SectionTitle("Solicitudes en la red")
                                if (discovered.isEmpty()) {
                                    Panel {
                                        Symbol(Glyph.Computer)
                                        Text(if (discoveryStatus.startsWith("No se pudo")) "No pudimos buscar en esta red" else "Sin solicitudes pendientes",
                                            style = MaterialTheme.typography.titleMedium)
                                        if (discoveryStatus.contains("Buscando") || discoveryStatus.contains("Iniciando")) {
                                            LinearProgressIndicator(Modifier.fillMaxWidth())
                                        }
                                        Text(discoveryStatus, style = MaterialTheme.typography.bodyMedium,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant)
                                        Text("Usa la misma red local que tu PC. Si no aparece, escanea el QR de desbloqueo.",
                                            style = MaterialTheme.typography.bodyMedium)
                                    }
                                }
                                discovered.forEach { offer ->
                                    Panel {
                                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                                            IconTile(Glyph.Computer)
                                            Column(Modifier.weight(1f)) {
                                                Text(pcs.firstOrNull { it.id == offer.pc }?.label ?: "Computadora emparejada",
                                                    style = MaterialTheme.typography.titleMedium)
                                                Text("Solicitud pendiente", style = MaterialTheme.typography.bodyMedium,
                                                    color = MaterialTheme.colorScheme.onSurfaceVariant)
                                            }
                                        }
                                        Text("La identidad del equipo se verificará al abrir la solicitud.", style = MaterialTheme.typography.bodySmall)
                                        Button(shape = MaterialTheme.shapes.small, onClick = { onQr(offer.hint().toString()) }, enabled = idle,
                                            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) { Text("Ver solicitud") }
                                    }
                                }
                                OutlinedButton(shape = MaterialTheme.shapes.small, onClick = onDiscover, enabled = idle,
                                    modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
                                    Symbol(Glyph.Refresh); Spacer(Modifier.width(8.dp)); Text("Buscar de nuevo")
                                }
                            }
                            if (pcs.isNotEmpty()) Button(shape = MaterialTheme.shapes.small, onClick = scan, enabled = idle,
                                modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp)) {
                                Symbol(Glyph.Qr); Spacer(Modifier.width(10.dp)); Text("Escanear QR")
                            }
                            TextButton(shape = MaterialTheme.shapes.small, onClick = { manualQr = !manualQr }, enabled = idle, modifier = Modifier.fillMaxWidth()) {
                                Text(if (manualQr) "Ocultar entrada manual" else "Pegar contenido del QR")
                            }
                            if (manualQr) Panel {
                                Text("¿No puedes usar la cámara?", style = MaterialTheme.typography.titleMedium)
                                Text("Pega el contenido generado por kpenv en tu PC.", style = MaterialTheme.typography.bodyMedium)
                                OutlinedTextField(qr, { qr = it }, label = { Text("Contenido del QR (opcional)") },
                                    enabled = idle, modifier = Modifier.fillMaxWidth(), minLines = 2, maxLines = 5,
                                    keyboardOptions = KeyboardOptions(autoCorrectEnabled = false))
                                OutlinedButton(shape = MaterialTheme.shapes.small, onClick = { val value = qr; qr = ""; onQr(value) },
                                    enabled = idle && qr.isNotBlank(), modifier = Modifier.fillMaxWidth()) { Text("Usar contenido del QR") }
                            }
                        }
                        SafetyNote()
                    }
                    Destination.Vaults -> {
                        Heading("Tus bóvedas", "Contraseñas protegidas con biometría en este teléfono.")
                        if (vaults.isEmpty()) EmptyPanel(Glyph.Lock, "Aún no hay bóvedas", "Empareja un equipo y escanea el QR de registro de tu bóveda.")
                        vaults.forEach { vault ->
                            Panel {
                                Row(horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.CenterVertically) {
                                    IconTile(Glyph.Lock)
                                    Column(Modifier.weight(1f)) {
                                        Text(vault.label, style = MaterialTheme.typography.titleMedium)
                                        Text(pcs.firstOrNull { it.id == vault.pc }?.label ?: "PC eliminado",
                                            style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                    }
                                }
                                Text("Requiere huella para cada envío", style = MaterialTheme.typography.labelMedium,
                                    color = MaterialTheme.colorScheme.primary)
                                TextButton(shape = MaterialTheme.shapes.small, onClick = { removeVault = vault }, enabled = idle,
                                    colors = ButtonDefaults.textButtonColors(contentColor = MaterialTheme.colorScheme.error)) { Text("Eliminar contraseña") }
                            }
                        }
                        Button(shape = MaterialTheme.shapes.small, onClick = scan, enabled = idle, modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp)) {
                            Symbol(Glyph.Qr); Spacer(Modifier.width(8.dp)); Text("Registrar bóveda")
                        }
                        Text("Para actualizar una contraseña, elimina su registro y vuelve a escanear el QR. Esto no cambia tu archivo KDBX.",
                            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    Destination.Devices -> {
                        Heading("Tus equipos", "Solo las computadoras que autorizas pueden solicitar contraseñas.")
                        SectionTitle("Computadoras autorizadas")
                        if (pcs.isEmpty()) EmptyPanel(Glyph.Computer, "Sin equipos conectados", "Escanea el QR de emparejamiento y confirma la conexión en la terminal del PC.")
                        pcs.forEach { pc ->
                            Panel {
                                Row(horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.CenterVertically) {
                                    IconTile(Glyph.Computer)
                                    Column(Modifier.weight(1f)) {
                                        Text(pc.label, style = MaterialTheme.typography.titleMedium)
                                        val count = vaults.count { it.pc == pc.id }
                                        Text("$count ${if (count == 1) "bóveda registrada" else "bóvedas registradas"}",
                                            style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                    }
                                }
                                Text("Identidad del equipo", style = MaterialTheme.typography.labelMedium)
                                Text(pc.id.chunked(8).joinToString(" "), style = MaterialTheme.typography.bodySmall,
                                    fontFamily = FontFamily.Monospace, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                TextButton(shape = MaterialTheme.shapes.small, onClick = { removePc = pc }, enabled = idle,
                                    colors = ButtonDefaults.textButtonColors(contentColor = MaterialTheme.colorScheme.error)) { Text("Eliminar autorización") }
                            }
                        }
                        Button(shape = MaterialTheme.shapes.small, onClick = scan, enabled = idle, modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp)) {
                            Symbol(Glyph.Qr); Spacer(Modifier.width(8.dp)); Text("Emparejar computadora")
                        }
                        SafetyNote()
                    }
                }
            }
        }
    }
    removePc?.let { pc ->
        ConfirmRemoval("¿Eliminar ${pc.label}?", "Se eliminarán su autorización y las contraseñas de sus bóvedas en este teléfono. Revoca también el teléfono desde el PC.",
            idle, { removePc = null }, { onRemovePc(pc); removePc = null; destination = Destination.Home })
    }
    removeVault?.let { vault ->
        ConfirmRemoval("¿Eliminar ${vault.label}?", "Se eliminará la contraseña guardada en este teléfono. Para volver a usarla, necesitarás escanear el QR de registro e introducirla de nuevo.",
            idle, { removeVault = null }, { onRemoveVault(vault); removeVault = null; destination = Destination.Home })
    }
}

@Composable
private fun ApprovalCard(request: UnlockRequest, pcs: List<Pc>, vaults: List<Vault>,
                         onApprove: (UnlockRequest) -> Unit, onDecline: (UnlockRequest) -> Unit) {
    UnlockScreen(request, pcs, vaults, UnlockPhase.Pending, null, 0L, null, onApprove, onDecline, {})
}

@Composable
private fun UnlockScreen(request: UnlockRequest?, pcs: List<Pc>, vaults: List<Vault>, phase: UnlockPhase,
                         result: UnlockResult?, deadline: Long, message: String?,
                         onApprove: (UnlockRequest) -> Unit, onDecline: (UnlockRequest) -> Unit, onDismiss: () -> Unit) {
    val actualDeadline = remember(request?.requestId, deadline) {
        if (deadline > 0) deadline else SystemClock.elapsedRealtime() + (request?.expiresInSeconds ?: 0) * 1000L
    }
    var seconds by remember(actualDeadline) { mutableIntStateOf((((actualDeadline - SystemClock.elapsedRealtime()).coerceAtLeast(0) + 999) / 1000).toInt()) }
    LaunchedEffect(actualDeadline) {
        while (seconds > 0) {
            seconds = (((actualDeadline - SystemClock.elapsedRealtime()).coerceAtLeast(0) + 999) / 1000).toInt()
            delay(250)
        }
    }
    val pc = result?.pc ?: pcs.firstOrNull { it.id == request?.credential?.pcIdentity }?.label ?: "PC autorizado"
    val vault = result?.vault ?: vaults.firstOrNull { it.credential == request?.credential }?.label ?: request?.vaultLabel.orEmpty()
    Scaffold(containerColor = MaterialTheme.colorScheme.background) { insets ->
        Column(Modifier.fillMaxSize().padding(insets).verticalScroll(rememberScrollState())
            .padding(horizontal = 24.dp, vertical = 20.dp), verticalArrangement = Arrangement.spacedBy(16.dp)) {
            Text("▣  kpenv", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
            if (result != null) {
                val title = when (result.outcome) {
                    UnlockOutcome.Delivered -> "Contraseña entregada"
                    UnlockOutcome.Rejected -> "Solicitud rechazada"
                    UnlockOutcome.Expired -> "La solicitud venció"
                    UnlockOutcome.Unconfirmed -> "No pudimos confirmar la entrega"
                }
                val description = when (result.outcome) {
                    UnlockOutcome.Delivered -> "$pc recibió la contraseña de $vault. Comprueba en el PC si la bóveda se abrió."
                    UnlockOutcome.Rejected -> "No se envió ninguna contraseña. Se intentó avisar al PC del rechazo."
                    UnlockOutcome.Expired -> "Se agotó el tiempo de la solicitud. No se envió ninguna contraseña."
                    UnlockOutcome.Unconfirmed -> "No recibimos la confirmación del PC. La contraseña puede haberse enviado y no se reenvía automáticamente."
                }
                val color = when (result.outcome) {
                    UnlockOutcome.Delivered -> Color(0xFF0B7A4B)
                    UnlockOutcome.Rejected -> MaterialTheme.colorScheme.onSurfaceVariant
                    else -> if (androidx.compose.foundation.isSystemInDarkTheme()) Color(0xFFFFC766) else Color(0xFF8A5300)
                }
                Spacer(Modifier.height(24.dp))
                Box(Modifier.align(Alignment.CenterHorizontally).size(64.dp), contentAlignment = Alignment.Center) {
                    Surface(shape = CircleShape, color = color.copy(alpha = .15f), modifier = Modifier.fillMaxSize()) {}
                    Text(when (result.outcome) { UnlockOutcome.Delivered -> "✓"; UnlockOutcome.Rejected -> "×"; UnlockOutcome.Expired -> "◷"; UnlockOutcome.Unconfirmed -> "!" }, color = color, style = MaterialTheme.typography.headlineMedium)
                }
                Text(title, Modifier.fillMaxWidth(), style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold, textAlign = TextAlign.Center)
                Text(description, Modifier.fillMaxWidth(), color = MaterialTheme.colorScheme.onSurfaceVariant, textAlign = TextAlign.Center)
                Panel {
                    MetadataRow("Bóveda", vault); MetadataRow("Equipo", pc)
                    MetadataRow("Hora", DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT).format(Date(result.time)))
                }
                val advice = when (result.outcome) {
                    UnlockOutcome.Rejected -> "Si no iniciaste este desbloqueo, revisa el PC o revoca su autorización en Equipos."
                    UnlockOutcome.Expired -> "Vuelve a pedir el desbloqueo en el PC y aprueba antes de que termine el tiempo."
                    UnlockOutcome.Unconfirmed -> "Comprueba en el PC. Si la bóveda no se abrió, pide una solicitud nueva."
                    UnlockOutcome.Delivered -> null
                }
                if (advice != null) Surface(color = MaterialTheme.colorScheme.secondaryContainer, shape = MaterialTheme.shapes.medium) {
                    Text(advice, Modifier.padding(16.dp), style = MaterialTheme.typography.bodyMedium)
                }
                Button(onClick = onDismiss, modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp)) { Text(if (result.outcome == UnlockOutcome.Delivered || result.outcome == UnlockOutcome.Rejected) "Listo" else "Entendido") }
            } else if (request != null && (phase == UnlockPhase.Delivering || phase == UnlockPhase.Rejecting)) {
                Spacer(Modifier.height(48.dp))
                CircularProgressIndicator(Modifier.align(Alignment.CenterHorizontally))
                Text(if (phase == UnlockPhase.Delivering) "Enviando a $pc" else "Rechazando solicitud", Modifier.fillMaxWidth(), textAlign = TextAlign.Center, style = MaterialTheme.typography.headlineSmall)
                Text(if (phase == UnlockPhase.Delivering) "No cierres la app. Esperando la confirmación del PC." else "Avisando al PC…", Modifier.fillMaxWidth(), textAlign = TextAlign.Center)
            } else if (request != null) {
                Text("Solicitud verificada", style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Panel {
                    Text(vault, style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.SemiBold)
                    MetadataRow("Equipo", "$pc ✓"); MetadataRow("Acción", "Enviar contraseña"); MetadataRow("Uso", "Un solo uso")
                    if (seconds in 1..10) Surface(color = MaterialTheme.colorScheme.tertiaryContainer, shape = MaterialTheme.shapes.medium,
                        modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite }) {
                        Text("Se vence en pocos segundos. Aprueba ahora o pide otra solicitud en el PC.", Modifier.padding(12.dp))
                    }
                    if (message != null) Surface(color = MaterialTheme.colorScheme.secondaryContainer, shape = MaterialTheme.shapes.medium, modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite }) { Text(message, Modifier.padding(12.dp), style = MaterialTheme.typography.bodyMedium) }
                    val ringColor = if (seconds <= 10) { if (androidx.compose.foundation.isSystemInDarkTheme()) Color(0xFFFFC766) else Color(0xFF8A5300) } else MaterialTheme.colorScheme.primary
                    val track = MaterialTheme.colorScheme.outlineVariant
                    Box(Modifier.align(Alignment.CenterHorizontally).size(96.dp), contentAlignment = Alignment.Center) {
                        Canvas(Modifier.fillMaxSize()) {
                            val stroke = 6.dp.toPx()
                            drawCircle(track, radius = (size.minDimension - stroke) / 2, style = Stroke(stroke))
                            drawArc(ringColor, -90f, 360f * (seconds.toFloat() / request.expiresInSeconds).coerceIn(0f, 1f), false,
                                topLeft = androidx.compose.ui.geometry.Offset(stroke / 2, stroke / 2),
                                size = androidx.compose.ui.geometry.Size(size.width - stroke, size.height - stroke), style = Stroke(stroke))
                        }
                        Text("${seconds}s", color = ringColor, style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
                    }
                }
                Button(onClick = { onApprove(request) }, enabled = phase == UnlockPhase.Pending && seconds > 0,
                    modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp)) { Text(if (phase == UnlockPhase.Authenticating) "Autorizando…" else "Aprobar con huella") }
                OutlinedButton(onClick = { onDecline(request) }, enabled = phase == UnlockPhase.Pending,
                    modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) { Text("Rechazar") }
            }
        }
    }
}

@Composable
private fun FlowResultScreen(flow: FlowScreen, onDismiss: () -> Unit, onScan: () -> Unit, onCancel: () -> Unit) {
    val title = when (flow.kind) {
        FlowKind.Connecting -> "Conectando al PC…"
        FlowKind.Pairing -> "Confirma en la terminal del PC"
        FlowKind.Paired -> "${flow.name} emparejado"
        FlowKind.ConnectionFailed -> "No se pudo conectar con el PC"
        FlowKind.IdentityMismatch -> "Este equipo no es el que emparejaste"
        FlowKind.Unpaired -> "Este PC no está emparejado"
        FlowKind.MissingCredential -> "Falta registrar «${flow.name}»"
    }
    val body = when (flow.kind) {
        FlowKind.Connecting -> "Estamos verificando la conexión segura. Espera un momento."
        FlowKind.Pairing -> "Tu teléfono «${flow.name}» pidió emparejarse. Acepta en el PC para continuar."
        FlowKind.Paired -> "Ahora registra una bóveda escaneando su QR de registro."
        FlowKind.ConnectionFailed -> "No se completó la conexión. Comprueba la red y que kpenv siga abierto en el PC. No se envió ninguna contraseña."
        FlowKind.IdentityMismatch -> "La identidad del equipo no coincide. Se bloqueó la conexión y no se envió ninguna contraseña. Si reinstalaste kpenv, revisa su autorización y vuelve a emparejarlo."
        FlowKind.Unpaired -> "Solo los equipos que emparejaste pueden pedir o registrar contraseñas. Escanea primero el QR de emparejamiento."
        FlowKind.MissingCredential -> "${flow.pc} pidió esta bóveda, pero no hay contraseña guardada aquí. No se envió ninguna contraseña."
    }
    Scaffold(containerColor = MaterialTheme.colorScheme.background) { insets ->
        Column(Modifier.fillMaxSize().padding(insets).verticalScroll(rememberScrollState()).padding(24.dp),
            verticalArrangement = Arrangement.spacedBy(18.dp)) {
            Text("▣  kpenv", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
            Spacer(Modifier.height(40.dp))
            Box(Modifier.align(Alignment.CenterHorizontally).size(64.dp), contentAlignment = Alignment.Center) {
                Surface(shape = CircleShape, color = MaterialTheme.colorScheme.secondaryContainer, modifier = Modifier.fillMaxSize()) {}
                if (flow.kind == FlowKind.Pairing || flow.kind == FlowKind.Connecting) CircularProgressIndicator(Modifier.size(32.dp))
                else Symbol(if (flow.kind == FlowKind.IdentityMismatch) Glyph.Shield else if (flow.kind == FlowKind.MissingCredential) Glyph.Lock else Glyph.Computer)
            }
            Text(title, Modifier.fillMaxWidth().semantics { liveRegion = LiveRegionMode.Polite }, textAlign = TextAlign.Center,
                style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
            Text(body, Modifier.fillMaxWidth(), textAlign = TextAlign.Center, color = MaterialTheme.colorScheme.onSurfaceVariant)
            if (flow.kind == FlowKind.ConnectionFailed) Panel {
                Text("Comprueba que ambos dispositivos estén en la misma red, desactiva la VPN y revisa que la red permita conexiones entre equipos.")
                Text("Si la solicitud venció, pide una nueva en el PC.")
            }
            if (flow.kind == FlowKind.Connecting) {
                LinearProgressIndicator(Modifier.fillMaxWidth())
            } else if (flow.kind == FlowKind.Pairing) {
                LinearProgressIndicator(Modifier.fillMaxWidth())
                OutlinedButton(onClick = onCancel, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) { Text("Cancelar emparejamiento") }
            } else {
                Button(onClick = if (flow.kind == FlowKind.IdentityMismatch) onDismiss else onScan,
                    modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp)) {
                    Text(when (flow.kind) {
                        FlowKind.Paired, FlowKind.MissingCredential -> "Escanear QR de bóveda"
                        FlowKind.Unpaired -> "Escanear QR de emparejamiento"
                        FlowKind.ConnectionFailed -> "Escanear QR"
                        else -> "Cerrar"
                    })
                }
                if (flow.kind != FlowKind.IdentityMismatch) TextButton(onClick = onDismiss, modifier = Modifier.fillMaxWidth()) { Text("Ahora no") }
            }
        }
    }
}

@Composable
private fun MetadataRow(label: String, value: String) {
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
        Text(label, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Spacer(Modifier.width(12.dp))
        Text(value, textAlign = TextAlign.End)
    }
}

@Composable
private fun EnrollmentCard(vault: Vault, pcs: List<Pc>, password: String, busy: Boolean,
                           onPasswordChange: (String) -> Unit, onEnroll: () -> Unit, onCancel: () -> Unit) {
    Panel(color = MaterialTheme.colorScheme.primaryContainer) {
        IconTile(Glyph.Lock)
        Text("Registrar bóveda", style = MaterialTheme.typography.labelLarge)
        Text(vault.label, style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.SemiBold)
        Text("En ${pcs.firstOrNull { it.id == vault.pc }?.label ?: "PC"}")
        Text("Introduce la contraseña del KDBX. El archivo de clave y la YubiKey permanecen en el PC.", style = MaterialTheme.typography.bodyMedium)
        val passwordTooLong = remember(password) {
            val bytes = password.toByteArray(Charsets.UTF_8)
            try { bytes.size > 4096 } finally { bytes.fill(0) }
        }
        OutlinedTextField(password, onPasswordChange, label = { Text("Contraseña de la bóveda") },
            isError = passwordTooLong, supportingText = if (passwordTooLong) { { Text("La contraseña supera el máximo de 4096 bytes.") } } else null,
            visualTransformation = PasswordVisualTransformation(), singleLine = true, enabled = !busy,
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, autoCorrectEnabled = false),
            modifier = Modifier.fillMaxWidth())
        Button(shape = MaterialTheme.shapes.small, onClick = onEnroll, enabled = !busy && !passwordTooLong, modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp)) { Text("Guardar con huella") }
        TextButton(shape = MaterialTheme.shapes.small, onClick = onCancel, enabled = !busy, modifier = Modifier.fillMaxWidth()) { Text("Cancelar registro") }
    }
}

@Composable
private fun Panel(color: Color = MaterialTheme.colorScheme.surface, content: @Composable ColumnScope.() -> Unit) {
    Surface(modifier = Modifier.fillMaxWidth(), color = color, shape = MaterialTheme.shapes.large,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)) {
        Column(Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(14.dp), content = content)
    }
}

@Composable
private fun Heading(title: String, subtitle: String) {
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(title, style = MaterialTheme.typography.headlineLarge, fontWeight = FontWeight.Bold)
        Text(subtitle, style = MaterialTheme.typography.bodyLarge, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
private fun SectionTitle(text: String) { Text(text, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold) }

@Composable
private fun IconTile(glyph: Glyph) {
    Surface(color = MaterialTheme.colorScheme.secondaryContainer, shape = MaterialTheme.shapes.small) {
        Box(Modifier.size(48.dp), contentAlignment = Alignment.Center) { Symbol(glyph) }
    }
}

@Composable
private fun Step(number: String, title: String, description: String) {
    Row(horizontalArrangement = Arrangement.spacedBy(14.dp)) {
        Text(number, style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.primary)
        Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
            Text(title, style = MaterialTheme.typography.titleSmall)
            Text(description, style = MaterialTheme.typography.bodyMedium)
        }
    }
}

@Composable
private fun EmptyPanel(icon: Glyph, title: String, description: String) {
    Panel { IconTile(icon); SectionTitle(title); Text(description, style = MaterialTheme.typography.bodyMedium) }
}

@Composable
private fun SafetyNote() {
    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
        Symbol(Glyph.Shield)
        Text("Cada envío requiere tu huella. Prueba primero con una bóveda de prueba.",
            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
private fun ConfirmRemoval(title: String, message: String, enabled: Boolean, onDismiss: () -> Unit, onConfirm: () -> Unit) {
    AlertDialog(onDismissRequest = onDismiss, title = { Text(title) }, text = { Text(message) },
        confirmButton = { TextButton(shape = MaterialTheme.shapes.small, onClick = onConfirm, enabled = enabled,
            colors = ButtonDefaults.textButtonColors(contentColor = MaterialTheme.colorScheme.error)) { Text("Eliminar") } },
        dismissButton = { TextButton(shape = MaterialTheme.shapes.small, onClick = onDismiss) { Text("Cancelar") } })
}
