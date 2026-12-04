package dev.kpenv.mobile

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.os.SystemClock
import dev.kpenv.protocol.*
import kotlinx.serialization.json.*
import java.io.DataInputStream
import java.io.DataOutputStream
import java.math.BigInteger
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.security.*
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.util.Date
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import javax.net.ssl.*
import javax.security.auth.x500.X500Principal

internal class PcIdentityMismatch : java.security.cert.CertificateException("PC identity mismatch")

internal fun isPcIdentityMismatch(error: Throwable): Boolean {
    val seen = java.util.Collections.newSetFromMap(java.util.IdentityHashMap<Throwable, Boolean>())
    var cause: Throwable? = error
    while (cause != null && seen.add(cause)) {
        if (cause is PcIdentityMismatch) return true
        cause = cause.cause
    }
    return false
}

/** Pinned peer key + TLS CertificateVerify proof, not a permissive trust manager. */
private class PinnedTrust(private val expected: String): X509TrustManager {
    override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
    override fun checkClientTrusted(chain: Array<X509Certificate>,auth: String) = error("Client role only")
    override fun checkServerTrusted(chain: Array<X509Certificate>,auth: String) {
        try {
        require(chain.size==1) { "Unexpected certificate chain" }
        val c=chain.single(); c.checkValidity()
        require(c.publicKey.algorithm=="EC") { "Expected EC identity" }
        val actual=MessageDigest.getInstance("SHA-256").digest(c.publicKey.encoded).hex()
        if (!MessageDigest.isEqual(actual.toByteArray(),expected.toByteArray())) throw PcIdentityMismatch()
        c.verify(c.publicKey)
        } catch(e: Exception) {
            throw java.security.cert.CertificateException("PC identity validation failed",e)
        }
    }
}
internal fun ByteArray.hex() = joinToString("") { "%02x".format(it) }
private class DeviceKey {
    private val ks=KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    private val alias="kpenv.tls.v1"
    init {
        if(!ks.containsAlias(alias)) {
            KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC,"AndroidKeyStore").apply {
                initialize(KeyGenParameterSpec.Builder(alias,KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY)
                    .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                    // Conscrypt hashes the TLS transcript and signs via NONEwithECDSA.
                    .setDigests(KeyProperties.DIGEST_NONE,KeyProperties.DIGEST_SHA256)
                    .setCertificateSubject(X500Principal("CN=kpenv-mobile"))
                    .setCertificateSerialNumber(BigInteger(128,SecureRandom()).abs().add(BigInteger.ONE))
                    .setCertificateNotBefore(Date(System.currentTimeMillis()-86400000))
                    .setCertificateNotAfter(Date(System.currentTimeMillis()+3650L*86400000))
                    .build())
                generateKeyPair()
            }
        }
    }
    fun identity(): String = MessageDigest.getInstance("SHA-256").digest(ks.getCertificate(alias).publicKey.encoded).hex()
    fun managers(): Array<KeyManager> = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).run {
        init(ks,null)
        keyManagers
    }
}

class LanSession(private val socket: SSLSocket, val pc: String): AutoCloseable {
    private val input=DataInputStream(socket.inputStream)
    private val output=DataOutputStream(socket.outputStream)
    private val timer=Executors.newSingleThreadScheduledExecutor()
    private var deadlineMs=SystemClock.elapsedRealtime()+120_000L
    private var watchdog=timer.schedule({ close() },120,TimeUnit.SECONDS)
    @Volatile private var closed=false
    fun limit(seconds: Int) {
        deadlineMs=minOf(deadlineMs,SystemClock.elapsedRealtime()+seconds*1000L)
        watchdog.cancel(false)
        watchdog=timer.schedule({ close() },remaining(),TimeUnit.MILLISECONDS)
    }
    private fun remaining(): Long = (deadlineMs-SystemClock.elapsedRealtime()).also { check(it>0 && !closed) { "Session expired" } }
    fun read(): JsonObject {
        socket.soTimeout=remaining().coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
        val header=ByteArray(4); input.readFully(header)
        val bytes=ByteArray(Wire.length(header)); input.readFully(bytes)
        return try { Wire.decode(bytes) } finally { bytes.fill(0) }
    }
    @Synchronized fun send(o: JsonObject) {
        remaining()
        val bytes=Wire.encode(o)
        try { output.writeInt(bytes.size);output.write(bytes);output.flush() } finally { bytes.fill(0) }
    }
    fun approved(request: UnlockRequest, password: ByteArray) {
        require(password.size<=4096)
        send(buildJsonObject {
            put("version",1);put("type","unlock_response");put("request_id",request.requestId)
            put("vault_id",request.credential.vaultId);put("status","approved")
            put("password",password.decodeToString(throwOnInvalidSequence=true))
        })
    }
    fun decline(request: UnlockRequest,status: String) = send(buildJsonObject {
        put("version",1);put("type","unlock_response");put("request_id",request.requestId)
        put("vault_id",request.credential.vaultId);put("status",status)
    })
    override fun close() { closed=true;runCatching { socket.close() };timer.shutdownNow() }
}
class LanClient {
    fun deviceIdentity(): String = DeviceKey().identity()
    fun connect(hint: JsonObject): LanSession {
        val host=hint.string("host")
        require(host.matches(Regex("[0-9a-fA-F:.]+"))) { "LAN address must be a literal IP" }
        val ip=InetAddress.getByName(host)
        require(!ip.isLoopbackAddress && !ip.isAnyLocalAddress &&
            (ip.isSiteLocalAddress || (ip.address.size==16 && (ip.address[0].toInt() and 0xfe)==0xfc))) { "Not a private LAN address" }
        val pc=hint.string("pc_spki_sha256")
        val ssl=SSLContext.getInstance("TLSv1.3").apply { init(DeviceKey().managers(),arrayOf(PinnedTrust(pc)),SecureRandom()) }
        val raw=Socket()
        try {
            raw.connect(InetSocketAddress(ip,hint.int("port")),5000)
            val socket=ssl.socketFactory.createSocket(raw,host,hint.int("port"),true) as SSLSocket
            socket.enabledProtocols=arrayOf("TLSv1.3");socket.soTimeout=5000
            socket.startHandshake()
            return LanSession(socket,pc)
        } catch(e: Exception) { raw.close();throw e }
    }
}
