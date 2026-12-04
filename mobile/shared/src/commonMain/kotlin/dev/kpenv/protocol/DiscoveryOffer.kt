package dev.kpenv.protocol

import kotlinx.serialization.json.*

/** Untrusted DNS-SD hint. Only TLS can authenticate a request and disclose a vault. */
data class DiscoveryOffer(
    val serviceName: String,
    val host: String,
    val port: Int,
    val pc: String,
    val sid: String,
    val target: String,
    val expiresEpochSeconds: Long,
) {
    fun hint(): JsonObject = buildJsonObject {
        put("protocol","kpenv-unlock");put("version",1);put("host",host)
        put("port",port);put("pc_spki_sha256",pc)
    }
    companion object {
        const val SERVICE_TYPE="_kpenv-unlock._tcp."
        fun parse(serviceName: String,host: String,port: Int,txt: Map<String,String>,nowEpochSeconds: Long): DiscoveryOffer {
            require(serviceName.isNotBlank() && serviceName.length<=128)
            require(txt.size<=16 && txt.values.sumOf {it.length}<=1024)
            require(txt["v"]=="1")
            val pc=txt["pc"] ?: error("Missing identity")
            val sid=txt["sid"] ?: error("Missing service ID")
            val target=txt["target"] ?: error("Missing recipient")
            require(pc.matches(Regex("[0-9a-f]{64}")) && target.matches(Regex("[0-9a-f]{64}")))
            require(sid.matches(Regex("[0-9a-f]{32}")))
            require(port in 1..65535 && host.length<=64 && host.matches(Regex("[0-9a-fA-F:.]+")))
            val expires=txt["expires"]?.toLongOrNull() ?: error("Missing expiry")
            // Wall-clock expiry is advisory for discovery only; the PC's monotonic
            // deadline is authoritative. Limit UI lifetime even for forged announcements.
            require(expires>nowEpochSeconds && expires-nowEpochSeconds<=300)
            return DiscoveryOffer(serviceName,host,port,pc,sid,target,expires)
        }
    }
}
