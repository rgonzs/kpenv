package dev.kpenv.protocol

import kotlinx.serialization.json.*

/** Strict, bounded JSON contract shared by Android and future iOS adapter. */
object Wire {
    const val MAX_FRAME = 16384
    private val json = Json { isLenient = false }
    private val hex = Regex("[0-9a-f]{64}")

    fun decode(bytes: ByteArray): JsonObject {
        require(bytes.size in 1..MAX_FRAME) { "Invalid frame length" }
        val text = bytes.decodeToString(throwOnInvalidSequence = true)
        NoDuplicateKeys(text).validate()
        val o = json.parseToJsonElement(text) as? JsonObject ?: error("Expected object")
        require(o.int("version") == 1) { "Unsupported version" }
        val fields = when (o.string("type")) {
            "pair_request" -> setOf("version", "type", "pairing_token", "mobile_label")
            "pair_result" -> setOf("version", "type", "status")
            "unlock_request" -> setOf("version", "type", "request_id", "vault_id", "vault_label", "expires_in_seconds")
            "unlock_response" -> setOf("version", "type", "request_id", "vault_id", "status", "password")
            "unlock_result" -> setOf("version", "type", "request_id", "vault_id", "status")
            else -> error("Unknown message type")
        }
        require(o.keys.all { it in fields }) { "Unknown field" }
        when (o.string("type")) {
            "pair_request" -> { require(hex.matches(o.string("pairing_token"))); label(o.string("mobile_label")) }
            "pair_result" -> require(o.string("status") in setOf("accepted", "rejected"))
            "unlock_request" -> request(o, "a".repeat(64))
            "unlock_response" -> {
                ids(o)
                when (o.string("status")) {
                    "approved" -> require(o.string("password").encodeToByteArray().size <= 4096)
                    "rejected", "credential_unavailable" -> require("password" !in o)
                    else -> error("Invalid status")
                }
            }
            "unlock_result" -> { ids(o); require(o.string("status") == "received") }
        }
        return o
    }
    fun hint(text: String): JsonObject {
        require(text.encodeToByteArray().size in 1..4096)
        NoDuplicateKeys(text).validate()
        val o = json.parseToJsonElement(text).jsonObject
        require(o.int("version") == 1)
        val base = setOf("protocol", "version", "pc_spki_sha256")
        val fields = when(o.string("protocol")) {
            "kpenv-pair" -> base + setOf("host", "port", "pairing_token")
            "kpenv-unlock" -> base + setOf("host", "port")
            "kpenv-register" -> base + setOf("vault_id", "vault_label")
            else -> error("Unknown QR")
        }
        val optional = if (o.string("protocol") == "kpenv-pair") setOf("pc_label") else emptySet()
        require(o.keys.containsAll(fields) && o.keys.all { it in fields || it in optional })
        require(hex.matches(o.string("pc_spki_sha256")))
        if("port" in o) require(o.int("port") in 1..65535)
        if("pairing_token" in o) require(hex.matches(o.string("pairing_token")))
        if("pc_label" in o) label(o.string("pc_label"))
        if("vault_id" in o) { CredentialId(o.string("pc_spki_sha256"),o.string("vault_id")); label(o.string("vault_label")) }
        return o
    }
    fun request(o: JsonObject, pcIdentity: String): UnlockRequest = UnlockRequest(
        o.int("version"), o.string("request_id"), CredentialId(pcIdentity,o.string("vault_id")),
        o.string("vault_label"),o.int("expires_in_seconds"))
    private fun ids(o: JsonObject) { require(hex.matches(o.string("request_id"))); CredentialId("a".repeat(64),o.string("vault_id")) }
    private fun label(s: String) { require(s.isNotBlank() && s.codePointsCount() <= 80 && s.none { it.code < 32 || it.code in 127..159 }) }
    private fun String.codePointsCount() = indices.count { this[it] !in '\uDC00'..'\uDFFF' }
    fun encode(o: JsonObject): ByteArray = o.toString().encodeToByteArray().also { decode(it) }
    fun frame(payload: ByteArray): ByteArray {
        require(payload.size in 1..MAX_FRAME)
        val n=payload.size
        return byteArrayOf((n ushr 24).toByte(),(n ushr 16).toByte(),(n ushr 8).toByte(),n.toByte()) + payload
    }
    fun length(header: ByteArray): Int {
        require(header.size == 4)
        val n = header.fold(0L) { acc,b -> (acc shl 8) or (b.toLong() and 255) }
        require(n in 1..MAX_FRAME.toLong()) { "Invalid frame length" }
        return n.toInt()
    }
}
fun JsonObject.string(key: String): String {
    val p = this[key] as? JsonPrimitive ?: error("Missing string field")
    require(p.isString) { "Expected string" }; return p.content
}
fun JsonObject.int(key: String): Int {
    val p=this[key] as? JsonPrimitive ?: error("Missing integer")
    require(!p.isString && p.content.matches(Regex("0|[1-9][0-9]*"))) { "Expected unsigned integer" }
    return p.int
}

/** JSON libraries can silently accept duplicate keys. Scan before decoding. */
private class NoDuplicateKeys(private val s: String) {
    private var i=0
    fun validate() { value(0); ws(); require(i==s.length) }
    private fun ws() { while (i<s.length && s[i] in " \t\r\n") i++ }
    private fun take(c: Char) { ws(); require(i<s.length && s[i++]==c) }
    private fun peek(): Char { ws(); require(i<s.length); return s[i] }
    private fun string(): String {
        ws(); val start=i; take('"')
        while(i<s.length) {
            when(s[i++]) {
                '\\' -> { require(i<s.length); i++ }
                '"' -> {
                    val decoded=Json.parseToJsonElement(s.substring(start,i)).jsonPrimitive.content
                    decoded.forEachIndexed { index,c ->
                        if(c in '\uD800'..'\uDBFF') require(index+1<decoded.length && decoded[index+1] in '\uDC00'..'\uDFFF')
                        if(c in '\uDC00'..'\uDFFF') require(index>0 && decoded[index-1] in '\uD800'..'\uDBFF')
                    }
                    return decoded
                }
            }
        }
        error("Unterminated string")
    }
    private fun value(depth: Int) {
        require(depth<16)
        when(peek()) {
            '{' -> {
                take('{'); val keys=mutableSetOf<String>()
                if(peek()!='}') while(true) {
                    require(keys.add(string())) { "Duplicate field" }; take(':'); value(depth+1)
                    if(peek()!=',') break
                    take(',')
                }
                take('}')
            }
            '[' -> {
                take('[')
                if(peek()!=']') while(true) { value(depth+1); if(peek()!=',') break; take(',') }
                take(']')
            }
            '"' -> string()
            else -> { val start=i; while(i<s.length && s[i] !in ",]} \t\r\n") i++; require(i>start) }
        }
    }
}
