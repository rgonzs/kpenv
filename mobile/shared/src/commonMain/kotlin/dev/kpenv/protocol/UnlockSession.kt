package dev.kpenv.protocol

/** Public metadata only. Never use a display label as a trust decision. */
data class CredentialId(val pcIdentity: String, val vaultId: String) {
    init {
        require(pcIdentity.matches(Regex("[0-9a-f]{64}"))) { "Invalid PC identity" }
        require(vaultId.matches(Regex("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"))) {
            "Invalid vault ID"
        }
    }
    val storageId: String get() = "$pcIdentity:$vaultId"
}

data class UnlockRequest(
    val version: Int,
    val requestId: String,
    val credential: CredentialId,
    val vaultLabel: String,
    val expiresInSeconds: Int,
) {
    init {
        require(version == 1) { "Unsupported protocol version" }
        require(requestId.matches(Regex("[0-9a-f]{64}"))) { "Invalid request ID" }
        require(vaultLabel.isNotBlank() && vaultLabel.count { it !in '\uDC00'..'\uDFFF' } <= 80 &&
            vaultLabel.none { it.code < 32 || it.code in 127..159 }) { "Invalid vault label" }
        require(expiresInSeconds in 1..300) { "Invalid timeout" }
    }
}

enum class SessionState { Pending, Consumed, Rejected, Unavailable, Expired, Cancelled }

/** Clock values are elapsed monotonic milliseconds supplied by the platform. */
class UnlockSession(val request: UnlockRequest, private val startedAtMs: Long) {
    init { require(startedAtMs >= 0) }
    var state: SessionState = SessionState.Pending
        private set

    fun stateAt(nowMs: Long): SessionState {
        require(nowMs >= startedAtMs) { "Clock moved backwards" }
        if (state == SessionState.Pending && nowMs - startedAtMs >= request.expiresInSeconds * 1000L) {
            state = SessionState.Expired
        }
        return state
    }

    /** Consume only after the caller has verified TLS identity and biometric release. */
    fun consume(requestId: String, credential: CredentialId, nowMs: Long): Boolean {
        if (stateAt(nowMs) != SessionState.Pending) return false
        if (requestId != request.requestId || credential != request.credential) return false
        state = SessionState.Consumed
        return true
    }

    fun reject(nowMs: Long) = finish(SessionState.Rejected, nowMs)
    fun unavailable(nowMs: Long) = finish(SessionState.Unavailable, nowMs)
    fun cancel(nowMs: Long) = finish(SessionState.Cancelled, nowMs)

    private fun finish(next: SessionState, nowMs: Long): Boolean {
        if (stateAt(nowMs) != SessionState.Pending) return false
        state = next
        return true
    }
}
