package dev.kpenv.protocol

import kotlin.test.*

class UnlockSessionTest {
    private val id = CredentialId("a".repeat(64), "d3847899-29dd-42ab-891c-c44ae1b05b39")
    private fun request() = UnlockRequest(1, "b".repeat(64), id, "Personal", 60)

    @Test fun approvalIsSingleUse() {
        val s = UnlockSession(request(), 100)
        assertTrue(s.consume(request().requestId, id, 101))
        assertFalse(s.consume(request().requestId, id, 102))
        assertEquals(SessionState.Consumed, s.stateAt(100_000))
    }
    @Test fun rejectsWrongRequestOrVaultOrPc() {
        val s = UnlockSession(request(), 0)
        assertFalse(s.consume("c".repeat(64), id, 1))
        assertFalse(s.consume(request().requestId, id.copy(pcIdentity = "c".repeat(64)), 1))
        assertFalse(s.consume(request().requestId,
            id.copy(vaultId = "03d26e95-c117-44b3-b2c2-1872d4f16ae4"), 1))
        assertEquals(SessionState.Pending, s.state)
    }
    @Test fun exactDeadlineRejectsLateApproval() {
        val s = UnlockSession(request(), 10)
        assertEquals(SessionState.Pending, s.stateAt(60_009))
        assertFalse(s.consume(request().requestId, id, 60_010))
        assertEquals(SessionState.Expired, s.state)
    }
    @Test fun rejectionAndCancellationCannotBeReopened() {
        val s = UnlockSession(request(), 0)
        assertTrue(s.reject(1))
        assertFalse(s.consume(request().requestId, id, 2))
        val cancelled = UnlockSession(request(), 0)
        assertTrue(cancelled.cancel(1))
        assertFalse(cancelled.reject(2))
    }
    @Test fun validatesUntrustedMetadata() {
        assertFailsWith<IllegalArgumentException> { request().copy(version = 2) }
        assertFailsWith<IllegalArgumentException> { request().copy(expiresInSeconds = 301) }
        assertFailsWith<IllegalArgumentException> { request().copy(vaultLabel = "bad\nlabel") }
        assertFailsWith<IllegalArgumentException> { request().copy(requestId = "short") }
        assertFailsWith<IllegalArgumentException> { UnlockSession(request(), 10).stateAt(9) }
    }
}
