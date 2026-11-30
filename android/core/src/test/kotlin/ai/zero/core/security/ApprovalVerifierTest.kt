package ai.zero.core.security

import ai.zero.core.model.ApprovalChallenge
import ai.zero.core.model.ApprovalDecision
import ai.zero.core.model.ZeroError
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ApprovalVerifierTest {
    private val digest = "ab".repeat(32)
    private val device = "dev-1"

    private fun challenge(expires: Long = 10_000) = ApprovalChallenge(
        id = "ch-1",
        digest = digest,
        createdMs = 1_000,
        expiresMs = expires,
        nonce = "nonce-1",
        title = "write a file",
        risk = "medium",
    )

    @Test
    fun a_valid_allow_verifies_and_is_consumed_once() {
        val verifier = ApprovalVerifier(nowMs = { 5_000 })
        val challenge = challenge()
        assertTrue(verifier.verify(challenge, ApprovalDecision.Allow, device, "nonce-1").isSuccess)
        assertTrue(verifier.consume("nonce-1"))
        assertFalse(verifier.verify(challenge, ApprovalDecision.Allow, device, "nonce-1").isSuccess)
    }

    @Test
    fun a_replayed_approval_is_refused() {
        val verifier = ApprovalVerifier(nowMs = { 5_000 })
        val challenge = challenge()
        verifier.consume("nonce-1")
        val result = verifier.verify(challenge, ApprovalDecision.Allow, device, "nonce-1")
        assertEquals(ZeroError.APPROVAL_RESOLVED, (result.exceptionOrNull() as ZeroError).code)
    }

    @Test
    fun an_expired_challenge_and_a_wrong_nonce_are_refused() {
        val verifier = ApprovalVerifier(nowMs = { 10_001 })
        assertEquals(
            ZeroError.DENIED,
            (verifier.verify(challenge(10_000), ApprovalDecision.Allow, device, "nonce-1").exceptionOrNull() as ZeroError).code,
        )
        val fresh = ApprovalVerifier(nowMs = { 5_000 })
        assertEquals(
            ZeroError.DENIED,
            (fresh.verify(challenge(), ApprovalDecision.Allow, device, "other").exceptionOrNull() as ZeroError).code,
        )
    }

    @Test
    fun a_deny_decision_never_authorizes() {
        val verifier = ApprovalVerifier(nowMs = { 5_000 })
        val result = verifier.verify(challenge(), ApprovalDecision.Deny, device, "nonce-1")
        assertTrue(result.isFailure)
        assertEquals(ZeroError.DENIED, (result.exceptionOrNull() as ZeroError).code)
    }

    @Test
    fun a_malformed_digest_is_invalid_input() {
        val verifier = ApprovalVerifier(nowMs = { 5_000 })
        val result = verifier.verify(
            challenge().copy(digest = "not-hex"),
            ApprovalDecision.Allow,
            device,
            "nonce-1",
        )
        assertEquals(ZeroError.INVALID_INPUT, (result.exceptionOrNull() as ZeroError).code)
    }

    @Test
    fun the_approval_copies_the_host_digest_nonce_and_device() {
        val verifier = ApprovalVerifier(nowMs = { 5_000 })
        val approval = verifier.approval(challenge(), ApprovalDecision.Allow, device, "Pixel")
        assertEquals(digest, approval.digest)
        assertEquals("nonce-1", approval.nonce)
        assertEquals(device, approval.deviceBinding)
        assertEquals(10_000, approval.expiresMs)
    }

    @Test
    fun the_consumed_set_is_bounded_and_evicts_the_oldest() {
        val verifier = ApprovalVerifier(maxConsumed = 1, nowMs = { 5_000 })
        verifier.consume("old")
        verifier.consume("new")
        assertTrue(verifier.consume("old"))
    }
}
