package ai.zero.core.security

import ai.zero.core.model.ApprovalChallenge
import ai.zero.core.model.ApprovalDecision
import ai.zero.core.model.MobileApproval
import ai.zero.core.model.ZeroError

/**
 * Client-side checks before a phone decision leaves for the host. The host
 * remains authoritative (`zero-policy::mobile_approval` re-derives the digest
 * from its own action); this class only refuses obviously stale, mismatched, or
 * replayed decisions so the UI can explain why nothing was sent.
 */
class ApprovalVerifier(
    private val maxConsumed: Int = 4096,
    private val nowMs: () -> Long = { System.currentTimeMillis() },
) {
    private val consumed = LinkedHashSet<String>()

    init {
        require(maxConsumed > 0) { "consumed bound must be positive" }
    }

    fun verify(
        challenge: ApprovalChallenge,
        decision: ApprovalDecision,
        deviceId: String,
        nonce: String,
    ): Result<Unit> {
        if (!challenge.digest.matches(Regex("^[0-9a-f]{64}$"))) {
            return Result.failure(ZeroError(ZeroError.INVALID_INPUT, "approval digest is not 64 hex characters"))
        }
        if (challenge.nonce.isBlank() || challenge.nonce.length > 256) {
            return Result.failure(ZeroError(ZeroError.INVALID_INPUT, "approval nonce is malformed"))
        }
        if (!constantTimeEquals(challenge.nonce, nonce)) {
            return Result.failure(ZeroError(ZeroError.DENIED, "approval nonce does not match this challenge"))
        }
        if (deviceId.isBlank() || deviceId.length > 128) {
            return Result.failure(ZeroError(ZeroError.INVALID_INPUT, "device binding is malformed"))
        }
        if (nowMs() > challenge.expiresMs) {
            return Result.failure(ZeroError(ZeroError.DENIED, "this approval expired"))
        }
        if (decision != ApprovalDecision.Allow) {
            return Result.failure(ZeroError(ZeroError.DENIED, "the decision is deny"))
        }
        if (consumed.contains(challenge.nonce)) {
            return Result.failure(
                ZeroError(ZeroError.APPROVAL_RESOLVED, "this approval was already used"),
            )
        }
        return Result.success(Unit)
    }

    fun consume(nonce: String): Boolean {
        if (nonce.isBlank()) return false
        if (consumed.contains(nonce)) return false
        consumed += nonce
        while (consumed.size > maxConsumed) consumed.remove(consumed.first())
        return true
    }

    /**
     * Build the value sent to the host after [verify] and [consume] succeed.
     * The digest and nonce are copied from the host challenge, never taken from
     * user input.
     */
    fun approval(
        challenge: ApprovalChallenge,
        decision: ApprovalDecision,
        deviceId: String,
        approvedBy: String,
    ): MobileApproval = MobileApproval(
        challengeId = challenge.id,
        digest = challenge.digest,
        decision = decision,
        approvedBy = approvedBy.take(64),
        approvedMs = nowMs(),
        expiresMs = challenge.expiresMs,
        nonce = challenge.nonce,
        deviceBinding = deviceId,
    )

    private fun constantTimeEquals(a: String, b: String): Boolean {
        val left = a.toByteArray(Charsets.UTF_8)
        val right = b.toByteArray(Charsets.UTF_8)
        if (left.size != right.size) return false
        var diff = 0
        for (i in left.indices) diff = diff or (left[i].toInt() xor right[i].toInt())
        return diff == 0
    }
}
