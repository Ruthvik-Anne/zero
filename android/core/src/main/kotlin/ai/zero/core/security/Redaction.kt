package ai.zero.core.security

/**
 * Notification and log text is bounded and redacted before it leaves the
 * service. This is a safety net, not a proof: callers must not put secrets in
 * the source text either.
 */
object Redaction {
    private val bearer = Regex("(?i)bearer\\s+[A-Za-z0-9._~+/=-]{8,}")
    private val providerKey = Regex("(?i)\\bsk-[A-Za-z0-9_-]{8,}")
    private val assignment = Regex("(?i)\\b(token|secret|password)\\s*[=:]\\s*\\S+")
    private val longBlob = Regex("\\b[A-Za-z0-9+/=_-]{48,}\\b")

    fun redactSecrets(input: String): String =
        input
            .replace(bearer, "Bearer <redacted>")
            .replace(providerKey, "<redacted-key>")
            .replace(assignment) { match -> "${match.groupValues[1]}=<redacted>" }
            .replace(longBlob, "<redacted>")

    fun oneLine(input: String, maxChars: Int): String {
        val flat = input.replace(Regex("[\\r\\n\\t]+"), " ").trim()
        val safe = redactSecrets(flat)
        return if (safe.length <= maxChars) safe else safe.take(maxChars - 1) + "…"
    }

    fun digestPrefix(digest: String, chars: Int = 12): String =
        digest.take(chars.coerceIn(8, 32))
}
