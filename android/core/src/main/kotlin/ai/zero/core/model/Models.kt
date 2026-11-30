package ai.zero.core.model

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

/** One stable error shape for the app and the mesh RPC surface. */
data class ZeroError(
    val code: String,
    override val message: String,
) : Exception(message) {
    companion object {
        const val OFFLINE = "zero.fnd.offline"
        const val UNAVAILABLE = "zero.fnd.unavailable"
        const val TIMEOUT = "zero.fnd.timeout"
        const val INVALID_INPUT = "zero.fnd.invalid_input"
        const val LIMIT_EXCEEDED = "zero.fnd.limit_exceeded"
        const val DENIED = "zero.pol.denied"
        const val APPROVAL_RESOLVED = "zero.pol.approval_resolved"
        const val NOT_PAIRED = "zero.mesh.not_paired"
        const val NOT_CONNECTED = "zero.mesh.not_connected"
        const val DENIED_BY_PEER = "zero.mesh.denied"
        const val PENDING_APPROVAL = "zero.mesh.pending_approval"
        const val PEER_MISMATCH = "zero.mesh.peer_mismatch"
        const val PROTOCOL = "zero.mesh.protocol"
        const val CURSOR_EXPIRED = "zero.ses.cursor_expired"
    }
}

@Serializable
data class SessionSummary(
    val id: String,
    val name: String,
    val state: String,
    @SerialName("updated_ms") val updatedMs: Long = 0,
    val unread: Int = 0,
)

@Serializable
data class TranscriptEntry(
    val cursor: String,
    val id: String,
    val role: String,
    val text: String,
    @SerialName("at_ms") val atMs: Long = 0,
)

@Serializable
data class TranscriptPage(
    val entries: List<TranscriptEntry> = emptyList(),
    @SerialName("next_cursor") val nextCursor: String? = null,
    /** Set by the mesh peer so the phone can resume after a disconnect. */
    val generation: Long? = null,
    val sequence: Long? = null,
)

@Serializable
enum class DeliveryMode {
    @SerialName("steer") Steer,
    @SerialName("follow_up") FollowUp,
    @SerialName("queue") Queue,
}

@Serializable
data class DeliveryAck(
    @SerialName("session_id") val sessionId: String,
    val delivery: DeliveryMode,
    val queued: Boolean,
    @SerialName("text_chars") val textChars: Int,
)

@Serializable
data class QueuedItemView(
    val id: String,
    val text: String,
    val state: String,
)

@Serializable
data class FileDiff(
    val path: String,
    val additions: Int = 0,
    val deletions: Int = 0,
    val patch: String = "",
)

@Serializable
enum class ApprovalDecision {
    @SerialName("allow") Allow,
    @SerialName("deny") Deny,
}

@Serializable
data class ApprovalChallenge(
    val id: String,
    val digest: String,
    @SerialName("created_ms") val createdMs: Long = 0,
    @SerialName("expires_ms") val expiresMs: Long,
    val nonce: String,
    val title: String? = null,
    val risk: String? = null,
    val session: String? = null,
)

@Serializable
data class MobileApproval(
    @SerialName("challenge_id") val challengeId: String,
    val digest: String,
    val decision: ApprovalDecision,
    @SerialName("approved_by") val approvedBy: String,
    @SerialName("approved_ms") val approvedMs: Long,
    @SerialName("expires_ms") val expiresMs: Long,
    val nonce: String,
    @SerialName("device_binding") val deviceBinding: String,
)

@Serializable
data class ApprovalReceipt(
    val accepted: Boolean,
    @SerialName("resolved_ms") val resolvedMs: Long = 0,
    val message: String? = null,
)

/** A secret prompt carries a tag and an opaque handle, never the value. */
@Serializable
data class SecretPromptView(
    val tag: String,
    val handle: String,
    val session: String? = null,
)

@Serializable
enum class ShareKind {
    @SerialName("image") Image,
    @SerialName("text") Text,
    @SerialName("file") File,
    @SerialName("url") Url,
}

@Serializable
data class SharePayload(
    val kind: ShareKind,
    val mime: String,
    val name: String? = null,
    /** Base64 on the wire; callers pass raw bytes here. */
    @SerialName("bytes_b64") val bytesB64: String? = null,
    val url: String? = null,
)

@Serializable
data class ShareReceipt(
    val session: String,
    @SerialName("attachment_id") val attachmentId: String,
    val route: String = "direct",
    @SerialName("delivered_ms") val deliveredMs: Long = 0,
    val received: Boolean = false,
    val bytes: Long = 0,
)

@Serializable
data class PromptRequest(
    val session: String,
    val text: String,
    val mode: DeliveryMode = DeliveryMode.Queue,
)

@Serializable
data class TranscriptRequest(
    val session: String,
    val cursor: String? = null,
    val limit: Int = 100,
    val generation: Long? = null,
    val sequence: Long? = null,
)

/** Wire JSON is lenient about fields added by a newer host. */
val ZeroJson: Json = Json {
    ignoreUnknownKeys = true
    encodeDefaults = true
    explicitNulls = false
    isLenient = false
}

/** A generation/sequence cursor for one session (SES-07 / mobile_offline). */
data class ResumeCursor(val generation: Long, val sequence: Long)

sealed interface ConnectionState {
    data object Idle : ConnectionState
    data class Connecting(val endpoint: String, val attempt: Int) : ConnectionState
    data class Handshaking(val endpoint: String, val attempt: Int) : ConnectionState
    data class WaitingForApproval(val endpoint: String, val reason: String) : ConnectionState
    data class Connected(
        val endpoint: String,
        val peerId: String,
        val sessionEpoch: Long,
    ) : ConnectionState

    data class Reconnecting(
        val attempt: Int,
        val delayMs: Long,
        val reason: String,
    ) : ConnectionState

    data class Failed(val code: String, val message: String) : ConnectionState
    data class Disconnected(val reason: String) : ConnectionState
}

sealed interface MeshEvent {
    data class TranscriptEntryEvent(
        val session: String,
        val entry: TranscriptEntry,
        val generation: Long?,
        val sequence: Long?,
    ) : MeshEvent

    data class ApprovalRequested(val challenge: ApprovalChallenge) : MeshEvent
    data class SecretPrompted(val prompt: SecretPromptView) : MeshEvent
    data class NotificationRaised(
        val title: String,
        val body: String,
        val session: String?,
    ) : MeshEvent

    data class SnapshotRequired(val session: String?, val generation: Long?) : MeshEvent
    data class TransportError(val code: String, val message: String) : MeshEvent
}

/** Result of a composer action: it was sent now, or parked in the durable queue. */
sealed interface SubmitOutcome {
    data class Sent(val ack: DeliveryAck) : SubmitOutcome
    data class QueuedLocally(val id: String) : SubmitOutcome
}
