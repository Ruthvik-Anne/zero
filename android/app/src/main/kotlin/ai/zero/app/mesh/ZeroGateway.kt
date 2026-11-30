package ai.zero.app.mesh

import ai.zero.core.mesh.FlushReport
import ai.zero.core.model.ApprovalChallenge
import ai.zero.core.model.ApprovalReceipt
import ai.zero.core.model.ConnectionState
import ai.zero.core.model.DeliveryMode
import ai.zero.core.model.MeshEvent
import ai.zero.core.model.SecretPromptView
import ai.zero.core.model.SessionSummary
import ai.zero.core.model.ShareReceipt
import ai.zero.core.model.SubmitOutcome
import ai.zero.core.model.TranscriptPage
import ai.zero.core.share.ShareAttachment
import ai.zero.app.data.PairedHost
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow

/**
 * The only surface the UI sees. No screen has a DatagramSocket, a MeshClient,
 * or a join token: it observes this repository and asks it to act.
 */
interface ZeroGateway {
    val connection: StateFlow<ConnectionState>
    val approvals: StateFlow<List<ApprovalChallenge>>
    val secrets: StateFlow<List<SecretPromptView>>
    val transcriptEvents: SharedFlow<MeshEvent.TranscriptEntryEvent>
    val snapshotRequests: SharedFlow<MeshEvent.SnapshotRequired>
    val pushEndpoint: StateFlow<String?>

    fun isPaired(): Boolean
    fun pairedHost(): PairedHost?
    fun pendingQueueCount(): Int

    fun start()
    fun stop()
    fun restart()

    suspend fun sessions(): List<SessionSummary>
    suspend fun transcript(session: String, cursor: String? = null, limit: Int = 100): TranscriptPage
    suspend fun submitPrompt(session: String, text: String, mode: DeliveryMode): SubmitOutcome
    suspend fun submitCancel(session: String): SubmitOutcome
    suspend fun decideApproval(challenge: ApprovalChallenge, allow: Boolean): ApprovalReceipt
    suspend fun submitSecret(prompt: SecretPromptView, value: String)
    suspend fun share(session: String, attachment: ShareAttachment): ShareReceipt
    suspend fun flushQueue(): FlushReport

    fun markApprovalHandled(challengeId: String)
    fun dismissSecret(handle: String)
    fun clearPushEndpoint()
    fun clearRemoteState()
}
