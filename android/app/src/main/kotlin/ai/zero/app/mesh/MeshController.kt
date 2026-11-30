package ai.zero.app.mesh

import android.content.Context
import ai.zero.app.data.PairingStore
import ai.zero.app.data.SettingsStore
import ai.zero.app.R
import ai.zero.core.mesh.EnqueueResult
import ai.zero.core.mesh.FlushReport
import ai.zero.core.mesh.MeshClient
import ai.zero.core.mesh.MeshConfig
import ai.zero.core.mesh.MeshIdentity
import ai.zero.core.mesh.OfflineKind
import ai.zero.core.mesh.OfflineQueue
import ai.zero.core.model.ApprovalChallenge
import ai.zero.core.model.ApprovalDecision
import ai.zero.core.model.ApprovalReceipt
import ai.zero.core.model.ConnectionState
import ai.zero.core.model.DeliveryMode
import ai.zero.core.model.MeshEvent
import ai.zero.core.model.SecretPromptView
import ai.zero.core.model.SessionSummary
import ai.zero.core.model.ShareReceipt
import ai.zero.core.model.SubmitOutcome
import ai.zero.core.model.TranscriptPage
import ai.zero.core.model.ZeroError
import ai.zero.core.security.ApprovalVerifier
import ai.zero.core.share.ShareAttachment
import ai.zero.app.data.PairedHost
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import java.io.File

/**
 * The process-wide mesh repository.
 *
 * It is created by [ai.zero.app.ZeroApplication] and its lifecycle is driven by
 * [ai.zero.app.service.SessionService]. Screens never construct a client, call
 * `connect`, or touch the durable queue directly.
 */
class MeshController(
    context: Context,
    private val pairingStore: PairingStore,
    private val settings: SettingsStore,
) : ZeroGateway {
    private val appContext = context.applicationContext
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val notifier = Notifier(appContext, settings)
    private val verifier = ApprovalVerifier()

    private val offlineQueue: OfflineQueue by lazy {
        try {
            OfflineQueue(File(appContext.filesDir, "zero-offline-queue.json"))
        } catch (_: Exception) {
            // A foreign or corrupt queue schema must not stop pairing. The file
            // is left untouched for diagnosis and this session uses memory.
            OfflineQueue()
        }
    }

    private val _connection = MutableStateFlow<ConnectionState>(ConnectionState.Idle)
    override val connection: StateFlow<ConnectionState> = _connection.asStateFlow()

    private val _approvals = MutableStateFlow<List<ApprovalChallenge>>(emptyList())
    override val approvals: StateFlow<List<ApprovalChallenge>> = _approvals.asStateFlow()

    private val _secrets = MutableStateFlow<List<SecretPromptView>>(emptyList())
    override val secrets: StateFlow<List<SecretPromptView>> = _secrets.asStateFlow()

    private val _transcript = MutableSharedFlow<MeshEvent.TranscriptEntryEvent>(extraBufferCapacity = 128)
    override val transcriptEvents: SharedFlow<MeshEvent.TranscriptEntryEvent> = _transcript.asSharedFlow()

    private val _snapshots = MutableSharedFlow<MeshEvent.SnapshotRequired>(extraBufferCapacity = 16)
    override val snapshotRequests: SharedFlow<MeshEvent.SnapshotRequired> = _snapshots.asSharedFlow()

    private val _pushEndpoint = MutableStateFlow(pairingStore.pushEndpoint())
    override val pushEndpoint: StateFlow<String?> = _pushEndpoint.asStateFlow()

    private val handledApprovals = java.util.Collections.synchronizedSet(mutableSetOf<String>())

    @Volatile
    private var client: MeshClient? = null
    private var stateJob: Job? = null
    private var eventJob: Job? = null

    override fun isPaired(): Boolean = pairingStore.paired() != null

    override fun pairedHost(): PairedHost? = pairingStore.paired()

    override fun pendingQueueCount(): Int = offlineQueue.pending().size

    @Synchronized
    override fun start() {
        if (client != null) return
        val paired = pairingStore.paired()
        if (paired == null) {
            _connection.value = ConnectionState.Disconnected(appContext.getString(R.string.error_not_paired))
            return
        }
        val identity: MeshIdentity = try {
            pairingStore.identity()
        } catch (e: Exception) {
            _connection.value = ConnectionState.Failed(
                ZeroError.UNAVAILABLE,
                appContext.getString(R.string.mesh_key_unavailable),
            )
            return
        }
        val config = MeshConfig(
            endpoints = listOf(paired.endpoint),
            joinToken = paired.joinToken,
            peerDeviceId = paired.peerId,
        )
        val client = MeshClient(config, identity, offlineQueue, scope = scope)
        this.client = client
        stateJob = scope.launch { client.state.collect { state -> _connection.value = state } }
        eventJob = scope.launch { client.events.collect { event -> handleEvent(event) } }
        client.connect()
    }

    @Synchronized
    override fun stop() {
        val current = client
        client = null
        stateJob?.cancel()
        stateJob = null
        eventJob?.cancel()
        eventJob = null
        current?.close()
        _connection.value = ConnectionState.Disconnected(appContext.getString(R.string.conn_closed))
    }

    override fun restart() {
        stop()
        start()
    }

    override fun markApprovalHandled(challengeId: String) {
        handledApprovals += challengeId
    }

    override fun dismissSecret(handle: String) {
        _secrets.update { list -> list.filterNot { it.handle == handle } }
    }

    fun updatePushEndpoint(endpoint: String) {
        pairingStore.setPushEndpoint(endpoint)
        _pushEndpoint.value = endpoint
    }

    override fun clearPushEndpoint() {
        pairingStore.clearPushEndpoint()
        _pushEndpoint.value = null
    }

    override fun clearRemoteState() {
        _approvals.value = emptyList()
        _secrets.value = emptyList()
        handledApprovals.clear()
    }

    // ------------------------------------------------------------- actions

    override suspend fun sessions(): List<SessionSummary> = requireClient().listSessions()

    override suspend fun transcript(session: String, cursor: String?, limit: Int): TranscriptPage =
        requireClient().transcript(session, cursor, limit)

    override suspend fun submitPrompt(session: String, text: String, mode: DeliveryMode): SubmitOutcome {
        val current = client
        if (current != null) {
            return current.submitPrompt(session, text, mode)
        }
        requirePaired()
        return queueLocally(session, text, mode)
    }

    override suspend fun submitCancel(session: String): SubmitOutcome {
        val current = client
        if (current != null) return current.submitCancel(session)
        requirePaired()
        return when (val result = offlineQueue.enqueue(session, "", OfflineKind.Cancel)) {
            is EnqueueResult.Enqueued -> SubmitOutcome.QueuedLocally(result.input.id)
            is EnqueueResult.Duplicate -> SubmitOutcome.QueuedLocally(result.id)
            is EnqueueResult.Full -> throw ZeroError(result.code, result.message)
        }
    }

    override suspend fun decideApproval(challenge: ApprovalChallenge, allow: Boolean): ApprovalReceipt {
        val current = requireClient()
        val identity = pairingStore.identity()
        val decision = if (allow) ApprovalDecision.Allow else ApprovalDecision.Deny
        if (allow) {
            verifier.verify(challenge, decision, identity.deviceId, challenge.nonce).getOrThrow()
        }
        val approval = verifier.approval(
            challenge = challenge,
            decision = decision,
            deviceId = identity.deviceId,
            approvedBy = settings.accountLabel.ifBlank { "android" },
        )
        val receipt = current.respondApproval(approval)
        if (receipt.accepted) {
            verifier.consume(challenge.nonce)
            handledApprovals += challenge.id
        }
        return receipt
    }

    override suspend fun submitSecret(prompt: SecretPromptView, value: String) {
        requireClient().submitSecret(prompt, value)
    }

    override suspend fun share(session: String, attachment: ShareAttachment): ShareReceipt {
        if (_connection.value !is ConnectionState.Connected) {
            throw ZeroError(ZeroError.NOT_CONNECTED, appContext.getString(R.string.share_needs_connection))
        }
        return requireClient().share(session, attachment)
    }

    override suspend fun flushQueue(): FlushReport {
        val current = client ?: return FlushReport(emptyList(), emptyList(), emptyList())
        return current.flushOfflineQueue()
    }

    fun flushQueueIfConnected() {
        scope.launch { flushQueue() }
    }

    private fun queueLocally(session: String, text: String, mode: DeliveryMode): SubmitOutcome {
        val kind = if (mode == DeliveryMode.Steer) OfflineKind.Steer else OfflineKind.Prompt
        return when (val result = offlineQueue.enqueue(session, text, kind)) {
            is EnqueueResult.Enqueued -> SubmitOutcome.QueuedLocally(result.input.id)
            is EnqueueResult.Duplicate -> SubmitOutcome.QueuedLocally(result.id)
            is EnqueueResult.Full -> throw ZeroError(result.code, result.message)
        }
    }

    private fun requirePaired() {
        if (pairingStore.paired() == null) {
            throw ZeroError(ZeroError.NOT_PAIRED, appContext.getString(R.string.error_not_paired))
        }
    }

    private fun requireClient(): MeshClient {
        requirePaired()
        return client ?: throw ZeroError(
            ZeroError.NOT_CONNECTED,
            appContext.getString(R.string.error_not_connected),
        )
    }

    private fun handleEvent(event: MeshEvent) {
        when (event) {
            is MeshEvent.TranscriptEntryEvent -> {
                _transcript.tryEmit(event)
            }
            is MeshEvent.ApprovalRequested -> {
                val challenge = event.challenge
                if (!handledApprovals.contains(challenge.id)) {
                    _approvals.update { existing ->
                        if (existing.any { it.id == challenge.id }) existing else existing + challenge
                    }
                    notifier.approvalRequested()
                }
            }
            is MeshEvent.SecretPrompted -> {
                _secrets.update { existing ->
                    if (existing.any { it.handle == event.prompt.handle }) existing else existing + event.prompt
                }
                notifier.secretRequested()
            }
            is MeshEvent.SnapshotRequired -> {
                _snapshots.tryEmit(event)
            }
            is MeshEvent.NotificationRaised -> Unit
            is MeshEvent.TransportError -> Unit
        }
    }
}
