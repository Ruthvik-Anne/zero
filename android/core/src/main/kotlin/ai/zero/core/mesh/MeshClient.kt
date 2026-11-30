package ai.zero.core.mesh

import ai.zero.core.model.ApprovalChallenge
import ai.zero.core.model.ApprovalDecision
import ai.zero.core.model.ApprovalReceipt
import ai.zero.core.model.ConnectionState
import ai.zero.core.model.DeliveryAck
import ai.zero.core.model.DeliveryMode
import ai.zero.core.model.FileDiff
import ai.zero.core.model.MeshEvent
import ai.zero.core.model.MobileApproval
import ai.zero.core.model.PromptRequest
import ai.zero.core.model.QueuedItemView
import ai.zero.core.model.ResumeCursor
import ai.zero.core.model.SecretPromptView
import ai.zero.core.model.SessionSummary
import ai.zero.core.model.SharePayload
import ai.zero.core.model.ShareReceipt
import ai.zero.core.model.SubmitOutcome
import ai.zero.core.model.TranscriptEntry
import ai.zero.core.model.TranscriptPage
import ai.zero.core.model.ZeroError
import ai.zero.core.model.ZeroJson
import ai.zero.core.pairing.MeshEndpoint
import ai.zero.core.pairing.MeshJoinPayload
import ai.zero.core.share.ShareAttachment
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.encodeToJsonElement
import kotlinx.serialization.json.put
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetSocketAddress
import java.net.SocketException
import java.net.SocketTimeoutException
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.security.SecureRandom
import java.util.Base64
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

data class MeshConfig(
    val endpoints: List<MeshEndpoint>,
    val joinToken: String,
    /** Pin the peer device id from the QR; null accepts a first-contact peer. */
    val peerDeviceId: String? = null,
    val fragmentBytes: Int = MeshWire.DEFAULT_FRAGMENT_BYTES,
    val handshakeTimeoutMs: Long = 8_000,
    val rpcTimeoutMs: Long = 20_000,
    val ackTimeoutMs: Long = 250,
    val maxRetransmits: Int = 5,
    val keepaliveEveryMs: Long = 5_000,
    val idleTimeoutMs: Long = 30_000,
) {
    init {
        require(endpoints.isNotEmpty()) { "at least one LAN endpoint is required" }
        require(joinToken.isNotBlank()) { "a join token is required" }
        require(fragmentBytes in 1..MeshWire.MAX_FRAGMENT_BYTES)
        require(handshakeTimeoutMs > 0 && rpcTimeoutMs > 0 && ackTimeoutMs > 0)
        require(maxRetransmits in 0..16)
        require(keepaliveEveryMs > 0 && idleTimeoutMs > keepaliveEveryMs)
    }
}

private sealed interface HandshakeOutcome {
    data class Welcome(val peerId: String, val sessionEpoch: Long) : HandshakeOutcome
    data class Denied(val reason: String) : HandshakeOutcome
}

private class PendingApprovalException(val reason: String) : Exception(reason)
private class HardDeniedException(val code: String, message: String) : Exception(message)
private class MeshClosedException(message: String) : Exception(message)

/**
 * The phone side of the Zero mesh session client.
 *
 * Transport is a UDP datagram carrier (`java.net.DatagramSocket`), not HTTP and
 * not WebSocket. The frame, fragment, ack/retransmit and keepalive rules are
 * the shared `zero-mesh::transport` rules; the JSON RPC envelope and the
 * `hello`/`welcome` control handshake match the Rust `zero-meshd` wire format
 * (the source of truth, documented in `docs/android.md` and `docs/mesh.md`).
 *
 * The handshake hello is `{"type":"hello",...}` with the join token as
 * `{"id","secret_b64"}` when the configured token is a `zero-join:v1:` payload,
 * the host answers `{"type":"welcome",...}` or `{"type":"denied",...}`, and a
 * denied reason naming "pending owner approval" is the host telling this
 * device to wait for the owner (the state machine retries every 3 s).
 * Response decoding accepts both the app-shaped acks and the model-free file
 * handler shapes `zero-meshd` serves, so the same client works against the
 * real daemon and the loopback test peer.
 */
class MeshClient(
    private val config: MeshConfig,
    private val identity: MeshIdentity,
    private val offlineQueue: OfflineQueue,
    private val scope: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.IO),
    private val backoff: Backoff = Backoff(),
    private val socketFactory: () -> DatagramSocket = { DatagramSocket() },
    private val nowMs: () -> Long = { System.currentTimeMillis() },
) {
    private val _state = MutableStateFlow<ConnectionState>(ConnectionState.Idle)
    val state: StateFlow<ConnectionState> = _state.asStateFlow()

    private val _events = MutableSharedFlow<MeshEvent>(extraBufferCapacity = 64)
    val events: SharedFlow<MeshEvent> = _events.asSharedFlow()

    private val running = AtomicBoolean(false)
    private var connectionJob: Job? = null
    private val pending = ConcurrentHashMap<String, PendingCall>()
    private val ackChannels = ConcurrentHashMap<Long, Channel<Int>>()
    private val cursors = ConcurrentHashMap<String, ResumeCursor>()
    private val seenEvents = LruSet(1024)
    private val nextStream = AtomicLong(1_000L + SecureRandom().nextInt(1_000))
    private val random = SecureRandom()

    @Volatile private var socket: DatagramSocket? = null
    @Volatile private var peer: InetSocketAddress? = null
    @Volatile private var sessionEpoch: Long = 0
    private var reconnectAttempt = 0
    private var endpointIndex = 0

    private data class PendingCall(
        val streamId: Long,
        val deferred: CompletableDeferred<JsonElement>,
    )

    fun connect() {
        if (!running.compareAndSet(false, true)) return
        connectionJob = scope.launch { connectionLoop() }
    }

    fun close() {
        running.set(false)
        connectionJob?.cancel()
        connectionJob = null
        try {
            socket?.let { sock -> peer?.let { sendBestEffort(sock, it, closeFrame()) } }
        } catch (_: Exception) {
        }
        socket?.close()
        socket = null
        peer = null
        failPending("zero.fnd.offline", "the mesh connection was closed")
        _state.value = ConnectionState.Disconnected("closed by the phone")
    }

    /** Suspend until the handshake reaches [Connected] or the timeout expires. */
    suspend fun awaitConnected(timeoutMs: Long): Boolean = withTimeoutOrNull(timeoutMs) {
        while (currentCoroutineContext().isActive) {
            if (_state.value is ConnectionState.Connected) return@withTimeoutOrNull true
            delay(25)
        }
        false
    } ?: false

    fun cursorFor(session: String): ResumeCursor? = cursors[session]

    // ---------------------------------------------------------------- RPC

    suspend fun listSessions(): List<SessionSummary> {
        val result = rpc("sessions.list")
        val array = when (result) {
            is JsonArray -> result
            is JsonObject -> result["sessions"] as? JsonArray ?: JsonArray(emptyList())
            else -> JsonArray(emptyList())
        }
        return array.mapNotNull(::decodeSessionSummary)
    }

    /**
     * An app-shaped entry (`id`,`name`,`state`) decodes directly; a
     * `zero-meshd` file entry (`name`,`bytes`,`modified_ms`) maps onto the
     * summary with the file name as the id.
     */
    private fun decodeSessionSummary(entry: JsonElement): SessionSummary? {
        val obj = entry as? JsonObject ?: return null
        if (obj.string("id") != null) {
            try {
                return ZeroJson.decodeFromJsonElement(SessionSummary.serializer(), obj)
            } catch (_: Exception) {
                return null
            }
        }
        val name = obj.prim("name") ?: return null
        return SessionSummary(
            id = name,
            name = name,
            state = "file",
            updatedMs = obj.prim("modified_ms")?.toLongOrNull() ?: 0,
            unread = 0,
        )
    }

    suspend fun transcript(
        session: String,
        cursor: String? = null,
        limit: Int = 100,
    ): TranscriptPage {
        require(limit in 1..200) { "limit must be 1..200" }
        val saved = cursors[session]
        // `name` is the `zero-meshd` file-handler key; `session` is the app's
        // name for the same argument. Both ride the wire so one request serves
        // the real daemon and the loopback test peer.
        val result = rpc(
            "transcript",
            buildJsonObject {
                put("session", session)
                put("name", session)
                put("limit", limit)
                cursor?.let { put("cursor", it) }
                saved?.generation?.let { put("generation", it) }
                saved?.sequence?.let { put("sequence", it) }
            },
        )
        val page = decodeTranscriptPage(result)
        if (page.generation != null && page.sequence != null) {
            cursors[session] = ResumeCursor(page.generation, page.sequence)
        }
        return page
    }

    /**
     * An app-shaped page decodes directly. A `zero-meshd` file-handler page
     * (`{"name","count","lines":[…]}`) maps each line onto an entry: a JSON
     * line with `text` keeps its `seq`/`role`, and a bare string line becomes
     * plain user text.
     */
    private fun decodeTranscriptPage(result: JsonElement): TranscriptPage {
        val obj = result as? JsonObject
        val lines = obj?.get("lines") as? JsonArray
        if (obj == null || lines == null) {
            return ZeroJson.decodeFromJsonElement(TranscriptPage.serializer(), result)
        }
        val entries = lines.mapIndexedNotNull { index, line ->
            when (line) {
                is JsonObject -> {
                    val text = line.string("text") ?: return@mapIndexedNotNull null
                    val seq = line.prim("seq")
                    TranscriptEntry(
                        cursor = seq ?: "line-$index",
                        id = if (seq != null) "seq-$seq" else "line-$index",
                        role = line.string("role") ?: "user",
                        text = text,
                        atMs = line.prim("received_ms")?.toLongOrNull() ?: 0,
                    )
                }
                is JsonPrimitive -> TranscriptEntry(
                    cursor = "line-$index",
                    id = "line-$index",
                    role = "user",
                    text = line.content,
                    atMs = 0,
                )
                else -> null
            }
        }
        return TranscriptPage(entries = entries)
    }

    suspend fun queued(session: String): List<QueuedItemView> {
        val result = rpc(
            "queue",
            buildJsonObject { put("session", session) },
        )
        val array = when (result) {
            is JsonArray -> result
            is JsonObject -> result["items"] as? JsonArray ?: JsonArray(emptyList())
            else -> JsonArray(emptyList())
        }
        return ZeroJson.decodeFromJsonElement(ListSerializer(QueuedItemView.serializer()), array)
    }

    suspend fun diffs(session: String): List<FileDiff> {
        val result = rpc("diff", buildJsonObject { put("session", session) })
        val array = when (result) {
            is JsonArray -> result
            is JsonObject -> result["files"] as? JsonArray ?: JsonArray(emptyList())
            else -> JsonArray(emptyList())
        }
        return ZeroJson.decodeFromJsonElement(ListSerializer(FileDiff.serializer()), array)
    }

    suspend fun prompt(
        session: String,
        text: String,
        mode: DeliveryMode = DeliveryMode.Queue,
    ): DeliveryAck {
        if (text.isBlank()) throw ZeroError(ZeroError.INVALID_INPUT, "a prompt needs text")
        if (text.toByteArray().size > 16 * 1024) {
            throw ZeroError(ZeroError.LIMIT_EXCEEDED, "prompt text exceeds 16 KiB")
        }
        val request = PromptRequest(session, text, mode)
        val result = rpc(
            "prompt",
            ZeroJson.encodeToJsonElement(PromptRequest.serializer(), request) as JsonObject,
        )
        return decodeDeliveryAck(result, session, text, mode)
    }

    /**
     * An app-shaped ack (`session_id`,`delivery`,`queued`,`text_chars`) decodes
     * directly; the `zero-meshd` file handler answers `{"queued":true,"seq":n}`,
     * which maps onto the same ack with the request's own session/mode/length.
     */
    private fun decodeDeliveryAck(
        result: JsonElement,
        session: String,
        text: String,
        mode: DeliveryMode,
    ): DeliveryAck {
        if (result is JsonObject && result.string("session_id") != null) {
            try {
                return ZeroJson.decodeFromJsonElement(DeliveryAck.serializer(), result)
            } catch (_: Exception) {
                // fall through to the file-handler shape
            }
        }
        val obj = result as? JsonObject
            ?: throw ZeroError(ZeroError.PROTOCOL, "the prompt ack is unusable")
        return DeliveryAck(
            sessionId = session,
            delivery = mode,
            queued = obj.prim("queued") == "true",
            textChars = obj.prim("text_chars")?.toIntOrNull() ?: text.length,
        )
    }

    suspend fun steer(session: String, text: String): DeliveryAck =
        prompt(session, text, DeliveryMode.Steer)

    /**
     * Ask the host to run one gated turn (T-PUB-23): the daemon mints a
     * digest-bound challenge and runs nothing until [respondApproval] carries
     * a matching decision for the same digest and nonce from [deviceId].
     * Returns the host-issued challenge; the digest and nonce are copied from
     * it, never from user input.
     */
    suspend fun promptGated(session: String, text: String, deviceId: String): ApprovalChallenge {
        if (text.isBlank()) throw ZeroError(ZeroError.INVALID_INPUT, "a prompt needs text")
        if (text.toByteArray().size > 16 * 1024) {
            throw ZeroError(ZeroError.LIMIT_EXCEEDED, "prompt text exceeds 16 KiB")
        }
        val result = rpc(
            "prompt",
            buildJsonObject {
                put("session", session)
                put("name", session)
                put("text", text)
                put("delivery", "run")
                put("gate", buildJsonObject { put("device", deviceId) })
            },
        )
        val challenge = (result as? JsonObject)?.get("challenge") as? JsonObject
            ?: throw ZeroError(ZeroError.PROTOCOL, "the gated prompt returned no challenge")
        return ZeroJson.decodeFromJsonElement(ApprovalChallenge.serializer(), challenge)
    }

    suspend fun cancel(session: String) {
        rpc("cancel", buildJsonObject { put("session", session) })
    }

    /**
     * Send now if connected, otherwise park the input in the durable queue. The
     * id is stable and is the host-side dedupe key.
     */
    suspend fun submitPrompt(
        session: String,
        text: String,
        mode: DeliveryMode = DeliveryMode.Queue,
    ): SubmitOutcome {
        if (_state.value !is ConnectionState.Connected) {
            return queueInput(session, text, mode)
        }
        return try {
            SubmitOutcome.Sent(prompt(session, text, mode))
        } catch (e: ZeroError) {
            if (e.code == ZeroError.NOT_CONNECTED || e.code == ZeroError.OFFLINE || e.code == ZeroError.TIMEOUT) {
                queueInput(session, text, mode)
            } else {
                throw e
            }
        }
    }

    suspend fun submitCancel(session: String): SubmitOutcome {
        if (_state.value !is ConnectionState.Connected) {
            val result = offlineQueue.enqueue(session, "", OfflineKind.Cancel)
            return when (result) {
                is EnqueueResult.Enqueued -> SubmitOutcome.QueuedLocally(result.input.id)
                is EnqueueResult.Duplicate -> SubmitOutcome.QueuedLocally(result.id)
                is EnqueueResult.Full -> throw ZeroError(result.code, result.message)
            }
        }
        return try {
            cancel(session)
            SubmitOutcome.Sent(DeliveryAck(session, DeliveryMode.Queue, queued = true, textChars = 0))
        } catch (e: ZeroError) {
            if (e.code == ZeroError.NOT_CONNECTED || e.code == ZeroError.OFFLINE || e.code == ZeroError.TIMEOUT) {
                val result = offlineQueue.enqueue(session, "", OfflineKind.Cancel)
                when (result) {
                    is EnqueueResult.Enqueued -> SubmitOutcome.QueuedLocally(result.input.id)
                    is EnqueueResult.Duplicate -> SubmitOutcome.QueuedLocally(result.id)
                    is EnqueueResult.Full -> throw ZeroError(result.code, result.message)
                }
            } else {
                throw e
            }
        }
    }

    private fun queueInput(session: String, text: String, mode: DeliveryMode): SubmitOutcome {
        val kind = if (mode == DeliveryMode.Steer) OfflineKind.Steer else OfflineKind.Prompt
        return when (val result = offlineQueue.enqueue(session, text, kind)) {
            is EnqueueResult.Enqueued -> SubmitOutcome.QueuedLocally(result.input.id)
            is EnqueueResult.Duplicate -> SubmitOutcome.QueuedLocally(result.id)
            is EnqueueResult.Full -> throw ZeroError(result.code, result.message)
        }
    }

    suspend fun respondApproval(approval: MobileApproval): ApprovalReceipt {
        val params = ZeroJson.encodeToJsonElement(MobileApproval.serializer(), approval) as JsonObject
        val result = rpc("approval.respond", params)
        return ZeroJson.decodeFromJsonElement(ApprovalReceipt.serializer(), result)
    }

    /**
     * Submit a secret value. The value is never stored in a field, logged, or
     * placed in a notification; it is base64'd into one mesh stream and then
     * dropped.
     */
    suspend fun submitSecret(prompt: SecretPromptView, value: String): Unit {
        if (value.isBlank()) throw ZeroError(ZeroError.INVALID_INPUT, "the secret is empty")
        if (value.length > 8192) throw ZeroError(ZeroError.LIMIT_EXCEEDED, "the secret is too long")
        val params = buildJsonObject {
            put("tag", prompt.tag)
            put("handle", prompt.handle)
            put("value", value)
        }
        rpc("secret.submit", params)
    }

    suspend fun share(session: String, attachment: ShareAttachment): ShareReceipt {
        val payload: SharePayload = attachment.toPayload()
        val params = ZeroJson.encodeToJsonElement(SharePayload.serializer(), payload) as JsonObject
        val withSession = buildJsonObject {
            params.forEach { (key, value) -> put(key, value) }
            put("session", session)
            payload.name?.let { put("name", it) }
            // `zero-meshd`'s file handler writes `{"name","content"}`: a text
            // share's bytes travel decoded as UTF-8 content. Binary shares have
            // no daemon-side provider yet and are refused by the host.
            decodeUtf8(payload.bytesB64)?.let { put("content", it) }
        }
        val result = rpc("share", withSession)
        return decodeShareReceipt(result, session)
    }

    /** Strict UTF-8 decode, or null when the bytes are not UTF-8 text. */
    private fun decodeUtf8(bytesB64: String?): String? {
        if (bytesB64 == null) return null
        val bytes = try {
            Base64.getDecoder().decode(bytesB64)
        } catch (_: IllegalArgumentException) {
            return null
        }
        return try {
            val decoder = Charsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
            decoder.decode(ByteBuffer.wrap(bytes)).toString()
        } catch (_: CharacterCodingException) {
            null
        }
    }

    /**
     * An app-shaped receipt decodes directly. The `zero-meshd` file handler
     * answers `{"path":"…/.zero/inbox/<name>","bytes":n}`; the written artifact
     * path is surfaced as `attachmentId` with `received = true`, which is the
     * host's echo that the share landed.
     */
    private fun decodeShareReceipt(result: JsonElement, session: String): ShareReceipt {
        if (result is JsonObject && result.string("attachment_id") != null) {
            try {
                return ZeroJson.decodeFromJsonElement(ShareReceipt.serializer(), result)
            } catch (_: Exception) {
                // fall through to the file-handler shape
            }
        }
        val obj = result as? JsonObject
            ?: throw ZeroError(ZeroError.PROTOCOL, "the share receipt is unusable")
        val path = obj.prim("path")
            ?: throw ZeroError(ZeroError.PROTOCOL, "the share receipt carries no artifact path")
        return ShareReceipt(
            session = session,
            attachmentId = path,
            route = "direct",
            deliveredMs = nowMs(),
            received = true,
            bytes = obj.prim("bytes")?.toLongOrNull() ?: 0,
        )
    }

    suspend fun flushOfflineQueue(): FlushReport {
        if (_state.value !is ConnectionState.Connected) {
            return FlushReport(emptyList(), emptyList(), listOf(FlushFailure("", ZeroError.NOT_CONNECTED, "not connected")))
        }
        val delivered = ArrayList<String>()
        while (true) {
            val head = offlineQueue.pending().firstOrNull() ?: break
            try {
                when (head.kind) {
                    OfflineKind.Prompt -> prompt(head.session, head.text, DeliveryMode.Queue)
                    OfflineKind.Steer -> steer(head.session, head.text)
                    OfflineKind.Cancel -> cancel(head.session)
                }
            } catch (e: ZeroError) {
                return FlushReport(delivered, emptyList(), listOf(FlushFailure(head.id, e.code, e.message)))
            }
            offlineQueue.acknowledge(head.id)
            delivered += head.id
        }
        return FlushReport(delivered, emptyList(), emptyList())
    }

    // ------------------------------------------------------------- transport

    private suspend fun connectionLoop() {
        var attempt = 0
        while (currentCoroutineContext().isActive) {
            val endpoint = config.endpoints[endpointIndex % config.endpoints.size]
            _state.value = ConnectionState.Connecting(endpoint.toString(), attempt)
            val sock = try {
                socketFactory().also { it.soTimeout = 250 }
            } catch (e: Exception) {
                _state.value = ConnectionState.Failed(ZeroError.OFFLINE, e.message ?: "cannot open a UDP socket")
                running.set(false)
                return
            }
            val address = InetSocketAddress(endpoint.host, endpoint.port)
            socket = sock
            peer = address
            var failureReason = "the peer closed the connection"
            var pendingApproval: String? = null
            try {
                _state.value = ConnectionState.Handshaking(endpoint.toString(), attempt)
                val outcome = handshake(sock, address)
                when (outcome) {
                    is HandshakeOutcome.Denied -> {
                        if (isPendingApproval(outcome.reason)) {
                            pendingApproval = outcome.reason
                            throw PendingApprovalException(outcome.reason)
                        }
                        throw HardDeniedException(ZeroError.DENIED_BY_PEER, outcome.reason)
                    }
                    is HandshakeOutcome.Welcome -> {
                        val previousEpoch = sessionEpoch
                        if (previousEpoch != 0L && previousEpoch != outcome.sessionEpoch) {
                            cursors.clear()
                            _events.tryEmit(MeshEvent.SnapshotRequired(null, outcome.sessionEpoch))
                        }
                        sessionEpoch = outcome.sessionEpoch
                        _state.value = ConnectionState.Connected(
                            endpoint = endpoint.toString(),
                            peerId = outcome.peerId,
                            sessionEpoch = outcome.sessionEpoch,
                        )
                        reconnectAttempt = 0
                        attempt = 0
                        scope.launch { flushOfflineQueue() }
                        receiveLoop(sock, address)
                    }
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: PendingApprovalException) {
                failureReason = "waiting for the owner to approve this device"
            } catch (e: HardDeniedException) {
                _state.value = ConnectionState.Failed(e.code, e.message ?: "the peer denied this device")
                running.set(false)
                return
            } catch (e: MeshClosedException) {
                failureReason = e.message ?: "the peer closed the stream"
            } catch (e: ZeroError) {
                failureReason = "${e.code}: ${e.message}"
                _events.tryEmit(MeshEvent.TransportError(e.code, e.message))
            } catch (e: SocketException) {
                failureReason = e.message ?: "UDP socket failed"
            } catch (e: Exception) {
                failureReason = e.message ?: "mesh transport failed"
            } finally {
                try {
                    if (pendingApproval == null) sendBestEffort(sock, address, closeFrame())
                } catch (_: Exception) {
                }
                try {
                    sock.close()
                } catch (_: Exception) {
                }
                socket = null
                peer = null
                failPending(ZeroError.OFFLINE, failureReason)
            }
            if (!currentCoroutineContext().isActive) break
            if (pendingApproval != null) {
                _state.value = ConnectionState.WaitingForApproval(endpoint.toString(), pendingApproval)
                delay(3_000)
                continue
            }
            endpointIndex++
            reconnectAttempt++
            attempt = reconnectAttempt
            val delayMs = backoff.delayFor(attempt)
            _state.value = ConnectionState.Reconnecting(attempt, delayMs, failureReason)
            delay(delayMs)
        }
    }

    /**
     * Send the Rust-shaped hello and wait for the welcome/denied answer.
     *
     * The join token travels as `{"id","secret_b64"}` when it parses as a
     * `zero-join:v1:` payload (what a `zero-meshd` QR hands the phone); a
     * non-payload token is omitted and the host answers a typed denial. The
     * nonce is hex and the host echoes it, so an answer that echoes some other
     * hello is ignored.
     */
    private suspend fun handshake(sock: DatagramSocket, address: InetSocketAddress): HandshakeOutcome {
        val nonceBytes = ByteArray(16).also { random.nextBytes(it) }
        val nonce = nonceBytes.joinToString("") { "%02x".format(it) }
        // T-PUB-27: offer an ephemeral so the whole session is sealed; the
        // welcome answers with the host's ephemeral.
        val eph = MeshSessionSecrets.generate(random)
        val hello = buildJsonObject {
            put("type", "hello")
            put("device_id", identity.deviceId)
            put("device_pubkey", identity.publicKeyB64)
            MeshJoinPayload.parse(config.joinToken)?.let { join ->
                put("join_token", buildJsonObject {
                    put("id", join.id)
                    put("secret_b64", join.secretB64)
                })
            }
            put("nonce", nonce)
            put("protocol", 1)
            put("eph_pub_b64", eph.publicKeyB64)
        }.toString().toByteArray()
        val deadline = nowMs() + config.handshakeTimeoutMs
        var nextSend = 0L
        val buffer = ByteArray(2048)
        while (nowMs() < deadline) {
            if (nowMs() >= nextSend) {
                sendFrame(sock, address, MeshFrame(FrameKind.Control, 0, 0, 0, hello))
                nextSend = nowMs() + 1_500
            }
            val packet = DatagramPacket(buffer, buffer.size)
            try {
                sock.receive(packet)
            } catch (_: SocketTimeoutException) {
                continue
            }
            val frame = MeshFrameCodec.decode(packet.data.copyOf(packet.length)) ?: continue
            if (frame.kind != FrameKind.Control) continue
            val obj = try {
                ZeroJson.parseToJsonElement(frame.payload.toString(Charsets.UTF_8)) as? JsonObject
            } catch (_: Exception) {
                null
            } ?: continue
            when (obj.string("type")) {
                "welcome" -> {
                    val echoed = obj.string("nonce")
                    if (echoed != null && echoed != nonce) continue
                    obj.prim("protocol")?.let { if (it != "1") continue }
                    val peerId = obj.string("peer_id") ?: throw ZeroError(ZeroError.PROTOCOL, "welcome has no peer_id")
                    if (config.peerDeviceId != null && config.peerDeviceId != peerId) {
                        throw HardDeniedException(
                            ZeroError.PEER_MISMATCH,
                            "the peer id does not match the paired device",
                        )
                    }
                    val serverEph = obj.string("eph_pub_b64")
                    if (serverEph != null) {
                        // Derive the same keys the host did, from the answered
                        // ephemerals and both device ids, and seal every data
                        // frame from here on.
                        session = MeshSessionCrypto.derive(
                            eph,
                            serverEph,
                            identity.deviceId,
                            obj.string("device_id") ?: peerId,
                        )
                    } else {
                        session = null
                    }
                    val epoch = obj.prim("session_epoch")?.toLongOrNull() ?: 0L
                    return HandshakeOutcome.Welcome(peerId, epoch)
                }
                "denied" -> {
                    val reason = obj.string("reason") ?: "denied"
                    return HandshakeOutcome.Denied(reason)
                }
            }
        }
        throw ZeroError(ZeroError.TIMEOUT, "the mesh peer did not answer the welcome handshake")
    }

    /**
     * A denial that means "waiting for the owner": the legacy short codes the
     * test peer uses, and the Rust host's sentence "device `…` is pending
     * owner approval on the host".
     */
    private fun isPendingApproval(reason: String): Boolean =
        reason == "pending" ||
            reason == "pending_approval" ||
            reason.contains("pending owner approval")

    private suspend fun receiveLoop(sock: DatagramSocket, address: InetSocketAddress) {
        val buffer = ByteArray(2048)
        var lastInbound = nowMs()
        var lastKeepalive = nowMs()
        while (currentCoroutineContext().isActive) {
            val packet = DatagramPacket(buffer, buffer.size)
            try {
                sock.receive(packet)
            } catch (_: SocketTimeoutException) {
                val now = nowMs()
                if (now - lastInbound > config.idleTimeoutMs) {
                    throw MeshClosedException("the mesh peer went idle")
                }
                if (now - lastKeepalive >= config.keepaliveEveryMs) {
                    sendFrame(sock, address, keepaliveFrame())
                    lastKeepalive = now
                }
                continue
            }
            lastInbound = nowMs()
            val wire = MeshFrameCodec.decode(packet.data.copyOf(packet.length)) ?: continue
            // T-PUB-27: a secret frame is opened before anything else touches
            // it. A failed tag or a replayed nonce is a dropped datagram (the
            // B-16 fix makes both typed); the host retransmits and the loss
            // stays transparent.
            val frame = if (wire.kind == FrameKind.Secret) {
                val currentSession = session ?: continue
                val opened = MeshSessionFrames.open(currentSession, MeshSessionRole.Server, wire)
                if (opened == null) {
                    droppedEncrypted.incrementAndGet()
                    continue
                }
                opened
            } else {
                wire
            }
            when (frame.kind) {
                FrameKind.Ack -> {
                    dbg("client ack stream=${frame.streamId} index=${frame.fragmentIndex}")
                    ackChannels[frame.streamId]?.trySend(frame.fragmentIndex)
                }
                FrameKind.Data -> {
                    sendFrame(
                        sock,
                        address,
                        MeshFrame(FrameKind.Ack, frame.streamId, frame.fragmentIndex, frame.totalFragments, ByteArray(0)),
                    )
                    val assembled = reassembler.offer(frame) ?: continue
                    dbg("client assembled stream=${assembled.streamId} bytes=${assembled.payload.size}")
                    handleMessage(assembled.streamId, assembled.payload)
                }
                FrameKind.Keepalive -> Unit
                FrameKind.Close -> throw MeshClosedException("the peer closed the stream")
                FrameKind.Control -> Unit
                // Unreachable in practice: secret frames were opened above.
                // A secret frame with no session is not ours to read.
                FrameKind.Secret -> continue
            }
        }
    }

    private suspend fun sendFrame(sock: DatagramSocket, address: InetSocketAddress, frame: MeshFrame) {
        val sealed = session?.let { MeshSessionFrames.seal(it, MeshSessionRole.Client, frame) }
        if (sealed != null) {
            // The sealed payload grows by a nonce and a tag; the cap moves to
            // the wire maximum because the fragment plan was made for the
            // plaintext payload.
            val bytes = MeshFrameCodec.encode(sealed, MeshWire.MAX_FRAGMENT_BYTES)
                ?: throw ZeroError(ZeroError.LIMIT_EXCEEDED, "frame does not fit the configured fragment size")
            sock.send(DatagramPacket(bytes, bytes.size, address))
            return
        }
        val cap = if (frame.kind == FrameKind.Control) MeshWire.MAX_FRAGMENT_BYTES else config.fragmentBytes
        val bytes = MeshFrameCodec.encode(frame, cap)
            ?: throw ZeroError(ZeroError.LIMIT_EXCEEDED, "frame does not fit the configured fragment size")
        sock.send(DatagramPacket(bytes, bytes.size, address))
    }

    private fun sendBestEffort(sock: DatagramSocket, address: InetSocketAddress, frame: MeshFrame) {
        val sealed = session?.let { MeshSessionFrames.seal(it, MeshSessionRole.Client, frame) } ?: frame
        val bytes = MeshFrameCodec.encode(sealed) ?: return
        sock.send(DatagramPacket(bytes, bytes.size, address))
    }

    private fun keepaliveFrame() = MeshFrame(FrameKind.Keepalive, 0, 0, 0, ByteArray(0))
    private fun closeFrame() = MeshFrame(FrameKind.Close, 0, 0, 0, ByteArray(0))

    private val reassembler = FrameReassembler()

    /** Per-peer session encryption, set by the handshake when the host answers
     * an ephemeral (T-PUB-27). `null` means plaintext, e.g. a host that has not
     * migrated yet. */
    @Volatile
    private var session: MeshSessionCrypto? = null

    /** Secret frames dropped for a failed tag, a replay, or a missing session;
     * the honest counter for the encrypted link (mirrors the Rust carrier's
     * `decryption_failures`). Retransmission repairs the loss. */
    private val droppedEncrypted = java.util.concurrent.atomic.AtomicLong(0)

    /** Dropped encrypted frames so far; diagnostics for tests and logs. */
    fun droppedEncryptedFrames(): Long = droppedEncrypted.get()

    private suspend fun sendStream(streamId: Long, payload: ByteArray) {
        val sock = socket ?: throw ZeroError(ZeroError.NOT_CONNECTED, "the mesh socket is not open")
        val address = peer ?: throw ZeroError(ZeroError.NOT_CONNECTED, "the mesh peer is not known")
        val plan = Fragmenter.plan(streamId, payload, config.fragmentBytes)
        val acks = Channel<Int>(Channel.UNLIMITED)
        ackChannels[streamId] = acks
        try {
            plan.frames.forEach { sendFrame(sock, address, it) }
            val acked = BooleanArray(plan.frames.size)
            var remaining = plan.frames.size
            var rounds = 0
            while (remaining > 0) {
                val index = withTimeoutOrNull(config.ackTimeoutMs) { acks.receiveCatching().getOrNull() }
                if (index != null && index in acked.indices && !acked[index]) {
                    acked[index] = true
                    remaining--
                    continue
                }
                if (index != null && index in acked.indices && acked[index]) continue
                rounds++
                if (rounds > config.maxRetransmits) {
                    throw ZeroError(ZeroError.TIMEOUT, "fragment acknowledgement timed out")
                }
                for (i in acked.indices) {
                    if (!acked[i]) sendFrame(sock, address, plan.frames[i])
                }
            }
        } finally {
            ackChannels.remove(streamId)
        }
    }

    private suspend fun rpc(method: String, params: JsonObject = JsonObject(emptyMap())): JsonElement {
        if (_state.value !is ConnectionState.Connected) {
            throw ZeroError(ZeroError.NOT_CONNECTED, "the mesh is not connected")
        }
        val streamId = nextStream.getAndIncrement()
        val id = "rpc-${UUID.randomUUID()}"
        val deferred = CompletableDeferred<JsonElement>()
        pending[id] = PendingCall(streamId, deferred)
        try {
            dbg("rpc send id=$id stream=$streamId method=$method")
            sendStream(streamId, RpcCodec.request(id, method, params))
            dbg("rpc sent id=$id stream=$streamId")
            return withTimeout(config.rpcTimeoutMs) { deferred.await() }
        } catch (e: TimeoutCancellationException) {
            throw ZeroError(ZeroError.TIMEOUT, "the peer did not answer $method in time")
        } finally {
            pending.remove(id)
        }
    }

    private fun handleMessage(streamId: Long, payload: ByteArray) {
        dbg("client message stream=$streamId bytes=${payload.size}")
        val message = RpcCodec.parse(payload) ?: return
        when (message) {
            is RpcMessage.Result -> {
                val call = pending[message.id] ?: return
                if (call.streamId != streamId) return
                call.deferred.complete(message.result)
            }
            is RpcMessage.Failure -> {
                val call = pending[message.id] ?: return
                if (call.streamId != streamId) return
                call.deferred.completeExceptionally(ZeroError(message.code, message.message))
            }
            is RpcMessage.Event -> handleEvent(message)
            is RpcMessage.Request -> Unit
        }
    }

    private fun handleEvent(event: RpcMessage.Event) {
        val params = event.params
        when (event.event) {
            "transcript.entry" -> {
                val session = params.string("session") ?: return
                val entryElement = params["entry"] ?: return
                val entry = try {
                    ZeroJson.decodeFromJsonElement(TranscriptEntry.serializer(), entryElement)
                } catch (_: Exception) {
                    return
                }
                val generation = params.long("generation")
                val sequence = params.long("sequence")
                val key = "$session:${generation ?: 0}:${sequence ?: entry.cursor}"
                if (!seenEvents.add(key)) return
                if (generation != null && sequence != null) {
                    val previous = cursors[session]
                    if (previous == null || previous.generation != generation || sequence > previous.sequence) {
                        cursors[session] = ResumeCursor(generation, sequence)
                    }
                }
                _events.tryEmit(MeshEvent.TranscriptEntryEvent(session, entry, generation, sequence))
            }
            "approval.request" -> {
                val challenge = try {
                    ZeroJson.decodeFromJsonElement(ApprovalChallenge.serializer(), params)
                } catch (_: Exception) {
                    return
                }
                _events.tryEmit(MeshEvent.ApprovalRequested(challenge))
            }
            "secret.prompt" -> {
                val prompt = try {
                    ZeroJson.decodeFromJsonElement(SecretPromptView.serializer(), params)
                } catch (_: Exception) {
                    return
                }
                _events.tryEmit(MeshEvent.SecretPrompted(prompt))
            }
            "notification" -> {
                val title = params.string("title") ?: return
                val body = params.string("body").orEmpty()
                _events.tryEmit(MeshEvent.NotificationRaised(title, body, params.string("session")))
            }
            "snapshot.required" -> {
                val session = params.string("session")
                val generation = params.long("generation")
                if (session != null) cursors.remove(session)
                _events.tryEmit(MeshEvent.SnapshotRequired(session, generation))
            }
        }
    }

    private fun failPending(code: String, message: String) {
        pending.values.forEach { call ->
            call.deferred.completeExceptionally(ZeroError(code, message))
        }
        pending.clear()
        ackChannels.values.forEach { it.close() }
        ackChannels.clear()
    }

    private fun stop() {
        running.set(false)
        connectionJob?.cancel()
        connectionJob = null
        socket?.close()
        socket = null
        peer = null
        failPending(ZeroError.OFFLINE, "closed")
        _state.value = ConnectionState.Disconnected("closed")
    }

    fun shutdown() {
        stop()
        scope.cancel()
    }
}

/**
 * Opt-in transport tracing. Debug output never contains payload text, so a
 * prompt, approval, or secret value cannot reach a log file. Enable it with
 * `-Dzero.mesh.debug=true` for a loopback trace.
 */
internal fun dbg(message: String) {
    if (System.getProperty("zero.mesh.debug") != "true") return
    try {
        val dir = java.io.File(System.getProperty("java.io.tmpdir") ?: ".")
        java.io.File(dir, "zero-mesh-debug.log")
            .appendText("${System.currentTimeMillis()} $message\n")
    } catch (_: Exception) {
    }
}

private class LruSet(private val capacity: Int) {
    private val values = object : LinkedHashMap<String, Boolean>(16, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, Boolean>?): Boolean =
            size > capacity
    }

    @Synchronized
    fun add(value: String): Boolean {
        if (values.containsKey(value)) return false
        values[value] = true
        return true
    }
}
