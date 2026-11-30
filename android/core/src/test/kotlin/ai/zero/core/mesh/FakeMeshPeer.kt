package ai.zero.core.mesh

import ai.zero.core.model.ZeroError
import ai.zero.core.model.ZeroJson
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.SocketException
import java.net.SocketTimeoutException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger

class FakeRpcException(val code: String, message: String) : Exception(message)

/**
 * A loopback UDP peer implementing the phone-facing side of the shared mesh
 * protocol: welcome handshake, fragment ack/reassembly, JSON RPC responses,
 * optional one-shot fragment loss, and an optional close after a response.
 */
class FakeMeshPeer(
    private val port: Int = 0,
    private val peerId: String = "peer-test-1",
    private val sessionEpoch: Long = 7,
    private val denyReason: String? = null,
    private val dropFirstFragmentOnce: Boolean = false,
    private val closeAfterFirstResponse: Boolean = false,
    private val handler: (String, JsonObject) -> JsonElement,
) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val socket = DatagramSocket(port, InetAddress.getByName("127.0.0.1")).apply {
        soTimeout = 200
    }
    val boundPort: Int get() = socket.localPort
    val endpoint: String get() = "127.0.0.1:$boundPort"
    val requests = ConcurrentHashMap<String, Int>()
    val fragmentsReceived = AtomicInteger()
    val retransmitSeen = AtomicInteger()
    private val seenFragments = ConcurrentHashMap<String, Int>()
    private val dropped = ConcurrentHashMap<String, Boolean>()
    private val replies = ConcurrentHashMap<Long, Reassembly>()
    private var client: InetSocketAddress? = null
    private var job: Job? = null
    private val rpcIds = ConcurrentHashMap<String, Long>()

    private data class Reassembly(val total: Int, val parts: Array<ByteArray?>, var count: Int = 0)

    fun start() {
        job = scope.launch {
            val buffer = ByteArray(2048)
            while (isActive) {
                val packet = DatagramPacket(buffer, buffer.size)
                try {
                    socket.receive(packet)
                } catch (_: SocketTimeoutException) {
                    continue
                } catch (_: SocketException) {
                    break
                }
                val from = packet.socketAddress as InetSocketAddress
                client = from
                val frame = MeshFrameCodec.decode(packet.data.copyOf(packet.length)) ?: continue
                when (frame.kind) {
                    FrameKind.Control -> handleControl(frame, from)
                    FrameKind.Data -> handleData(frame, from)
                    FrameKind.Close -> Unit
                    else -> Unit
                }
            }
        }
    }

    fun stop() {
        try {
            socket.close()
        } catch (_: Exception) {
        }
        scope.cancel()
    }

    fun sendClose() {
        client?.let { send(MeshFrame(FrameKind.Close, 0, 0, 0, ByteArray(0)), it) }
    }

    private fun handleControl(frame: MeshFrame, from: InetSocketAddress) {
        val obj = try {
            ZeroJson.parseToJsonElement(frame.payload.toString(Charsets.UTF_8)).jsonObject
        } catch (_: Exception) {
            return
        }
        if (obj["type"]?.jsonPrimitive?.content != "hello") return
        val reply = if (denyReason != null) {
            buildJsonObject {
                put("type", "denied")
                put("code", "denied")
                put("reason", denyReason)
                obj["nonce"]?.let { put("nonce", it) }
            }
        } else {
            buildJsonObject {
                put("type", "welcome")
                put("device_id", peerId)
                put("peer_id", peerId)
                put("session_epoch", sessionEpoch)
                obj["nonce"]?.let { put("nonce", it) }
            }
        }
        send(MeshFrame(FrameKind.Control, 0, 0, 0, reply.toString().toByteArray()), from)
    }

    private fun handleData(frame: MeshFrame, from: InetSocketAddress) {
        val key = "${frame.streamId}:${frame.fragmentIndex}"
        if (dropFirstFragmentOnce && frame.fragmentIndex == 0 && dropped.putIfAbsent(key, true) == null && retransmitSeen.get() == 0) {
            retransmitSeen.incrementAndGet()
            return
        }
        val seen = seenFragments.merge(key, 1, Int::plus) ?: 1
        if (seen > 1) retransmitSeen.incrementAndGet()
        fragmentsReceived.incrementAndGet()
        dbg("peer data stream=${frame.streamId} index=${frame.fragmentIndex}/${frame.totalFragments} bytes=${frame.payload.size}")
        send(MeshFrame(FrameKind.Ack, frame.streamId, frame.fragmentIndex, frame.totalFragments, ByteArray(0)), from)
        val partial = replies.computeIfAbsent(frame.streamId) {
            Reassembly(frame.totalFragments, arrayOfNulls(frame.totalFragments))
        }
        if (partial.total != frame.totalFragments) return
        if (partial.parts[frame.fragmentIndex] == null) {
            partial.parts[frame.fragmentIndex] = frame.payload
            partial.count += 1
        }
        if (partial.count < partial.total) return
        replies.remove(frame.streamId)
        val payload = ByteArray(partial.parts.sumOf { it!!.size })
        var offset = 0
        partial.parts.forEach {
            it!!.copyInto(payload, offset)
            offset += it.size
        }
        val message = RpcCodec.parse(payload) ?: return
        if (message !is RpcMessage.Request) return
        dbg("peer request stream=${frame.streamId} id=${message.id} method=${message.method}")
        requests.merge(message.method, 1, Int::plus)
        rpcIds[message.id] = frame.streamId
        val response = try {
            RpcCodec.result(message.id, handler(message.method, message.params))
        } catch (e: FakeRpcException) {
            RpcCodec.error(message.id, e.code, e.message ?: "fake error")
        } catch (e: Exception) {
            RpcCodec.error(message.id, ZeroError.PROTOCOL, e.message ?: "fake error")
        }
        sendFragmented(frame.streamId, response, from)
        if (closeAfterFirstResponse && requests.size == 1) {
            sendClose()
        }
    }

    private fun sendFragmented(streamId: Long, payload: ByteArray, to: InetSocketAddress) {
        val plan = Fragmenter.plan(streamId, payload, 180)
        dbg("peer response stream=$streamId bytes=${payload.size} fragments=${plan.frames.size} to=$to")
        plan.frames.forEach { send(it, to) }
    }

    private fun send(frame: MeshFrame, to: InetSocketAddress) {
        val bytes = MeshFrameCodec.encode(frame) ?: return
        try {
            socket.send(DatagramPacket(bytes, bytes.size, to))
        } catch (_: Exception) {
        }
    }
}
