package ai.zero.core.mesh

import ai.zero.core.model.ConnectionState
import ai.zero.core.model.DeliveryMode
import ai.zero.core.model.SubmitOutcome
import ai.zero.core.model.ZeroError
import ai.zero.core.model.ZeroJson
import ai.zero.core.pairing.MeshEndpoint
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.put
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.DatagramSocket
import java.net.InetSocketAddress

class MeshClientTest {
    private val token = "b".repeat(64)
    private val identity = MeshIdentity.fromSeed(ByteArray(32) { (it + 1).toByte() })

    private fun config(
        peer: FakeMeshPeer,
        handshakeTimeoutMs: Long = 2_000,
    ) = MeshConfig(
        endpoints = listOf(MeshEndpoint("127.0.0.1", peer.boundPort)),
        joinToken = token,
        peerDeviceId = "peer-test-1",
        handshakeTimeoutMs = handshakeTimeoutMs,
        rpcTimeoutMs = 5_000,
        ackTimeoutMs = 120,
        maxRetransmits = 4,
        keepaliveEveryMs = 1_000,
        idleTimeoutMs = 5_000,
        fragmentBytes = 256,
    )

    @Test(timeout = 20_000)
    fun rpc_over_loopback_udp_reassembles_a_fragmented_response() = runBlocking {
        val peer = FakeMeshPeer { method, _ ->
            assertEquals("sessions.list", method)
            buildJsonObject {
                put("sessions", buildJsonArray {
                    repeat(5) { index ->
                        add(
                            buildJsonObject {
                                put("id", "session-$index")
                                put("name", "A deliberately long session name that forces the response over several fragments $index")
                                put("state", "idle")
                                put("updated_ms", 1_700_000_000_000L + index)
                                put("unread", 0)
                            },
                        )
                    }
                })
            }
        }
        peer.start()
        val client = MeshClient(config(peer), identity, OfflineQueue())
        try {
            client.connect()
            assertTrue("client did not reach connected", client.awaitConnected(5_000))
            val sessions = client.listSessions()
            assertEquals(5, sessions.size)
            assertEquals("session-4", sessions.last().id)
            assertEquals(1, peer.requests["sessions.list"])
        } finally {
            client.close()
            peer.stop()
        }
    }

    @Test(timeout = 20_000)
    fun a_prompt_rpc_carries_text_and_mode_and_decodes_the_ack() = runBlocking {
        val peer = FakeMeshPeer { method, params ->
            assertEquals("prompt", method)
            assertEquals("s-1", params.string("session"))
            assertEquals("run the tests", params.string("text"))
            assertEquals("steer", params["mode"]?.let { (it as kotlinx.serialization.json.JsonPrimitive).content })
            buildJsonObject {
                put("session_id", "s-1")
                put("delivery", "steer")
                put("queued", false)
                put("text_chars", 13)
            }
        }
        peer.start()
        val client = MeshClient(config(peer), identity, OfflineQueue())
        try {
            client.connect()
            assertTrue(client.awaitConnected(5_000))
            val ack = client.prompt("s-1", "run the tests", DeliveryMode.Steer)
            assertEquals("s-1", ack.sessionId)
            assertEquals(false, ack.queued)
            assertEquals(13, ack.textChars)
        } finally {
            client.close()
            peer.stop()
        }
    }

    @Test(timeout = 20_000)
    fun an_offline_prompt_is_queued_and_flushed_once_after_the_handshake() = runBlocking {
        val peer = FakeMeshPeer { method, params ->
            assertEquals("prompt", method)
            buildJsonObject {
                put("session_id", params.string("session") ?: "")
                put("delivery", "queue")
                put("queued", true)
                put("text_chars", 5)
            }
        }
        peer.start()
        val queue = OfflineQueue()
        val client = MeshClient(config(peer), identity, queue)
        try {
            val outcome = client.submitPrompt("s-offline", "hello", DeliveryMode.Queue)
            assertTrue(outcome is SubmitOutcome.QueuedLocally)
            assertEquals(1, queue.pending().size)

            client.connect()
            assertTrue(client.awaitConnected(5_000))
            withTimeout(5_000) {
                while (queue.pending().isNotEmpty()) delay(25)
            }
            assertEquals(1, peer.requests["prompt"])
            assertTrue(queue.wasDelivered((outcome as SubmitOutcome.QueuedLocally).id))
        } finally {
            client.close()
            peer.stop()
        }
    }

    @Test(timeout = 20_000)
    fun a_denied_handshake_reports_a_stable_error_and_never_pretends_connected() = runBlocking {
        val peer = FakeMeshPeer(denyReason = "bad_token") { _, _ -> buildJsonObject { } }
        peer.start()
        val client = MeshClient(config(peer), identity, OfflineQueue())
        try {
            client.connect()
            val state = withTimeout(5_000) {
                client.state.first { it is ConnectionState.Failed }
            } as ConnectionState.Failed
            assertEquals(ZeroError.DENIED_BY_PEER, state.code)
            assertTrue(client.state.value !is ConnectionState.Connected)
        } finally {
            client.close()
            peer.stop()
        }
    }

    @Test(timeout = 20_000)
    fun a_pending_approval_shows_the_waiting_state() = runBlocking {
        // The verbatim reason `zero-meshd` sends for a valid token whose join
        // is still awaiting the owner (mesh_endpoint::authenticate).
        val rustReason = "device `${identity.deviceId}` is pending owner approval on the host"
        val peer = FakeMeshPeer(denyReason = rustReason) { _, _ -> buildJsonObject { } }
        peer.start()
        val client = MeshClient(config(peer), identity, OfflineQueue())
        try {
            client.connect()
            val state = withTimeout(5_000) {
                client.state.first { it is ConnectionState.WaitingForApproval }
            } as ConnectionState.WaitingForApproval
            assertEquals(rustReason, state.reason)
            assertTrue(client.state.value !is ConnectionState.Connected)
        } finally {
            client.close()
            peer.stop()
        }
    }

    @Test(timeout = 20_000)
    fun a_lost_fragment_is_retransmitted_and_the_rpc_still_succeeds() = runBlocking {
        val peer = FakeMeshPeer(dropFirstFragmentOnce = true) { method, _ ->
            assertEquals("sessions.list", method)
            buildJsonObject {
                put("sessions", buildJsonArray {
                    add(buildJsonObject { put("id", "s"); put("name", "Hello"); put("state", "idle") })
                })
            }
        }
        peer.start()
        val client = MeshClient(config(peer), identity, OfflineQueue())
        try {
            client.connect()
            assertTrue(client.awaitConnected(5_000))
            val sessions = client.listSessions()
            assertEquals(1, sessions.size)
            assertTrue("expected at least one retransmission", peer.retransmitSeen.get() >= 1)
        } finally {
            client.close()
            peer.stop()
        }
    }

    @Test(timeout = 20_000)
    fun failover_moves_to_the_next_lan_peer() = runBlocking {
        val silent = DatagramSocket(InetSocketAddress("127.0.0.1", 0))
        val silentPort = silent.localPort
        val peer = FakeMeshPeer { _, _ ->
            buildJsonObject { put("sessions", buildJsonArray { }) }
        }
        peer.start()
        val client = MeshClient(
            MeshConfig(
                endpoints = listOf(
                    MeshEndpoint("127.0.0.1", silentPort),
                    MeshEndpoint("127.0.0.1", peer.boundPort),
                ),
                joinToken = token,
                peerDeviceId = "peer-test-1",
                handshakeTimeoutMs = 400,
                rpcTimeoutMs = 4_000,
                ackTimeoutMs = 120,
                maxRetransmits = 3,
            ),
            identity,
            OfflineQueue(),
        )
        try {
            client.connect()
            assertTrue(client.awaitConnected(8_000))
            val connected = client.state.value as ConnectionState.Connected
            assertTrue(connected.endpoint.endsWith(peer.boundPort.toString()))
        } finally {
            client.close()
            peer.stop()
            silent.close()
        }
    }

    @Test(timeout = 25_000)
    fun a_peer_close_moves_the_client_to_reconnecting_and_it_rehandshakes() = runBlocking {
        val peer = FakeMeshPeer(closeAfterFirstResponse = true) { _, _ ->
            buildJsonObject { put("sessions", buildJsonArray { }) }
        }
        peer.start()
        val client = MeshClient(config(peer), identity, OfflineQueue())
        try {
            client.connect()
            assertTrue(client.awaitConnected(5_000))
            try {
                client.listSessions()
            } catch (_: ZeroError) {
                // The peer may close before the response reaches us; the point
                // of this test is the reconnect that follows.
            }
            withTimeout(8_000) {
                client.state.first { it is ConnectionState.Reconnecting }
            }
            assertTrue(
                withTimeout(8_000) {
                    client.state.first { it is ConnectionState.Connected }
                    true
                },
            )
        } finally {
            client.close()
            peer.stop()
        }
    }

    @Test(timeout = 20_000)
    fun an_unreachable_peer_times_out_instead_of_faking_connectivity() = runBlocking {
        val silent = DatagramSocket(InetSocketAddress("127.0.0.1", 0))
        val client = MeshClient(
            MeshConfig(
                endpoints = listOf(MeshEndpoint("127.0.0.1", silent.localPort)),
                joinToken = token,
                handshakeTimeoutMs = 300,
                ackTimeoutMs = 100,
                rpcTimeoutMs = 1_000,
            ),
            identity,
            OfflineQueue(),
        )
        try {
            client.connect()
            delay(1_200)
            assertTrue(client.state.value !is ConnectionState.Connected)
            try {
                client.listSessions()
                throw AssertionError("expected not-connected")
            } catch (e: ZeroError) {
                assertEquals(ZeroError.NOT_CONNECTED, e.code)
            }
        } finally {
            client.close()
            silent.close()
        }
    }
}
