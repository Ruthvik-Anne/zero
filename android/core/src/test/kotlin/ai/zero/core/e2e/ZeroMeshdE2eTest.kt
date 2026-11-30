package ai.zero.core.e2e

import ai.zero.core.mesh.Backoff
import ai.zero.core.mesh.MeshClient
import ai.zero.core.mesh.MeshConfig
import ai.zero.core.mesh.MeshIdentity
import ai.zero.core.mesh.OfflineQueue
import ai.zero.core.model.ConnectionState
import ai.zero.core.model.DeliveryMode
import ai.zero.core.model.ShareKind
import ai.zero.core.pairing.MeshJoinPayload
import ai.zero.core.pairing.MeshPairingCodec
import ai.zero.core.pairing.PairingParse
import ai.zero.core.share.ShareAttachment
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

/**
 * Cross-language end-to-end harness (T-PUB-12, PUB-09).
 *
 * Spawns the REAL Rust `zero-meshd` binary on an ephemeral loopback UDP port
 * and drives it with the REAL Android `MeshClient`:
 *
 * 1. launch the daemon (no `--auto-approve`) with a temp data dir, parse the
 *    `qr:` and `pairing json:` lines it prints through the production pairing
 *    codecs;
 * 2. a handshake with the parsed join payload is DENIED while the join is
 *    pending owner approval, and the denial reason surfaces in
 *    `ConnectionState.WaitingForApproval`;
 * 3. the daemon has no CLI/RPC approval path today, so approval is exercised
 *    the way the binary supports it: a relaunch with `--auto-approve` on the
 *    same data dir (the persisted pending join and owner key carry over, and
 *    the peer id is stable);
 * 4. the full RPC flow over real UDP: `sessions.list`, `prompt` (queued ack),
 *    `transcript` (the demo session lines), `share` (the artifact path echo);
 * 5. killing the daemon moves the client to `Reconnecting` with backoff, and
 *    `close()` lands the state machine in the terminal `Disconnected` state.
 *
 * The test is SKIPPED (assumption violated, not failed) when the binary is
 * absent, so CI can gate it on the Rust build step. Locate the binary with
 * the `zero.mesh.bin` system property, the `ZERO_MESH_BIN` environment
 * variable, or the default `<repo>/target/debug/zero-meshd[.exe]`.
 */
class ZeroMeshdE2eTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private fun missing(what: String): Nothing = throw AssertionError(what)

    private fun locateBinary(): File? {
        System.getProperty("zero.mesh.bin")?.takeIf { it.isNotBlank() }?.let { return File(it) }
        System.getenv("ZERO_MESH_BIN")?.takeIf { it.isNotBlank() }?.let { return File(it) }
        val exe = if (System.getProperty("os.name", "").lowercase().contains("win")) {
            "zero-meshd.exe"
        } else {
            "zero-meshd"
        }
        var dir: File? = File(System.getProperty("user.dir") ?: ".")
        while (dir != null) {
            val rootLooksRight = File(dir, "android/settings.gradle.kts").exists() &&
                File(dir, "crates/zero-mesh/src/bin/zero-meshd.rs").exists()
            if (rootLooksRight) {
                return File(dir, "target/debug/$exe").takeIf { it.isFile }
            }
            dir = dir.parentFile
        }
        return null
    }

    /** A running zero-meshd with its stdout captured line by line. */
    private class Meshd(bin: File, args: List<String>) {
        val lines = ConcurrentLinkedQueue<String>()
        val stderr = ConcurrentLinkedQueue<String>()
        private val process = ProcessBuilder(listOf(bin.absolutePath) + args).start()
        private val stdoutPump = thread(isDaemon = true, name = "zero-meshd-stdout") {
            BufferedReader(InputStreamReader(process.inputStream, Charsets.UTF_8)).useLines { seq ->
                seq.forEach { lines += it }
            }
        }
        private val stderrPump = thread(isDaemon = true, name = "zero-meshd-stderr") {
            BufferedReader(InputStreamReader(process.errorStream, Charsets.UTF_8)).useLines { seq ->
                seq.forEach { stderr += it }
            }
        }

        /** Wait for the first stdout line starting with [prefix], minus the prefix. */
        fun awaitLine(prefix: String, timeoutMs: Long): String? {
            val deadline = System.currentTimeMillis() + timeoutMs
            while (System.currentTimeMillis() < deadline) {
                lines.firstOrNull { it.startsWith(prefix) }?.let { return it.removePrefix(prefix).trim() }
                if (!process.isAlive && !stdoutPump.isAlive) return null
                Thread.sleep(25)
            }
            return null
        }

        fun destroy() {
            process.destroy()
            if (!process.waitFor(10, TimeUnit.SECONDS)) {
                process.destroyForcibly()
                process.waitFor(10, TimeUnit.SECONDS)
            }
        }
    }

    /** The self-test demo lines, written by the test into the daemon's data dir. */
    private val demoLineOne = """{"seq":0,"role":"user","text":"hello over the mesh"}"""
    private val demoLineTwo = """{"seq":1,"role":"assistant","text":"a model-free reply"}"""

    @Test(timeout = 180_000)
    fun the_android_client_pairs_with_the_real_zero_meshd() = runBlocking {
        val located = locateBinary()
        assumeTrue(
            "zero-meshd binary not found; build it with " +
                "`cargo build -p zero-mesh --bin zero-meshd` or set ZERO_MESH_BIN",
            located != null,
        )
        val bin = located!!

        // ------------------------------------------------ data dir + demo session
        val dataDir = tmp.newFolder("meshd-data")
        val sessions = File(dataDir, "sessions").apply { mkdirs() }
        File(sessions, "demo.jsonl").writeText("$demoLineOne\n$demoLineTwo\n")

        // ------------------------------------------ first launch: pending denial
        val first = Meshd(bin, listOf("--data-dir", dataDir.absolutePath))
        var peerId: String? = null
        var endpointPort = 0
        try {
            val qrLine = first.awaitLine("qr: ", 15_000)
                ?: missing("zero-meshd printed no qr line; stdout=${first.lines}")
            val jsonLine = first.awaitLine("pairing json: ", 5_000)
                ?: missing("zero-meshd printed no pairing json line; stdout=${first.lines}")

            // Parse BOTH emitted strings through the production codecs.
            val fromQr = MeshPairingCodec.parseQr(qrLine)
            assertTrue("the daemon qr line must parse, got $fromQr", fromQr is PairingParse.Ok)
            val qr = (fromQr as PairingParse.Ok).pairing
            val fromJson = MeshPairingCodec.parsePairingJson(jsonLine)
            assertTrue("the daemon pairing json must parse, got $fromJson", fromJson is PairingParse.Ok)
            val js = (fromJson as PairingParse.Ok).pairing
            assertEquals("qr and pairing json disagree on the endpoint", qr.endpoint, js.endpoint)
            assertEquals("qr and pairing json disagree on the peer", qr.peerId, js.peerId)
            assertEquals("qr and pairing json disagree on the token", qr.joinToken, js.joinToken)
            assertNotNull("the join payload must parse", MeshJoinPayload.parse(qr.joinToken))
            peerId = js.peerId
            endpointPort = js.endpoint.port
            println("e2e: paired from daemon output: peer=${peerId!!.take(12)}… endpoint=${js.endpoint}")

            // -------------------------------------- real client, real denial
            val identity = MeshIdentity.generate()
            val client = MeshClient(
                MeshConfig(
                    endpoints = listOf(js.endpoint),
                    joinToken = js.joinToken,
                    peerDeviceId = js.peerId,
                    handshakeTimeoutMs = 3_000,
                    rpcTimeoutMs = 10_000,
                    ackTimeoutMs = 250,
                    maxRetransmits = 6,
                    keepaliveEveryMs = 400,
                    idleTimeoutMs = 1_500,
                ),
                identity,
                OfflineQueue(),
                backoff = Backoff(baseMs = 300, maxMs = 3_000),
            )
            try {
                client.connect()
                val waiting = withTimeout(20_000) {
                    client.state.first { it is ConnectionState.WaitingForApproval }
                } as ConnectionState.WaitingForApproval
                assertTrue(
                    "the pending denial reason must surface, was: ${waiting.reason}",
                    waiting.reason.contains("pending owner approval"),
                )
                println("e2e: denied while pending: ${waiting.reason}")

                // Wait for the host to persist the pending join (it saves
                // membership.json every 2 s), so the relaunch inherits it.
                val membership = File(dataDir, "membership.json")
                withTimeout(20_000) {
                    while (true) {
                        val text = membership.takeIf { it.isFile }?.readText().orEmpty()
                        if (text.contains(identity.deviceId)) break
                        delay(200)
                    }
                }
                println("e2e: host persisted the pending join for device ${identity.deviceId.take(12)}…")

                // ------------------------------ relaunch with --auto-approve
                first.destroy()
                var second: Meshd? = null
                var relaunchQrLine: String? = null
                try {
                    var attempts = 0
                    while (second == null && attempts < 3) {
                        val candidate = Meshd(
                            bin,
                            listOf(
                                "--data-dir", dataDir.absolutePath,
                                "--port", endpointPort.toString(),
                                "--auto-approve",
                            ),
                        )
                        val line = candidate.awaitLine("qr: ", 10_000)
                        if (line != null) {
                            second = candidate
                            relaunchQrLine = line
                        } else {
                            candidate.destroy()
                            attempts += 1
                            println("e2e: relaunch attempt $attempts failed; stderr=${candidate.stderr}")
                            delay(500)
                        }
                    }
                    val host = second ?: missing("the --auto-approve relaunch did not come up")

                    // The owner key persisted, so the host peer id is stable.
                    val relaunchQr = MeshPairingCodec.parseQr(relaunchQrLine!!)
                    assertTrue("the relaunch qr must parse, got $relaunchQr", relaunchQr is PairingParse.Ok)
                    assertEquals(
                        "the host peer id must be stable across relaunches",
                        peerId,
                        (relaunchQr as PairingParse.Ok).pairing.peerId,
                    )

                    // The waiting client retries every 3 s; the auto-approved
                    // relaunch welcomes it.
                    assertTrue("the client never connected to the approved host", client.awaitConnected(25_000))
                    val connected = client.state.value as ConnectionState.Connected
                    assertEquals("the welcomed peer must be the pinned host", peerId, connected.peerId)
                    println("e2e: welcomed by ${connected.peerId.take(12)}… after --auto-approve")

                    // -------------------------------------- the RPC flow
                    val sessionList = client.listSessions()
                    assertTrue(
                        "sessions.list must include demo.jsonl, got $sessionList",
                        sessionList.any { it.name == "demo.jsonl" },
                    )
                    println("e2e: sessions.list -> ${sessionList.map { it.name }}")

                    val promptText = "e2e prompt consumed by the real daemon"
                    val ack = client.prompt("demo.jsonl", promptText, DeliveryMode.Queue)
                    assertTrue("the prompt must be queued, got $ack", ack.queued)
                    println("e2e: prompt ack queued=${ack.queued} textChars=${ack.textChars}")

                    val page = client.transcript("demo.jsonl")
                    val texts = page.entries.map { it.text }
                    assertTrue(
                        "transcript must carry the demo user line, got $texts",
                        texts.any { it.contains("hello over the mesh") },
                    )
                    assertTrue(
                        "transcript must carry the demo reply line, got $texts",
                        texts.any { it.contains("a model-free reply") },
                    )
                    println("e2e: transcript lines=${texts.size}")

                    val content = "artifact bytes over the mesh\n"
                    val receipt = client.share(
                        "demo.jsonl",
                        ShareAttachment(
                            kind = ShareKind.Text,
                            mime = "text/plain",
                            name = "e2e-artifact.txt",
                            bytes = content.toByteArray(),
                            url = null,
                        ),
                    )
                    assertTrue("the share must be received, got $receipt", receipt.received)
                    assertTrue(
                        "the share receipt must echo the artifact path, got ${receipt.attachmentId}",
                        receipt.attachmentId.endsWith("e2e-artifact.txt"),
                    )
                    assertEquals(content.length.toLong(), receipt.bytes)
                    val artifact = File(dataDir, ".zero/inbox/e2e-artifact.txt")
                    assertTrue("the artifact must exist at ${artifact.absolutePath}", artifact.isFile)
                    assertEquals(content, artifact.readText())
                    println("e2e: share path echo=${receipt.attachmentId}")

                    // The prompt really was queued on the host side.
                    val inbox = File(dataDir, ".zero/queue/inbox.jsonl")
                    assertTrue(
                        "the prompt must be appended to the host inbox",
                        inbox.readText().contains(promptText),
                    )

                    // ---------------- shutdown: backoff, then terminal state
                    host.destroy()
                    val reconnecting = withTimeout(15_000) {
                        client.state.first { it is ConnectionState.Reconnecting }
                    } as ConnectionState.Reconnecting
                    assertTrue("reconnect attempt must count, got $reconnecting", reconnecting.attempt >= 1)
                    println(
                        "e2e: reconnecting attempt=${reconnecting.attempt} delayMs=${reconnecting.delayMs} " +
                            "reason=${reconnecting.reason}",
                    )

                    client.close()
                    assertTrue(
                        "the state machine must be terminal after close, got ${client.state.value}",
                        client.state.value is ConnectionState.Disconnected,
                    )
                    delay(1_500)
                    assertTrue(
                        "no state change may follow the terminal state, got ${client.state.value}",
                        client.state.value is ConnectionState.Disconnected,
                    )
                    println("e2e: terminal state=${client.state.value}")
                } finally {
                    second?.destroy()
                }
            } finally {
                client.close()
            }
        } finally {
            first.destroy()
        }
    }
}
