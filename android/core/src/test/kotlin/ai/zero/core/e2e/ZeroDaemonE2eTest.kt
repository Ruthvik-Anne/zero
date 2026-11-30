package ai.zero.core.e2e

import ai.zero.core.mesh.Backoff
import ai.zero.core.mesh.MeshClient
import ai.zero.core.mesh.MeshConfig
import ai.zero.core.mesh.MeshIdentity
import ai.zero.core.mesh.OfflineQueue
import ai.zero.core.model.ApprovalDecision
import ai.zero.core.model.ConnectionState
import ai.zero.core.model.DeliveryMode
import ai.zero.core.model.ShareKind
import ai.zero.core.pairing.MeshPairingCodec
import ai.zero.core.pairing.PairingParse
import ai.zero.core.security.ApprovalVerifier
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
 * Cross-language end-to-end harness for the REAL daemon (T-PUB-23, PUB-03).
 *
 * Spawns the REAL Rust `zero-daemon` binary (the runnable daemon behind the
 * mesh RPC contract, scripted provider) on an ephemeral loopback UDP port and
 * drives it with the REAL Android `MeshClient`:
 *
 * 1. launch with a temp data dir, parse the `qr:` and `pairing json:` lines
 *    through the production pairing codecs;
 * 2. the full Android flow over real UDP: `sessions.list` (empty), a queued
 *    prompt, a gated prompt whose digest-bound challenge is approved through
 *    `ApprovalVerifier` + `respondApproval`, the transcript with the scripted
 *    reply, a share, and the usage/cost ledger on disk;
 * 3. kill the daemon and relaunch it on the same data dir: the transcript and
 *    the session list survive the restart and the client reconnects.
 *
 * `--auto-approve` covers the device-join approval (a development shortcut the
 * daemon warns about on stderr); the security-relevant approval in this test
 * is the digest-bound turn approval, which is exercised over the wire.
 *
 * The test is SKIPPED (assumption violated, not failed) when the binary is
 * absent. Locate the binary with the `zero.daemon.bin` system property, the
 * `ZERO_DAEMON_BIN` environment variable, or the default
 * `<repo>/target/debug/zero-daemon[.exe]`.
 */
class ZeroDaemonE2eTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private fun missing(what: String): Nothing = throw AssertionError(what)

    private fun locateBinary(): File? {
        System.getProperty("zero.daemon.bin")?.takeIf { it.isNotBlank() }?.let { return File(it) }
        System.getenv("ZERO_DAEMON_BIN")?.takeIf { it.isNotBlank() }?.let { return File(it) }
        val exe = if (System.getProperty("os.name", "").lowercase().contains("win")) {
            "zero-daemon.exe"
        } else {
            "zero-daemon"
        }
        var dir: File? = File(System.getProperty("user.dir") ?: ".")
        while (dir != null) {
            val rootLooksRight = File(dir, "android/settings.gradle.kts").exists() &&
                File(dir, "crates/zero-daemon/src/bin/zero-daemon.rs").exists()
            if (rootLooksRight) {
                return File(dir, "target/debug/$exe").takeIf { it.isFile }
            }
            dir = dir.parentFile
        }
        return null
    }

    /** A running zero-daemon with its stdout captured line by line. */
    private class Daemon(bin: File, args: List<String>) {
        val lines = ConcurrentLinkedQueue<String>()
        val stderr = ConcurrentLinkedQueue<String>()
        private val process = ProcessBuilder(listOf(bin.absolutePath) + args).start()
        private val stdoutPump = thread(isDaemon = true, name = "zero-daemon-stdout") {
            BufferedReader(InputStreamReader(process.inputStream, Charsets.UTF_8)).useLines { seq ->
                seq.forEach { lines += it }
            }
        }
        private val stderrPump = thread(isDaemon = true, name = "zero-daemon-stderr") {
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

    /** The scripted daemon provider's honest reply. */
    private val scriptedReplyMarker = "scripted daemon provider replied"

    private fun launch(bin: File, dataDir: File, port: Int): Daemon? {
        var attempts = 0
        while (attempts < 3) {
            val candidate = Daemon(
                bin,
                listOf(
                    "--data-dir", dataDir.absolutePath,
                    "--port", port.toString(),
                    "--provider", "scripted",
                    "--auto-approve",
                ),
            )
            val line = candidate.awaitLine("qr: ", 15_000)
            if (line != null) {
                println("daemon: launched on port $port (attempt ${attempts + 1})")
                return candidate
            }
            candidate.destroy()
            attempts += 1
            println("daemon: launch attempt $attempts failed; stderr=${candidate.stderr}")
        }
        return null
    }

    @Test(timeout = 240_000)
    fun the_android_client_runs_an_approved_turn_over_the_real_daemon() = runBlocking {
        val located = locateBinary()
        assumeTrue(
            "zero-daemon binary not found; build it with " +
                "`cargo build -p zero-daemon --bin zero-daemon` or set ZERO_DAEMON_BIN",
            located != null,
        )
        val bin = located!!

        val dataDir = tmp.newFolder("daemon-data")
        var daemon: Daemon = launch(bin, dataDir, 0)
            ?: missing("the daemon did not come up")
        try {
            val qrLine = daemon.awaitLine("qr: ", 15_000)
                ?: missing("zero-daemon printed no qr line; stdout=${daemon.lines}")
            val jsonLine = daemon.awaitLine("pairing json: ", 5_000)
                ?: missing("zero-daemon printed no pairing json line; stdout=${daemon.lines}")

            val fromQr = MeshPairingCodec.parseQr(qrLine)
            assertTrue("the daemon qr line must parse, got $fromQr", fromQr is PairingParse.Ok)
            val qr = (fromQr as PairingParse.Ok).pairing
            val fromJson = MeshPairingCodec.parsePairingJson(jsonLine)
            assertTrue("the daemon pairing json must parse, got $fromJson", fromJson is PairingParse.Ok)
            val js = (fromJson as PairingParse.Ok).pairing
            assertEquals("qr and pairing json disagree on the endpoint", qr.endpoint, js.endpoint)
            assertEquals("qr and pairing json disagree on the peer", qr.peerId, js.peerId)
            assertEquals("qr and pairing json disagree on the token", qr.joinToken, js.joinToken)
            val peerId = js.peerId
            val endpoint = js.endpoint
            println("e2e(daemon): paired from daemon output: peer=${peerId?.take(12)}… endpoint=$endpoint")

            // -------------------------------------- the client connects and pairs
            val identity = MeshIdentity.generate()
            val client = MeshClient(
                MeshConfig(
                    endpoints = listOf(endpoint),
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
                assertTrue("the client never connected to the daemon", client.awaitConnected(25_000))
                val connected = client.state.value as ConnectionState.Connected
                assertEquals("the welcomed peer must be the daemon host", peerId, connected.peerId)
                println("e2e(daemon): welcomed by ${connected.peerId.take(12)}…")

                // -------------------------------------- empty session list
                val empty = client.listSessions()
                assertTrue("a fresh daemon has no sessions, got $empty", empty.isEmpty())

                // -------------------------------------- a queued prompt (mode alias)
                val queuedText = "queued input for the real daemon"
                val queuedAck = client.prompt("e2e.jsonl", queuedText, DeliveryMode.Queue)
                assertTrue("the prompt must be queued, got $queuedAck", queuedAck.queued)
                val queueView = client.queued("e2e.jsonl")
                assertTrue(
                    "the queue must hold the prompt, got $queueView",
                    queueView.any { it.text == queuedText },
                )
                println("e2e(daemon): queued prompt ack queued=${queuedAck.queued}")

                // ------------------------ a gated turn approved over the wire
                val gatedText = "an approved turn from the android client"
                val challenge = client.promptGated("e2e.jsonl", gatedText, identity.deviceId)
                assertNotNull("the challenge carries a digest", challenge.digest)
                println("e2e(daemon): challenge ${challenge.id.take(16)}… digest=${challenge.digest.take(12)}…")

                val verifier = ApprovalVerifier()
                val check = verifier.verify(challenge, ApprovalDecision.Allow, identity.deviceId, challenge.nonce)
                assertTrue("the client-side verifier must accept the host challenge: $check", check.isSuccess)
                val approval = verifier.approval(
                    challenge,
                    ApprovalDecision.Allow,
                    identity.deviceId,
                    approvedBy = "e2e-owner",
                )
                val receipt = client.respondApproval(approval)
                assertTrue("the host must accept the approval, got $receipt", receipt.accepted)
                assertTrue("the receipt must record the resolution time", receipt.resolvedMs > 0)
                println("e2e(daemon): approval accepted resolvedMs=${receipt.resolvedMs}")

                // -------------------------------------- the transcript with the turn
                val page = client.transcript("e2e.jsonl")
                val texts = page.entries.map { it.text }
                assertTrue(
                    "the transcript must carry the gated user line, got $texts",
                    texts.any { it.contains(gatedText) },
                )
                assertTrue(
                    "the transcript must carry the scripted reply, got $texts",
                    texts.any { it.contains(scriptedReplyMarker) },
                )
                println("e2e(daemon): transcript lines=${texts.size}")

                // -------------------------------------- the usage/cost ledger on disk
                val metrics = File(dataDir, "metrics.jsonl")
                assertTrue("the daemon must write a usage ledger, expected at ${metrics.absolutePath}", metrics.isFile)
                val ledger = metrics.readText()
                assertTrue(
                    "the ledger must record the gated turn for e2e.jsonl",
                    ledger.contains("\"session\":\"e2e.jsonl\"") || ledger.contains("\"session\": \"e2e.jsonl\""),
                )
                assertTrue("the ledger must carry token usage", ledger.contains("input_tokens"))
                println("e2e(daemon): usage ledger recorded the turn")

                // -------------------------------------- a share lands in the inbox
                val content = "shared artifact for the daemon session\n"
                val shareReceipt = client.share(
                    "e2e.jsonl",
                    ShareAttachment(
                        kind = ShareKind.Text,
                        mime = "text/plain",
                        name = "e2e-artifact.txt",
                        bytes = content.toByteArray(),
                        url = null,
                    ),
                )
                assertTrue("the share must be received, got $shareReceipt", shareReceipt.received)
                val artifact = File(dataDir, "inbox").resolve("e2e-artifact.txt")
                assertTrue("the artifact must exist at ${artifact.absolutePath}", artifact.isFile)
                assertEquals(content, artifact.readText())
                println("e2e(daemon): share attachmentId=${shareReceipt.attachmentId}")

                // ------------------------ restart: the transcript must survive
                daemon.destroy()
                val reconnecting = withTimeout(15_000) {
                    client.state.first { it is ConnectionState.Reconnecting }
                } as ConnectionState.Reconnecting
                assertTrue("reconnect attempt must count, got $reconnecting", reconnecting.attempt >= 1)
                println("e2e(daemon): daemon killed; reconnecting attempt=${reconnecting.attempt}")

                daemon = launch(bin, dataDir, endpoint.port)
                    ?: missing("the daemon relaunch did not come up")
                assertTrue("the client must reconnect to the relaunched daemon", client.awaitConnected(30_000))

                val afterRestart = client.transcript("e2e.jsonl")
                val afterTexts = afterRestart.entries.map { it.text }
                assertTrue(
                    "the transcript must survive the daemon restart, got $afterTexts",
                    afterTexts.any { it.contains(gatedText) } &&
                        afterTexts.any { it.contains(scriptedReplyMarker) },
                )
                val sessions = client.listSessions()
                assertTrue(
                    "the session list must survive the restart, got ${sessions.map { it.name }}",
                    sessions.any { it.name == "e2e.jsonl" },
                )
                println("e2e(daemon): transcript survived the restart (${afterTexts.size} lines)")

                client.close()
                assertTrue(
                    "the state machine must be terminal after close, got ${client.state.value}",
                    client.state.value is ConnectionState.Disconnected,
                )
            } finally {
                client.close()
            }
        } finally {
            daemon.destroy()
        }
    }
}
