package ai.zero.core.pairing

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Verbatim `zero-meshd` pairing fixtures (T-PUB-12).
 *
 * These are the EXACT strings the Rust daemon prints, with the fixture values
 * pinned by the Rust-side tests `the_qr_fixture_matches_the_android_parser`
 * and `the_pairing_json_fixture_carries_the_qr_fields`
 * (crates/zero-mesh/src/bin/zero-meshd.rs). Both suites assert the same
 * literals, so the pairing grammar cannot drift between the two languages.
 *
 * The live drift check is `ZeroMeshdE2eTest`, which parses the real stdout of
 * a running daemon through these same codecs.
 */
class ZeroMeshdPairingFixtureTest {
    private val fixturePeerId = "abababababababababababababababababababababababababababababababab"

    /** The `qr:` line zero-meshd prints at startup. */
    private val fixtureQr =
        "zero-mesh:v1:127.0.0.1:47654:$fixturePeerId:" +
            "zero-join:v1:0123456789abcdef:AAAAAAAAAAAAAAAAAAAAAA=="

    /** The `join payload:` line (the token material the QR carries). */
    private val fixtureJoinPayload =
        "zero-join:v1:0123456789abcdef:AAAAAAAAAAAAAAAAAAAAAA=="

    /** The `pairing json:` line zero-meshd prints at startup. */
    private val fixturePairingJson =
        "{\"host\":\"127.0.0.1\",\"join_payload\":" +
            "\"zero-join:v1:0123456789abcdef:AAAAAAAAAAAAAAAAAAAAAA==\"," +
            "\"peer_id\":\"$fixturePeerId\",\"port\":47654," +
            "\"protocol\":1,\"public_key_b64\":\"cHVia2V5LWI2NA==\"}"

    @Test
    fun the_fixture_peer_id_is_the_blake3_shape() {
        // 64 hex characters, like a real device id; the programmatic form pins
        // the literal above against a typo on either side.
        assertEquals("ab".repeat(32), fixturePeerId)
        assertEquals(64, fixturePeerId.length)
        assertTrue(fixturePeerId.matches(Regex("^[0-9a-f]{64}$")))
    }

    @Test
    fun the_rust_qr_line_parses_into_peer_endpoint_and_token() {
        // The daemon prints "qr: " before the payload.
        val parsed = MeshPairingCodec.parseQr("qr: $fixtureQr") as PairingParse.Ok
        val pairing = parsed.pairing
        assertEquals(fixturePeerId, pairing.peerId)
        assertEquals("127.0.0.1", pairing.endpoint.host)
        assertEquals(47654, pairing.endpoint.port)
        assertEquals(fixtureJoinPayload, pairing.joinToken)
        assertEquals("peer=${fixturePeerId.take(12)} endpoint=127.0.0.1:47654 token=<redacted>", pairing.redacted())

        // The join token splits into the id and secret the handshake sends.
        val join = MeshJoinPayload.parse(pairing.joinToken)
        assertNotNull("join payload must parse", join)
        assertEquals("0123456789abcdef", join!!.id)
        assertEquals("AAAAAAAAAAAAAAAAAAAAAA==", join.secretB64)
        assertEquals(fixtureJoinPayload, join.render())
    }

    @Test
    fun the_pairing_json_line_parses_into_the_same_pairing() {
        val fromQr = MeshPairingCodec.parseQr(fixtureQr) as PairingParse.Ok
        val fromJson = MeshPairingCodec.parsePairingJson("pairing json: $fixturePairingJson")
        assertTrue("pairing json must parse, got $fromJson", fromJson is PairingParse.Ok)
        val ok = fromJson as PairingParse.Ok
        assertEquals(fromQr.pairing.endpoint, ok.pairing.endpoint)
        assertEquals(fromQr.pairing.peerId, ok.pairing.peerId)
        assertEquals(fromQr.pairing.joinToken, ok.pairing.joinToken)

        // The bare JSON object (prefix stripped by the caller) also parses.
        assertTrue(MeshPairingCodec.parsePairingJson(fixturePairingJson) is PairingParse.Ok)
    }

    @Test
    fun a_zero_join_payload_is_a_valid_join_token_and_survives_normalization() {
        assertEquals(fixtureJoinPayload, MeshPairingCodec.normalizeToken(fixtureJoinPayload))
        // Damaged payloads are refused, not repaired.
        assertTrue(MeshPairingCodec.normalizeToken("zero-join:v1:xyz:AAAAAAAAAAAAAAAAAAAAAA==") == null)
        assertTrue(MeshJoinPayload.parse("zero-join:v1:0123456789abcdef:short") == null)
        assertTrue(MeshJoinPayload.parse("zero-join:v1:not-hex:AAAAAAAAAAAAAAAAAAAAAA==") == null)
        assertTrue(MeshJoinPayload.parse("zero-join:v1:0123456789abcdef") == null)
    }

    @Test
    fun a_qr_without_a_join_marker_or_with_a_broken_head_is_refused() {
        assertTrue(MeshPairingCodec.parseQr("zero-mesh:v1:127.0.0.1:47654:$fixturePeerId:no-token-here") is PairingParse.Error)
        assertTrue(MeshPairingCodec.parseQr("zero-mesh:v1:onlyhost:$fixtureJoinPayload") is PairingParse.Error)
        // IPv6 hosts are ambiguous in the colon form; the pairing JSON is the
        // documented path for them.
        val ipv6 = "zero-mesh:v1:::1:47654:$fixturePeerId:$fixtureJoinPayload"
        assertTrue(MeshPairingCodec.parseQr(ipv6) is PairingParse.Error)
    }
}
