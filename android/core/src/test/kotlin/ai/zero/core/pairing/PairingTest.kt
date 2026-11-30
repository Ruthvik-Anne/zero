package ai.zero.core.pairing

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PairingTest {
    private val token = "a".repeat(64)

    @Test
    fun a_full_mesh_qr_carries_peer_host_port_and_token() {
        val pairing = MeshPairing(
            peerId = "peer-device-1",
            endpoint = MeshEndpoint("192.168.1.20", 47654),
            joinToken = token,
        )
        val parsed = MeshPairingCodec.parseQr(MeshPairingCodec.encode(pairing))
        assertTrue(parsed is PairingParse.Ok)
        val ok = parsed as PairingParse.Ok
        assertEquals("peer-device-1", ok.pairing.peerId)
        assertEquals("192.168.1.20", ok.pairing.endpoint.host)
        assertEquals(47654, ok.pairing.endpoint.port)
        assertEquals(token, ok.pairing.joinToken)
    }

    @Test
    fun the_legacy_rust_qr_needs_a_manually_entered_endpoint() {
        val parsed = MeshPairingCodec.parseQr("zero-android-pair:v1:offer-7:$token")
        assertTrue(parsed is PairingParse.NeedsEndpoint)
        val needs = parsed as PairingParse.NeedsEndpoint
        assertEquals("offer-7", needs.offerId)
        assertEquals(token, needs.joinToken)
    }

    @Test
    fun the_grouped_one_time_code_is_accepted_as_a_token() {
        val grouped = token.chunked(8).joinToString("-")
        assertEquals(token, MeshPairingCodec.normalizeToken(grouped))
    }

    @Test
    fun the_short_code_is_a_reference_not_a_token() {
        assertNotNull(MeshPairingCodec.normalizeShortCode("k7m2 9qx4 1abc 2def"))
        assertNull(MeshPairingCodec.normalizeShortCode("k7m2"))
        assertNull(MeshPairingCodec.normalizeToken("K7M2-9QX4-1ABC-2DEF"))
    }

    @Test
    fun manual_entry_requires_a_real_host_and_port() {
        assertTrue(MeshPairingCodec.parseManual("127.0.0.1:9000", token) is PairingParse.Ok)
        assertTrue(MeshPairingCodec.parseManual("http://127.0.0.1:9000", token) is PairingParse.Error)
        assertTrue(MeshPairingCodec.parseManual("127.0.0.1", token) is PairingParse.Error)
        assertTrue(MeshPairingCodec.parseManual("127.0.0.1:0", token) is PairingParse.Error)
        assertTrue(MeshPairingCodec.parseManual("127.0.0.1:9000", "short") is PairingParse.Error)
    }

    @Test
    fun ipv6_uses_brackets_and_round_trips_through_the_qr() {
        val pairing = MeshPairing(peerId = null, endpoint = MeshEndpoint("::1", 7000), joinToken = token)
        val encoded = MeshPairingCodec.encode(pairing)
        val parsed = MeshPairingCodec.parseQr(encoded) as PairingParse.Ok
        assertEquals("::1", parsed.pairing.endpoint.host)
        assertEquals(7000, parsed.pairing.endpoint.port)
        assertEquals("[::1]:7000", parsed.pairing.endpoint.toString())
    }

    @Test
    fun a_qr_pasted_into_the_token_field_is_not_a_token() {
        assertTrue(
            MeshPairingCodec.parseManual("127.0.0.1:9000", "zero-mesh-pair:v1:peer?host=x&port=1&token=y")
                is PairingParse.Error,
        )
    }

    @Test
    fun a_foreign_or_truncated_qr_is_refused() {
        assertTrue(MeshPairingCodec.parseQr("https://example.test/pair") is PairingParse.Error)
        assertTrue(MeshPairingCodec.parseQr("zero-mesh-pair:v1:peer?host=127.0.0.1&port=9000") is PairingParse.Error)
        assertTrue(MeshPairingCodec.parseQr("zero-mesh-pair:v1:peer?host=127.0.0.1&port=99999&token=$token") is PairingParse.Error)
    }
}
