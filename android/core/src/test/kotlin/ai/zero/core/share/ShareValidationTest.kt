package ai.zero.core.share

import ai.zero.core.model.ShareKind
import ai.zero.core.model.ZeroError
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ShareValidationTest {
    @Test
    fun an_image_with_matching_mime_is_accepted_and_gets_a_stable_id() {
        val bytes = ByteArray(2_048) { (it % 255).toByte() }
        val a = ShareValidator.validate(ShareKind.Image, "image/png", "shot.png", bytes, null).getOrThrow()
        val b = ShareValidator.validate(ShareKind.Image, "image/png", "shot.png", bytes, null).getOrThrow()
        assertEquals(a.id, b.id)
        assertTrue(a.id.startsWith("att-"))
        assertEquals(2_048L, a.bytes.size.toLong())
        assertTrue(ShareValidator.summary(a).contains("image/png"))
    }

    @Test
    fun changing_one_byte_changes_the_attachment_id() {
        val a = ShareValidator.validate(ShareKind.File, "application/pdf", "a.pdf", ByteArray(10) { 1 }, null).getOrThrow()
        val b = ShareValidator.validate(ShareKind.File, "application/pdf", "a.pdf", ByteArray(10) { 1 }.also { it[9] = 2 }, null).getOrThrow()
        assertTrue(a.id != b.id)
    }

    @Test
    fun wrong_mime_empty_payload_and_oversize_are_refused() {
        assertEquals(
            ZeroError.INVALID_INPUT,
            (ShareValidator.validate(ShareKind.Image, "text/plain", "x", ByteArray(1), null).exceptionOrNull() as ZeroError).code,
        )
        assertEquals(
            ZeroError.INVALID_INPUT,
            (ShareValidator.validate(ShareKind.Text, "text/plain", "x", ByteArray(0), null).exceptionOrNull() as ZeroError).code,
        )
        assertEquals(
            ZeroError.LIMIT_EXCEEDED,
            (ShareValidator.validate(ShareKind.Text, "text/plain", "x", ByteArray(ShareLimits.TEXT_BYTES + 1), null).exceptionOrNull() as ZeroError).code,
        )
        assertEquals(
            ZeroError.LIMIT_EXCEEDED,
            (ShareValidator.validate(ShareKind.File, "application/zip", "x", ByteArray(ShareLimits.WIRE_BYTES + 1), null).exceptionOrNull() as ZeroError).code,
        )
    }

    @Test
    fun links_are_http_only_and_never_carry_user_info() {
        val ok = ShareValidator.validate(ShareKind.Url, "text/uri-list", "link", ByteArray(0), "https://example.test/a")
        assertTrue(ok.isSuccess)
        val ftp = ShareValidator.validate(ShareKind.Url, "text/uri-list", "link", ByteArray(0), "ftp://example.test/a")
        assertEquals(ZeroError.INVALID_INPUT, (ftp.exceptionOrNull() as ZeroError).code)
        val creds = ShareValidator.validate(ShareKind.Url, "text/plain", "link", ByteArray(0), "https://user:pw@example.test/a")
        assertEquals(ZeroError.INVALID_INPUT, (creds.exceptionOrNull() as ZeroError).code)
    }

    @Test
    fun a_link_share_carries_no_bytes_and_a_non_link_share_carries_no_url() {
        val bytesOnLink = ShareValidator.validate(ShareKind.Url, "text/uri-list", null, ByteArray(1), "https://example.test")
        assertEquals(ZeroError.INVALID_INPUT, (bytesOnLink.exceptionOrNull() as ZeroError).code)
        val urlOnFile = ShareValidator.validate(ShareKind.File, "application/pdf", null, ByteArray(1), "https://example.test")
        assertEquals(ZeroError.INVALID_INPUT, (urlOnFile.exceptionOrNull() as ZeroError).code)
    }

    @Test
    fun names_are_bounded_and_single_line() {
        val bad = ShareValidator.validate(ShareKind.File, "application/pdf", "a\nb", ByteArray(1), null)
        assertEquals(ZeroError.INVALID_INPUT, (bad.exceptionOrNull() as ZeroError).code)
        val long = ShareValidator.validate(ShareKind.File, "application/pdf", "x".repeat(129), ByteArray(1), null)
        assertEquals(ZeroError.LIMIT_EXCEEDED, (long.exceptionOrNull() as ZeroError).code)
    }

    @Test
    fun malformed_base64_in_a_payload_is_refused() {
        val payload = ai.zero.core.model.SharePayload(ShareKind.File, "application/pdf", "x", "!!!!", null)
        assertTrue(ShareValidator.fromPayload(payload).isFailure)
    }
}
