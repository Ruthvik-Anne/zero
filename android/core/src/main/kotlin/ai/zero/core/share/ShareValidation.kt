package ai.zero.core.share

import ai.zero.core.model.ShareKind
import ai.zero.core.model.SharePayload
import ai.zero.core.model.ZeroError
import java.net.URI
import java.util.Base64

object ShareLimits {
    const val IMAGE_BYTES = 20 * 1024 * 1024
    const val TEXT_BYTES = 64 * 1024
    const val FILE_BYTES = 64 * 1024 * 1024
    const val URL_CHARS = 2048
    const val NAME_CHARS = 128

    /**
     * One mesh data stream is capped at 8 MiB and the RPC envelope shares that
     * budget. The phone refuses a larger attachment rather than pretending it
     * was delivered; chunked attachment upload is a later mesh-track feature.
     */
    const val WIRE_BYTES = 6 * 1024 * 1024
}

data class ShareAttachment(
    val kind: ShareKind,
    val mime: String,
    val name: String?,
    val bytes: ByteArray,
    val url: String?,
) {
    val id: String by lazy {
        var hash = -0x340d631b7bdddcdbL // FNV-1a 64 offset basis
        fun mix(bytes: ByteArray) {
            for (b in bytes) {
                hash = hash xor (b.toLong() and 0xff)
                hash *= 0x100000001b3L
            }
        }
        mix(kind.name.toByteArray())
        mix(byteArrayOf(0))
        mix(mime.toByteArray())
        mix(byteArrayOf(0))
        mix((name ?: "").toByteArray())
        mix(byteArrayOf(0))
        mix(bytes)
        mix(byteArrayOf(0))
        mix((url ?: "").toByteArray())
        "att-" + hash.toULong().toString(16).padStart(16, '0').take(16)
    }

    fun toPayload(): SharePayload = SharePayload(
        kind = kind,
        mime = mime,
        name = name,
        bytesB64 = if (bytes.isEmpty()) null else Base64.getEncoder().encodeToString(bytes),
        url = url,
    )
}

object ShareValidator {
    fun fromPayload(payload: SharePayload): Result<ShareAttachment> {
        val bytes = payload.bytesB64?.let {
            try {
                Base64.getDecoder().decode(it)
            } catch (_: IllegalArgumentException) {
                return Result.failure(ZeroError(ZeroError.INVALID_INPUT, "attachment bytes are not valid base64"))
            }
        } ?: ByteArray(0)
        return validate(payload.kind, payload.mime, payload.name, bytes, payload.url)
    }

    fun validate(
        kind: ShareKind,
        rawMime: String,
        rawName: String?,
        bytes: ByteArray,
        url: String?,
    ): Result<ShareAttachment> {
        val mime = rawMime.trim().lowercase()
        if (!mime.matches(Regex("^[a-z0-9][a-z0-9!#$&^_.+-]*/[a-z0-9][a-z0-9!#$&^_.+-]*$"))) {
            return Result.failure(ZeroError(ZeroError.INVALID_INPUT, "attachment mime is malformed"))
        }
        val name = rawName?.trim()?.ifBlank { null }
        if (name != null) {
            if (name.length > ShareLimits.NAME_CHARS) {
                return Result.failure(ZeroError(ZeroError.LIMIT_EXCEEDED, "attachment name is too long"))
            }
            if (name.any { it.code < 0x20 || it.code == 0x7f }) {
                return Result.failure(ZeroError(ZeroError.INVALID_INPUT, "attachment name has control characters"))
            }
        }
        if (url != null && kind != ShareKind.Url) {
            return Result.failure(ZeroError(ZeroError.INVALID_INPUT, "only a link share carries a URL"))
        }
        val cap = when (kind) {
            ShareKind.Image -> ShareLimits.IMAGE_BYTES
            ShareKind.Text -> ShareLimits.TEXT_BYTES
            ShareKind.File -> ShareLimits.FILE_BYTES
            ShareKind.Url -> 0
        }
        if (kind == ShareKind.Url) {
            if (bytes.isNotEmpty()) {
                return Result.failure(ZeroError(ZeroError.INVALID_INPUT, "a link share carries no bytes"))
            }
            val link = url?.trim().orEmpty()
            if (link.isEmpty() || link.length > ShareLimits.URL_CHARS) {
                return Result.failure(ZeroError(ZeroError.INVALID_INPUT, "link is empty or too long"))
            }
            if (mime != "text/uri-list" && mime != "text/plain") {
                return Result.failure(ZeroError(ZeroError.INVALID_INPUT, "a link must be text/uri-list or text/plain"))
            }
            val uri = try {
                URI(link)
            } catch (_: Exception) {
                return Result.failure(ZeroError(ZeroError.INVALID_INPUT, "link is not a valid URI"))
            }
            if (uri.scheme?.lowercase() !in setOf("http", "https") || uri.host.isNullOrBlank()) {
                return Result.failure(ZeroError(ZeroError.INVALID_INPUT, "only http(s) links with a host are accepted"))
            }
            if (uri.userInfo != null) {
                return Result.failure(ZeroError(ZeroError.INVALID_INPUT, "a link must not carry user info"))
            }
            return Result.success(ShareAttachment(kind, mime, name, ByteArray(0), link))
        }
        if (bytes.isEmpty()) {
            return Result.failure(ZeroError(ZeroError.INVALID_INPUT, "attachment is empty"))
        }
        if (bytes.size > cap) {
            return Result.failure(ZeroError(ZeroError.LIMIT_EXCEEDED, "attachment exceeds its size limit"))
        }
        if (bytes.size > ShareLimits.WIRE_BYTES) {
            return Result.failure(
                ZeroError(ZeroError.LIMIT_EXCEEDED, "attachment exceeds the 6 MiB single-stream mesh limit"),
            )
        }
        val kindOk = when (kind) {
            ShareKind.Image -> mime.startsWith("image/")
            ShareKind.Text -> mime.startsWith("text/") || mime in setOf(
                "application/json", "application/xml", "application/yaml", "application/x-yaml",
            )
            ShareKind.File -> true
            ShareKind.Url -> false
        }
        if (!kindOk) {
            return Result.failure(ZeroError(ZeroError.INVALID_INPUT, "mime does not match the share kind"))
        }
        return Result.success(ShareAttachment(kind, mime, name, bytes, null))
    }

    /** A one-line, secret-free description for a sheet or a toast. */
    fun summary(attachment: ShareAttachment): String {
        val label = attachment.name ?: attachment.url ?: "(unnamed)"
        return "${attachment.kind.name.lowercase()} · ${attachment.mime} · ${attachment.bytes.size} bytes · $label"
    }
}
