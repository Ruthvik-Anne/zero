package ai.zero.app.share

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.OpenableColumns
import ai.zero.app.R
import ai.zero.core.model.ShareKind
import ai.zero.core.share.ShareAttachment
import ai.zero.core.share.ShareLimits
import ai.zero.core.share.ShareValidator
import java.io.ByteArrayOutputStream

/**
 * Turns an ACTION_SEND intent into a validated attachment.
 *
 * Images and files are read with a hard byte cap before validation, so a large
 * URI cannot exhaust memory. Only one stream is accepted; ACTION_SEND_MULTIPLE
 * is deliberately not declared by the manifest.
 */
object ShareIngest {
    fun read(context: Context, intent: Intent): Result<ShareAttachment> {
        val type = intent.type?.lowercase()?.takeIf { it.contains('/') && it != "*/*" } ?: "text/plain"
        val stream: Uri? = @Suppress("DEPRECATION") intent.getParcelableExtra(Intent.EXTRA_STREAM)
        if (stream != null) {
            return readStream(context, stream, type)
        }
        val text = intent.getCharSequenceExtra(Intent.EXTRA_TEXT)?.toString()
        if (text.isNullOrBlank()) {
            return Result.failure(IllegalArgumentException(context.getString(R.string.share_no_text_or_stream)))
        }
        val trimmed = text.trim()
        val looksLikeLink = trimmed.startsWith("http://", ignoreCase = true) ||
            trimmed.startsWith("https://", ignoreCase = true)
        if (looksLikeLink) {
            return ShareValidator.validate(ShareKind.Url, "text/uri-list", null, ByteArray(0), trimmed)
        }
        val bytes = trimmed.toByteArray(Charsets.UTF_8)
        if (bytes.size > ShareLimits.TEXT_BYTES) {
            return Result.failure(IllegalArgumentException(context.getString(R.string.share_text_too_large)))
        }
        return ShareValidator.validate(ShareKind.Text, "text/plain", null, bytes, null)
    }

    private fun readStream(context: Context, uri: Uri, fallbackMime: String): Result<ShareAttachment> {
        val resolver = context.contentResolver
        val mime = resolver.getType(uri)?.lowercase() ?: fallbackMime
        val name = displayName(context, uri)
        val kind = when {
            mime.startsWith("image/") -> ShareKind.Image
            mime.startsWith("text/") -> ShareKind.Text
            else -> ShareKind.File
        }
        val cap = when (kind) {
            ShareKind.Image -> ShareLimits.IMAGE_BYTES
            ShareKind.Text -> ShareLimits.TEXT_BYTES
            else -> ShareLimits.FILE_BYTES
        }.coerceAtMost(ShareLimits.WIRE_BYTES)
        val bytes = try {
            resolver.openInputStream(uri)?.use { input ->
                val out = ByteArrayOutputStream()
                val buffer = ByteArray(64 * 1024)
                var total = 0
                while (true) {
                    val read = input.read(buffer)
                    if (read < 0) break
                    total += read
                    if (total > cap) {
                        return Result.failure(
                            IllegalArgumentException(
                                context.getString(R.string.share_attachment_too_large, cap / 1024),
                            ),
                        )
                    }
                    out.write(buffer, 0, read)
                }
                out.toByteArray()
            } ?: return Result.failure(IllegalArgumentException(context.getString(R.string.share_cannot_open)))
        } catch (e: SecurityException) {
            return Result.failure(IllegalArgumentException(context.getString(R.string.share_read_denied)))
        } catch (e: Exception) {
            return Result.failure(
                IllegalArgumentException(
                    context.getString(
                        R.string.share_attachment_unreadable,
                        e.message ?: context.getString(R.string.error_unknown),
                    ),
                ),
            )
        }
        return ShareValidator.validate(kind, mime, name, bytes, null)
    }

    private fun displayName(context: Context, uri: Uri): String? {
        return try {
            context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)
                ?.use { cursor ->
                    if (cursor.moveToFirst()) cursor.getString(0) else null
                }
        } catch (_: Exception) {
            null
        }
    }
}
