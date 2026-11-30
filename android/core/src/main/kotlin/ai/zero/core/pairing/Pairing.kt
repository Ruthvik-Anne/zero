package ai.zero.core.pairing

import ai.zero.core.model.ZeroError
import ai.zero.core.model.ZeroJson
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import java.net.URLDecoder
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import java.util.Base64

/** A LAN peer address. This is a UDP datagram endpoint, never an HTTP URL. */
data class MeshEndpoint(val host: String, val port: Int) {
    init {
        require(port in 1..65535) { "port must be 1..65535" }
    }

    override fun toString(): String = if (host.contains(':')) "[$host]:$port" else "$host:$port"

    companion object {
        fun parse(value: String): MeshEndpoint {
            val text = value.trim()
            if (text.isEmpty()) throw ZeroError(ZeroError.INVALID_INPUT, "enter a host and port")
            val hostPart: String
            val portPart: String
            if (text.startsWith("[")) {
                val close = text.indexOf(']')
                if (close <= 1 || close + 1 >= text.length || text[close + 1] != ':') {
                    throw ZeroError(ZeroError.INVALID_INPUT, "use [ipv6]:port")
                }
                hostPart = text.substring(1, close)
                portPart = text.substring(close + 2)
            } else {
                val colon = text.lastIndexOf(':')
                if (colon <= 0 || colon == text.lastIndex) {
                    throw ZeroError(ZeroError.INVALID_INPUT, "use host:port")
                }
                hostPart = text.substring(0, colon)
                portPart = text.substring(colon + 1)
            }
            val port = portPart.toIntOrNull()
                ?: throw ZeroError(ZeroError.INVALID_INPUT, "port must be a number")
            if (port !in 1..65535) throw ZeroError(ZeroError.INVALID_INPUT, "port must be 1..65535")
            return MeshEndpoint(normalizeHost(hostPart), port)
        }

        fun normalizeHost(value: String): String {
            val host = value.trim().lowercase()
            if (host.isEmpty()) throw ZeroError(ZeroError.INVALID_INPUT, "host is empty")
            if (host.length > 253) throw ZeroError(ZeroError.LIMIT_EXCEEDED, "host is too long")
            if (host.any { it.code < 0x21 || it.code == 0x7f }) {
                throw ZeroError(ZeroError.INVALID_INPUT, "host contains control characters")
            }
            if (host.contains("://") || host.contains('/') || host.contains('@')) {
                throw ZeroError(ZeroError.INVALID_INPUT, "host must not be a URL")
            }
            if (host.contains(':') && !host.contains('.') && !host.matches(Regex("^[0-9a-f:]+$"))) {
                throw ZeroError(ZeroError.INVALID_INPUT, "host is not a valid address")
            }
            return host
        }
    }
}

/** What the QR (or manual form) carries for the mesh listener track. */
data class MeshPairing(
    val peerId: String?,
    val endpoint: MeshEndpoint,
    val joinToken: String,
    val offerId: String? = null,
    val displayCode: String? = null,
) {
    fun redacted(): String =
        "peer=${peerId?.take(12) ?: "unpinned"} endpoint=$endpoint token=<redacted>"
}

sealed interface PairingParse {
    data class Ok(val pairing: MeshPairing) : PairingParse
    /** The legacy host QR has a token but no endpoint; ask for host:port. */
    data class NeedsEndpoint(
        val peerId: String?,
        val joinToken: String,
        val offerId: String? = null,
        val displayCode: String? = null,
    ) : PairingParse

    data class Error(val code: String, val message: String) : PairingParse
}

/**
 * The join payload a Rust `zero-meshd` host mints:
 * `zero-join:v1:<16-hex token id>:<base64 16-byte secret>`.
 *
 * This is the grammar of `zero_mesh::identity::JoinToken::payload` /
 * `parse_join_payload` (the wire source of truth). The id and secret are the
 * only credential material; the signature stays on the host. The phone sends
 * these two fields as the handshake's `join_token` object.
 */
data class MeshJoinPayload(val id: String, val secretB64: String) {
    fun render(): String = "${PREFIX}$id:$secretB64"

    override fun toString(): String = "MeshJoinPayload(id=$id secret=<redacted>)"

    companion object {
        const val PREFIX = "zero-join:v1:"
        private const val SECRET_BYTES = 16

        /** Parse `zero-join:v1:<id>:<secret_b64>`, or null when malformed. */
        fun parse(raw: String): MeshJoinPayload? {
            val text = raw.trim()
            if (!text.startsWith(PREFIX)) return null
            val rest = text.removePrefix(PREFIX)
            val colon = rest.indexOf(':')
            if (colon <= 0) return null
            val id = rest.substring(0, colon)
            val secretB64 = rest.substring(colon + 1)
            if (!id.matches(Regex("^[0-9a-fA-F]{16}$"))) return null
            val secret = try {
                Base64.getDecoder().decode(secretB64)
            } catch (_: IllegalArgumentException) {
                return null
            }
            if (secret.size != SECRET_BYTES) return null
            return MeshJoinPayload(id = id.lowercase(), secretB64 = secretB64)
        }
    }
}

/**
 * Pairing payload formats:
 *
 * - `zero-mesh:v1:<host>:<port>:<peer_id>:<join_payload>` — the QR string the
 *   Rust `zero-meshd` host prints (`join_payload` =
 *   `zero-join:v1:<id>:<secret_b64>`)
 * - `zero-mesh-pair:v1:<peer_id>?host=<host>&port=<port>&token=<join_token>`
 * - `zero-mesh-pair:v1:<peer_id>:<host>:<port>:<join_token>` (IPv4/hostname)
 * - `zero-android-pair:v2:<peer_id>?host=…&port=…&token=…`
 * - `zero-android-pair:v1:<offer_id>:<secret>` (legacy Rust QR, LAN endpoint
 *   typed by hand)
 * - the `pairing json:` line the daemon prints, via [MeshPairingCodec.parsePairingJson]
 *
 * The short code (four Crockford groups) is a human reference only and is
 * never sufficient to pair.
 */
object MeshPairingCodec {
    private const val MESH_PREFIX = "zero-mesh-pair:v1:"
    private const val RUST_QR_PREFIX = "zero-mesh:v1:"
    private const val ANDROID_V1 = "zero-android-pair:v1:"
    private const val ANDROID_V2 = "zero-android-pair:v2:"

    fun parseQr(raw: String): PairingParse {
        // Tolerate the daemon's `qr: ` label when a whole output line is pasted.
        val text = raw.trim().removePrefix("qr:").trim()
        if (text.isEmpty()) return PairingParse.Error(ZeroError.INVALID_INPUT, "the QR payload is empty")
        if (text.length > 4096) return PairingParse.Error(ZeroError.LIMIT_EXCEEDED, "the QR payload is too long")

        return when {
            text.startsWith(RUST_QR_PREFIX) -> parseRustQr(text.removePrefix(RUST_QR_PREFIX))
            text.startsWith(MESH_PREFIX) -> parseEndpointForm(text.removePrefix(MESH_PREFIX), "zero-mesh")
            text.startsWith(ANDROID_V2) -> parseEndpointForm(text.removePrefix(ANDROID_V2), "zero-android-v2")
            text.startsWith(ANDROID_V1) -> parseLegacy(text.removePrefix(ANDROID_V1))
            else -> PairingParse.Error(
                ZeroError.INVALID_INPUT,
                "this is not a Zero mesh pairing code",
            )
        }
    }

    /**
     * Parse the `pairing json:` line a `zero-meshd` host prints at startup:
     * `{"host":…,"port":…,"peer_id":…,"join_payload":…,"public_key_b64":…,"protocol":1}`.
     *
     * The line may carry its `pairing json:` prefix or be the bare JSON object.
     * `host`, `port`, and `join_payload` are required; `peer_id` is optional in
     * the JSON but is always present in the daemon's output.
     */
    fun parsePairingJson(raw: String): PairingParse {
        val text = raw.trim()
        if (text.isEmpty()) return PairingParse.Error(ZeroError.INVALID_INPUT, "the pairing JSON is empty")
        if (text.length > 4096) return PairingParse.Error(ZeroError.LIMIT_EXCEEDED, "the pairing JSON is too long")
        val body = if (text.startsWith("pairing json:")) {
            text.removePrefix("pairing json:").trim()
        } else {
            text
        }
        val obj = try {
            ZeroJson.parseToJsonElement(body) as? JsonObject
        } catch (_: Exception) {
            null
        } ?: return PairingParse.Error(ZeroError.INVALID_INPUT, "the pairing JSON is malformed")
        val host = obj.str("host")
            ?: return PairingParse.Error(ZeroError.INVALID_INPUT, "the pairing JSON has no host")
        val port = obj.anyPrim("port")?.toIntOrNull()
            ?: return PairingParse.Error(ZeroError.INVALID_INPUT, "the pairing JSON has no valid port")
        val join = obj.str("join_payload")
            ?: return PairingParse.Error(ZeroError.INVALID_INPUT, "the pairing JSON has no join payload")
        if (MeshJoinPayload.parse(join) == null) {
            return PairingParse.Error(ZeroError.INVALID_INPUT, "the pairing JSON join payload is malformed")
        }
        return build(obj.str("peer_id"), host, port, join, null)
    }

    /**
     * The `zero-meshd` host QR:
     * `<host>:<port>:<peer_id>:zero-join:v1:<id>:<secret_b64>`.
     *
     * The join payload contains colons itself, so it is cut at the last
     * `zero-join:v1:` marker. An IPv6 host is ambiguous in this colon form and
     * is refused with a pointer to the pairing JSON, whose fields are explicit.
     */
    private fun parseRustQr(body: String): PairingParse {
        val joinAt = body.lastIndexOf(MeshJoinPayload.PREFIX)
        if (joinAt <= 0) {
            return PairingParse.Error(ZeroError.INVALID_INPUT, "the host QR carries no zero-join token")
        }
        val joinToken = body.substring(joinAt)
        if (MeshJoinPayload.parse(joinToken) == null) {
            return PairingParse.Error(ZeroError.INVALID_INPUT, "the host QR join token is malformed")
        }
        val head = body.substring(0, joinAt).trimEnd(':')
        val parts = head.split(':')
        if (parts.size != 3) {
            return PairingParse.Error(
                ZeroError.INVALID_INPUT,
                "the host QR needs <host>:<port>:<peer_id> before the join token; use the pairing JSON for IPv6",
            )
        }
        val port = parts[1].toIntOrNull()
            ?: return PairingParse.Error(ZeroError.INVALID_INPUT, "the host QR has no valid port")
        return build(parts[2], parts[0], port, joinToken, null)
    }

    private fun parseEndpointForm(body: String, format: String): PairingParse {
        val peerAndQuery = body.split('?', limit = 2)
        if (peerAndQuery.size != 2) {
            // Colon form: peer:host:port:token. Reject IPv6 hosts here; use the
            // query form (which is what this app renders).
            val parts = body.split(':')
            if (parts.size < 4) {
                return PairingParse.Error(ZeroError.INVALID_INPUT, "pairing code is missing host, port, or token")
            }
            val token = parts.last()
            val port = parts[parts.size - 2].toIntOrNull()
                ?: return PairingParse.Error(ZeroError.INVALID_INPUT, "pairing code has no valid port")
            val peerId = parts.first()
            val host = parts.subList(1, parts.size - 2).joinToString(":")
            return build(peerId, host, port, token, null)
        }
        val peerId = peerAndQuery[0].ifBlank { null }
        val query = parseQuery(peerAndQuery[1])
        val host = query["host"] ?: return PairingParse.Error(ZeroError.INVALID_INPUT, "pairing code has no host")
        val port = query["port"]?.toIntOrNull()
            ?: return PairingParse.Error(ZeroError.INVALID_INPUT, "pairing code has no valid port")
        val token = query["token"] ?: query["secret"]
            ?: return PairingParse.Error(ZeroError.INVALID_INPUT, "pairing code has no join token")
        return build(peerId, host, port, token, null)
    }

    private fun parseLegacy(body: String): PairingParse {
        val parts = body.split(':', limit = 2)
        if (parts.size != 2) {
            return PairingParse.Error(ZeroError.INVALID_INPUT, "legacy pairing code is malformed")
        }
        val offerId = parts[0].ifBlank { null }
        val token = normalizeToken(parts[1])
            ?: return PairingParse.Error(ZeroError.INVALID_INPUT, "legacy pairing secret is malformed")
        return PairingParse.NeedsEndpoint(
            peerId = null,
            joinToken = token,
            offerId = offerId,
        )
    }

    fun parseManual(hostPort: String, token: String, peerId: String? = null): PairingParse {
        val endpoint = try {
            MeshEndpoint.parse(hostPort)
        } catch (e: ZeroError) {
            return PairingParse.Error(e.code, e.message)
        } catch (e: IllegalArgumentException) {
            return PairingParse.Error(ZeroError.INVALID_INPUT, e.message ?: "invalid host:port")
        }
        return build(peerId, endpoint.host, endpoint.port, token, null)
    }

    private fun build(
        peerId: String?,
        host: String,
        port: Int,
        token: String,
        offerId: String?,
    ): PairingParse {
        val endpoint = try {
            MeshEndpoint(MeshEndpoint.normalizeHost(host), port)
        } catch (e: ZeroError) {
            return PairingParse.Error(e.code, e.message)
        } catch (e: IllegalArgumentException) {
            return PairingParse.Error(ZeroError.INVALID_INPUT, e.message ?: "invalid endpoint")
        }
        val normalizedToken = normalizeToken(token)
            ?: return PairingParse.Error(ZeroError.INVALID_INPUT, "join token is malformed")
        val normalizedPeer = peerId?.trim()?.ifBlank { null }?.let {
            if (it.length > 128 || it.any { ch -> ch.code < 0x21 || ch.code == 0x7f }) {
                return PairingParse.Error(ZeroError.INVALID_INPUT, "peer id is malformed")
            }
            it
        }
        return PairingParse.Ok(
            MeshPairing(
                peerId = normalizedPeer,
                endpoint = endpoint,
                joinToken = normalizedToken,
                offerId = offerId,
            ),
        )
    }

    /**
     * A join token is one of:
     *
     * - a `zero-join:v1:<id>:<secret_b64>` payload (what a `zero-meshd` QR or
     *   pairing JSON carries),
     * - the 64-hex Android pairing secret, or
     * - a base64 join-token secret (at least 16 bytes / 22 characters).
     *
     * Separators and case are ignored for the hex form.
     */
    fun normalizeToken(raw: String): String? {
        // A zero-join payload is kept verbatim: stripping grouping hyphens
        // first would mangle the `zero-join:v1:` prefix itself.
        val trimmed = raw.trim()
        if (trimmed.isEmpty() || trimmed.length > 512) return null
        if (trimmed.startsWith(MeshJoinPayload.PREFIX)) {
            return if (MeshJoinPayload.parse(trimmed) != null) trimmed else null
        }
        val compact = trimmed.replace(Regex("[\\s-]"), "")
        if (compact.isEmpty() || compact.length > 512) return null
        if (compact.matches(Regex("^[0-9a-fA-F]{64}$"))) return compact.lowercase()
        // A base64 join-token secret is at least 16 bytes (22 chars). This also
        // keeps a 16-character Crockford short code from being mistaken for a
        // credential.
        if (compact.length < 22) return null
        if (!compact.matches(Regex("^[A-Za-z0-9+/=_\\-]+$"))) return null
        return compact
    }

    /** Normalize a four-group Crockford short code. It is not a credential. */
    fun normalizeShortCode(raw: String): String? {
        val compact = raw.uppercase().replace(Regex("[^0-9A-Z]"), "")
            .replace('O', '0')
            .replace('I', '1')
            .replace('L', '1')
        if (compact.length != 16) return null
        if (compact.any { it !in "0123456789ABCDEFGHJKMNPQRSTVWXYZ" }) return null
        return compact.chunked(4).joinToString("-")
    }

    fun isShortCode(raw: String): Boolean = normalizeShortCode(raw) != null

    fun encode(pairing: MeshPairing): String {
        val peer = pairing.peerId?.let { URLEncoder.encode(it, StandardCharsets.UTF_8) }.orEmpty()
        val query = buildString {
            append("host=").append(URLEncoder.encode(pairing.endpoint.host, StandardCharsets.UTF_8))
            append("&port=").append(pairing.endpoint.port)
            append("&token=").append(URLEncoder.encode(pairing.joinToken, StandardCharsets.UTF_8))
        }
        return "$MESH_PREFIX$peer?$query"
    }

    private fun parseQuery(raw: String): Map<String, String> =
        raw.split('&').mapNotNull { part ->
            val idx = part.indexOf('=')
            if (idx <= 0) return@mapNotNull null
            val key = URLDecoder.decode(part.substring(0, idx), StandardCharsets.UTF_8)
            val value = URLDecoder.decode(part.substring(idx + 1), StandardCharsets.UTF_8)
            key to value
        }.toMap()

    /** A quoted string field, or null (the daemon quotes its JSON strings). */
    private fun JsonObject.str(name: String): String? =
        (this[name] as? JsonPrimitive)?.takeIf { it.isString }?.content

    /** Any primitive's raw content — the daemon emits real numbers and booleans. */
    private fun JsonObject.anyPrim(name: String): String? =
        (this[name] as? JsonPrimitive)?.content
}
