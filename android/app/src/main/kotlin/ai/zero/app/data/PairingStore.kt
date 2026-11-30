package ai.zero.app.data

import ai.zero.core.mesh.MeshIdentity
import ai.zero.core.pairing.MeshEndpoint
import ai.zero.core.pairing.MeshPairing
import java.util.Base64

data class PairedHost(
    val peerId: String?,
    val endpoint: MeshEndpoint,
    val joinToken: String,
)

/**
 * The paired peer, join token, and device seed. Everything here is encrypted at
 * rest through [SecurePrefs]; the seed is the Ed25519 private key, so it never
 * appears in a plain preference file.
 */
class PairingStore(private val secure: SecurePrefs) {
    fun paired(): PairedHost? {
        val host = secure.getString(KEY_HOST) ?: return null
        val port = secure.getString(KEY_PORT)?.toIntOrNull() ?: return null
        val token = secure.getString(KEY_TOKEN) ?: return null
        val endpoint = try {
            MeshEndpoint(host, port)
        } catch (_: IllegalArgumentException) {
            return null
        }
        if (token.isBlank()) return null
        return PairedHost(
            peerId = secure.getString(KEY_PEER_ID)?.ifBlank { null },
            endpoint = endpoint,
            joinToken = token,
        )
    }

    fun save(pairing: MeshPairing) {
        secure.putString(KEY_HOST, pairing.endpoint.host)
        secure.putString(KEY_PORT, pairing.endpoint.port.toString())
        secure.putString(KEY_TOKEN, pairing.joinToken)
        val peer = pairing.peerId
        if (peer.isNullOrBlank()) {
            secure.remove(KEY_PEER_ID)
        } else {
            secure.putString(KEY_PEER_ID, peer)
        }
    }

    fun clearPairing() {
        secure.remove(KEY_HOST)
        secure.remove(KEY_PORT)
        secure.remove(KEY_TOKEN)
        secure.remove(KEY_PEER_ID)
    }

    /**
     * The phone identity. The 32-byte Ed25519 seed is generated once and kept
     * encrypted; the public key and blake3 device id are derived on demand.
     */
    @Synchronized
    fun identity(): MeshIdentity {
        val stored = secure.getString(KEY_DEVICE_SEED)
        if (stored != null) {
            try {
                return MeshIdentity.fromSeed(Base64.getDecoder().decode(stored))
            } catch (_: Exception) {
                secure.remove(KEY_DEVICE_SEED)
            }
        }
        val generated = MeshIdentity.generate()
        secure.putString(KEY_DEVICE_SEED, Base64.getEncoder().encodeToString(generated.seed))
        return generated
    }

    fun deviceId(): String = identity().deviceId

    fun pushEndpoint(): String? = secure.getString(KEY_PUSH_ENDPOINT)?.ifBlank { null }

    fun setPushEndpoint(value: String) {
        secure.putString(KEY_PUSH_ENDPOINT, value)
    }

    fun clearPushEndpoint() {
        secure.remove(KEY_PUSH_ENDPOINT)
    }

    private companion object {
        const val KEY_HOST = "paired.host"
        const val KEY_PORT = "paired.port"
        const val KEY_TOKEN = "paired.join_token"
        const val KEY_PEER_ID = "paired.peer_id"
        const val KEY_DEVICE_SEED = "device.seed_b64"
        const val KEY_PUSH_ENDPOINT = "push.endpoint"
    }
}
