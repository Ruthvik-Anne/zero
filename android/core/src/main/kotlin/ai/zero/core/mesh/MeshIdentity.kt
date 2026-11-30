package ai.zero.core.mesh

import org.bouncycastle.crypto.generators.Ed25519KeyPairGenerator
import org.bouncycastle.crypto.params.Ed25519KeyGenerationParameters
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import java.security.SecureRandom
import java.util.Base64

/**
 * The phone's mesh identity. Device id is the blake3 hash of the Ed25519 public
 * key (64 lowercase hex), matching `zero-mesh::identity`.
 *
 * The protocol handshake sends the public key; the private seed never leaves
 * the encrypted store. The current mesh handshake does not yet sign the nonce
 * (the Rust listener track owns that step); this class only generates and
 * exposes the identity the shared handshake names.
 */
class MeshIdentity private constructor(
    val seed: ByteArray,
    val publicKey: ByteArray,
) {
    init {
        require(seed.size == 32) { "an Ed25519 seed is 32 bytes" }
        require(publicKey.size == 32) { "an Ed25519 public key is 32 bytes" }
    }

    val publicKeyB64: String = Base64.getEncoder().encodeToString(publicKey)
    val deviceId: String = Blake3.hex(publicKey)

    fun publicKeyBase64(): String = publicKeyB64
    fun seedBase64(): String = Base64.getEncoder().encodeToString(seed)

    companion object {
        fun generate(random: SecureRandom = SecureRandom()): MeshIdentity {
            val generator = Ed25519KeyPairGenerator()
            generator.init(Ed25519KeyGenerationParameters(random))
            val pair = generator.generateKeyPair()
            val priv = pair.private as Ed25519PrivateKeyParameters
            val pub = pair.public as Ed25519PublicKeyParameters
            return MeshIdentity(priv.encoded, pub.encoded)
        }

        fun fromSeed(seed: ByteArray): MeshIdentity {
            require(seed.size == 32) { "an Ed25519 seed is 32 bytes" }
            val priv = Ed25519PrivateKeyParameters(seed, 0)
            return MeshIdentity(seed.copyOf(), priv.generatePublicKey().encoded)
        }

        fun fromSeedBase64(value: String): MeshIdentity {
            val seed = Base64.getDecoder().decode(value)
            return fromSeed(seed)
        }
    }
}

/** Exponential full-jitter backoff, deterministic when [jitter] is injected. */
class Backoff(
    private val baseMs: Long = 500,
    private val maxMs: Long = 30_000,
    private val factor: Double = 2.0,
    private val jitter: (Long) -> Double = { cap -> Math.random() },
) {
    init {
        require(baseMs > 0) { "base must be positive" }
        require(maxMs >= baseMs) { "max must be at least base" }
        require(factor > 1.0) { "factor must be greater than one" }
    }

    fun delayFor(attempt: Int): Long {
        require(attempt >= 0) { "attempt must be non-negative" }
        val exponent = attempt.coerceAtMost(30)
        val raw = (baseMs * Math.pow(factor, exponent.toDouble())).toLong()
        val cap = raw.coerceIn(baseMs, maxMs)
        val fraction = jitter(cap).coerceIn(0.0, 1.0)
        return (cap * fraction).toLong().coerceAtLeast(0)
    }

    /** Capped delay with a jitter fraction injected in tests. */
    fun delayWith(attempt: Int, fraction: Double): Long {
        require(attempt >= 0)
        val raw = (baseMs * Math.pow(factor, attempt.coerceAtMost(30).toDouble())).toLong()
        val cap = raw.coerceIn(baseMs, maxMs)
        return (cap * fraction.coerceIn(0.0, 1.0)).toLong()
    }
}
