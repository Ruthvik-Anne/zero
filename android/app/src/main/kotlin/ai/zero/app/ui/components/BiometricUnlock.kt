package ai.zero.app.ui.components

import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity

/**
 * Biometric / device-credential gate for pairing.
 *
 * BIOMETRIC_WEAK covers face and fingerprint; DEVICE_CREDENTIAL keeps the gate
 * usable on a device without a fingerprint enrolled. If neither is configured
 * the caller must refuse to reveal or unlock the token form.
 */
object BiometricUnlock {
    enum class Availability { Ready, NoHardware, NotEnrolled, Unavailable }

    private val combined =
        BiometricManager.Authenticators.BIOMETRIC_WEAK or
            BiometricManager.Authenticators.DEVICE_CREDENTIAL

    private fun allowedAuthenticators(activity: FragmentActivity): Int {
        val manager = BiometricManager.from(activity)
        val candidates = intArrayOf(
            combined,
            BiometricManager.Authenticators.BIOMETRIC_WEAK,
            BiometricManager.Authenticators.DEVICE_CREDENTIAL,
        )
        for (candidate in candidates) {
            val result = try {
                manager.canAuthenticate(candidate)
            } catch (_: Exception) {
                BiometricManager.BIOMETRIC_ERROR_UNSUPPORTED
            }
            if (result == BiometricManager.BIOMETRIC_SUCCESS) {
                return candidate
            }
        }
        return combined
    }

    fun availability(activity: FragmentActivity): Availability {
        val manager = BiometricManager.from(activity)
        val result = try {
            manager.canAuthenticate(allowedAuthenticators(activity))
        } catch (_: Exception) {
            BiometricManager.BIOMETRIC_ERROR_UNSUPPORTED
        }
        return when (result) {
            BiometricManager.BIOMETRIC_SUCCESS -> Availability.Ready
            BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE -> Availability.NoHardware
            BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED -> Availability.NotEnrolled
            else -> Availability.Unavailable
        }
    }

    fun authenticate(
        activity: FragmentActivity,
        title: String,
        subtitle: String,
        onSuccess: () -> Unit,
        onFailure: (String) -> Unit,
    ) {
        if (availability(activity) != Availability.Ready) {
            onFailure("unavailable")
            return
        }
        val allowed = allowedAuthenticators(activity)
        val prompt = BiometricPrompt(
            activity,
            ContextCompat.getMainExecutor(activity),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    onSuccess()
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    onFailure(errString.toString())
                }

                override fun onAuthenticationFailed() {
                    // A single bad frame is not terminal; the prompt stays open.
                }
            },
        )
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .setSubtitle(subtitle)
            .setAllowedAuthenticators(allowed)
            .build()
        prompt.authenticate(info)
    }
}
