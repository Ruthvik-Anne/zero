package ai.zero.app.ui.state

import ai.zero.core.model.ConnectionState
import ai.zero.core.model.ZeroError

/** The connection banner the UI shows on every mesh screen. It carries no
 * user-facing prose so it can be unit-tested without Android resources. */
enum class BannerKind { Hidden, Connecting, Waiting, Reconnecting, Denied, Offline, Connected }

data class ConnectionBanner(
    val kind: BannerKind,
    val detail: String? = null,
    val attempt: Int = 0,
    val retryInMs: Long = 0,
) {
    val isVisible: Boolean get() = kind != BannerKind.Hidden
}

object ConnectionPresentation {
    fun bannerFor(state: ConnectionState): ConnectionBanner = when (state) {
        is ConnectionState.Idle -> ConnectionBanner(BannerKind.Offline)
        is ConnectionState.Connecting -> ConnectionBanner(BannerKind.Connecting, state.endpoint, state.attempt)
        is ConnectionState.Handshaking -> ConnectionBanner(BannerKind.Connecting, state.endpoint, state.attempt)
        is ConnectionState.WaitingForApproval -> ConnectionBanner(BannerKind.Waiting, state.endpoint)
        is ConnectionState.Connected -> ConnectionBanner(BannerKind.Connected, state.endpoint)
        is ConnectionState.Reconnecting ->
            ConnectionBanner(BannerKind.Reconnecting, state.reason, state.attempt, state.delayMs)
        is ConnectionState.Failed ->
            if (state.code == ZeroError.DENIED_BY_PEER || state.code == ZeroError.PEER_MISMATCH) {
                ConnectionBanner(BannerKind.Denied, state.message)
            } else {
                ConnectionBanner(BannerKind.Offline, state.message)
            }
        is ConnectionState.Disconnected -> ConnectionBanner(BannerKind.Offline, state.reason)
    }
}

enum class PairingStage { Idle, Connecting, WaitingForApproval, Connected, Denied, Error }

object PairingPresentation {
    fun stageFor(state: ConnectionState): PairingStage = when (state) {
        is ConnectionState.Idle, is ConnectionState.Disconnected -> PairingStage.Idle
        is ConnectionState.Connecting, is ConnectionState.Handshaking -> PairingStage.Connecting
        is ConnectionState.WaitingForApproval -> PairingStage.WaitingForApproval
        is ConnectionState.Connected -> PairingStage.Connected
        is ConnectionState.Reconnecting -> PairingStage.Connecting
        is ConnectionState.Failed ->
            if (state.code == ZeroError.DENIED_BY_PEER || state.code == ZeroError.PEER_MISMATCH) {
                PairingStage.Denied
            } else {
                PairingStage.Error
            }
    }
}
