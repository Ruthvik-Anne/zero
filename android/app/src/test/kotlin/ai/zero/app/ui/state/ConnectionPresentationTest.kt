package ai.zero.app.ui.state

import ai.zero.core.model.ConnectionState
import ai.zero.core.model.ZeroError
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ConnectionPresentationTest {
    @Test
    fun idle_and_disconnected_are_offline() {
        assertEquals(BannerKind.Offline, ConnectionPresentation.bannerFor(ConnectionState.Idle).kind)
        assertEquals(
            BannerKind.Offline,
            ConnectionPresentation.bannerFor(ConnectionState.Disconnected("closed")).kind,
        )
    }

    @Test
    fun connecting_and_handshaking_show_connecting() {
        assertEquals(
            BannerKind.Connecting,
            ConnectionPresentation.bannerFor(ConnectionState.Connecting("10.0.0.2:7777", 0)).kind,
        )
        assertEquals(
            BannerKind.Connecting,
            ConnectionPresentation.bannerFor(ConnectionState.Handshaking("10.0.0.2:7777", 0)).kind,
        )
    }

    @Test
    fun waiting_and_connected_are_distinct() {
        assertEquals(
            BannerKind.Waiting,
            ConnectionPresentation.bannerFor(ConnectionState.WaitingForApproval("h:1", "pending")).kind,
        )
        val connected = ConnectionPresentation.bannerFor(
            ConnectionState.Connected("h:1", "peer-1", 7),
        )
        assertEquals(BannerKind.Connected, connected.kind)
        assertEquals("h:1", connected.detail)
    }

    @Test
    fun reconnecting_carries_attempt_and_delay() {
        val banner = ConnectionPresentation.bannerFor(ConnectionState.Reconnecting(3, 2_000, "timeout"))
        assertEquals(BannerKind.Reconnecting, banner.kind)
        assertEquals(3, banner.attempt)
        assertEquals(2_000, banner.retryInMs)
    }

    @Test
    fun a_denied_or_mismatched_peer_is_terminal_denied_not_offline() {
        assertEquals(
            BannerKind.Denied,
            ConnectionPresentation.bannerFor(
                ConnectionState.Failed(ZeroError.DENIED_BY_PEER, "bad token"),
            ).kind,
        )
        assertEquals(
            BannerKind.Denied,
            ConnectionPresentation.bannerFor(
                ConnectionState.Failed(ZeroError.PEER_MISMATCH, "wrong peer"),
            ).kind,
        )
        assertEquals(
            BannerKind.Offline,
            ConnectionPresentation.bannerFor(
                ConnectionState.Failed(ZeroError.TIMEOUT, "no answer"),
            ).kind,
        )
    }

    @Test
    fun pairing_stage_never_reports_connected_on_a_failure() {
        assertEquals(PairingStage.Idle, PairingPresentation.stageFor(ConnectionState.Idle))
        assertEquals(
            PairingStage.WaitingForApproval,
            PairingPresentation.stageFor(ConnectionState.WaitingForApproval("h:1", "pending")),
        )
        assertEquals(
            PairingStage.Connected,
            PairingPresentation.stageFor(ConnectionState.Connected("h:1", "p", 1)),
        )
        assertEquals(
            PairingStage.Denied,
            PairingPresentation.stageFor(ConnectionState.Failed(ZeroError.DENIED_BY_PEER, "no")),
        )
        assertEquals(
            PairingStage.Error,
            PairingPresentation.stageFor(ConnectionState.Failed(ZeroError.TIMEOUT, "timeout")),
        )
        assertFalse(
            PairingPresentation.stageFor(ConnectionState.Failed(ZeroError.TIMEOUT, "timeout")) ==
                PairingStage.Connected,
        )
        assertTrue(PairingPresentation.stageFor(ConnectionState.Connecting("h:1", 0)) == PairingStage.Connecting)
    }
}
