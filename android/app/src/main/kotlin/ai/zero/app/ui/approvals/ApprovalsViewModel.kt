package ai.zero.app.ui.approvals

import android.content.Context
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import ai.zero.app.R
import ai.zero.app.mesh.ZeroGateway
import ai.zero.core.model.ApprovalChallenge
import ai.zero.core.model.ZeroError
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

sealed interface ApprovalFeedback {
    data object Accepted : ApprovalFeedback
    data class Rejected(val message: String) : ApprovalFeedback
}

class ApprovalsViewModel(
    private val appContext: Context,
    private val gateway: ZeroGateway,
) : ViewModel() {
    val approvals: StateFlow<List<ApprovalChallenge>> = gateway.approvals
    val connection = gateway.connection

    private val _handled = MutableStateFlow<Set<String>>(emptySet())
    val handled: StateFlow<Set<String>> = _handled.asStateFlow()

    private val _sending = MutableStateFlow<Set<String>>(emptySet())
    val sending: StateFlow<Set<String>> = _sending.asStateFlow()

    private val _feedback = MutableSharedFlow<ApprovalFeedback>(extraBufferCapacity = 8)
    val feedback: SharedFlow<ApprovalFeedback> = _feedback.asSharedFlow()

    fun respond(challenge: ApprovalChallenge, allow: Boolean) {
        if (_sending.value.contains(challenge.id) || _handled.value.contains(challenge.id)) return
        _sending.update { it + challenge.id }
        viewModelScope.launch {
            try {
                val receipt = gateway.decideApproval(challenge, allow)
                if (receipt.accepted) {
                    _handled.update { it + challenge.id }
                    gateway.markApprovalHandled(challenge.id)
                    _feedback.emit(ApprovalFeedback.Accepted)
                } else {
                    _feedback.emit(
                        ApprovalFeedback.Rejected(
                            receipt.message ?: appContext.getString(R.string.approval_send_failed_generic),
                        ),
                    )
                }
            } catch (e: ZeroError) {
                if (e.code == ZeroError.APPROVAL_RESOLVED) {
                    _handled.update { it + challenge.id }
                    gateway.markApprovalHandled(challenge.id)
                }
                _feedback.emit(ApprovalFeedback.Rejected(e.message))
            } catch (e: Exception) {
                _feedback.emit(
                    ApprovalFeedback.Rejected(
                        e.message ?: appContext.getString(R.string.approval_send_failed_generic),
                    ),
                )
            } finally {
                _sending.update { it - challenge.id }
            }
        }
    }
}
