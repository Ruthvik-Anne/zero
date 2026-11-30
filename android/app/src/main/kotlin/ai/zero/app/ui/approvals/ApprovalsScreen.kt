package ai.zero.app.ui.approvals

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowBack
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import ai.zero.app.R
import ai.zero.app.ui.components.ConnectionBanner
import ai.zero.app.ui.components.MessageState
import ai.zero.app.ui.components.SecureScreen
import ai.zero.app.ui.state.ApprovalActions
import ai.zero.app.ui.state.ApprovalPhase
import ai.zero.core.model.ApprovalChallenge
import ai.zero.core.model.ConnectionState
import ai.zero.core.security.Redaction
import kotlinx.coroutines.delay

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ApprovalsScreen(viewModel: ApprovalsViewModel, onBack: () -> Unit) {
    SecureScreen()
    val approvals by viewModel.approvals.collectAsState()
    val handled by viewModel.handled.collectAsState()
    val sending by viewModel.sending.collectAsState()
    val connection by viewModel.connection.collectAsState()
    val snackbar = remember { SnackbarHostState() }
    var confirm by remember { mutableStateOf<ApprovalChallenge?>(null) }

    val acceptedLabel = stringResource(R.string.approval_sent)
    LaunchedEffect(Unit) {
        viewModel.feedback.collect { feedback ->
            when (feedback) {
                ApprovalFeedback.Accepted -> snackbar.showSnackbar(acceptedLabel)
                is ApprovalFeedback.Rejected -> snackbar.showSnackbar(feedback.message)
            }
        }
    }

    Scaffold(
        snackbarHost = { SnackbarHost(snackbar) },
        topBar = {
            TopAppBar(
                title = { Text(stringResource(R.string.approvals_title)) },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(
                            Icons.Filled.ArrowBack,
                            contentDescription = stringResource(R.string.action_back),
                        )
                    }
                },
            )
        },
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding),
        ) {
            ConnectionBanner(connection)
            if (approvals.isEmpty()) {
                MessageState(
                    title = stringResource(R.string.approvals_empty),
                    body = stringResource(R.string.approvals_empty_body),
                )
            } else {
                LazyColumn(
                    modifier = Modifier.fillMaxSize(),
                    contentPadding = androidx.compose.foundation.layout.PaddingValues(16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    items(approvals, key = { it.id }) { challenge ->
                        ApprovalCard(
                            challenge = challenge,
                            handled = handled.contains(challenge.id),
                            sending = sending.contains(challenge.id),
                            connected = connection is ConnectionState.Connected,
                            onAllow = { confirm = challenge },
                            onDeny = { viewModel.respond(challenge, allow = false) },
                        )
                    }
                }
            }
        }
    }

    val target = confirm
    if (target != null) {
        AlertDialog(
            onDismissRequest = { confirm = null },
            title = { Text(stringResource(R.string.approval_confirm_allow_title)) },
            text = { Text(stringResource(R.string.approval_confirm_allow_body)) },
            confirmButton = {
                Button(
                    onClick = {
                        confirm = null
                        viewModel.respond(target, allow = true)
                    },
                ) { Text(stringResource(R.string.action_allow)) }
            },
            dismissButton = {
                TextButton(onClick = { confirm = null }) { Text(stringResource(R.string.action_cancel)) }
            },
        )
    }
}

@Composable
private fun ApprovalCard(
    challenge: ApprovalChallenge,
    handled: Boolean,
    sending: Boolean,
    connected: Boolean,
    onAllow: () -> Unit,
    onDeny: () -> Unit,
) {
    var now by remember(challenge.id) { mutableLongStateOf(System.currentTimeMillis()) }
    LaunchedEffect(challenge.id, handled) {
        while (!handled) {
            delay(1_000)
            now = System.currentTimeMillis()
        }
    }
    val state = ApprovalActions.stateFor(
        expiresMs = challenge.expiresMs,
        nowMs = now,
        handled = handled,
        sending = sending,
    )
    val actionable = state.isActionable && connected

    Card(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    text = challenge.title ?: stringResource(R.string.approval_digest, Redaction.digestPrefix(challenge.digest)),
                    style = MaterialTheme.typography.titleMedium,
                    modifier = Modifier.weight(1f),
                )
                if (state.isTerminal) {
                    Spacer(Modifier.width(8.dp))
                    Surface(
                        shape = MaterialTheme.shapes.small,
                        color = MaterialTheme.colorScheme.surfaceVariant,
                    ) {
                        Text(
                            text = stringResource(
                                if (state.phase == ApprovalPhase.Expired) {
                                    R.string.approval_expired
                                } else {
                                    R.string.approval_handled
                                },
                            ),
                            style = MaterialTheme.typography.labelMedium,
                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
                        )
                    }
                }
            }
            Text(
                text = stringResource(R.string.approval_digest, Redaction.digestPrefix(challenge.digest)),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            val risk = challenge.risk
            if (risk != null) {
                Text(
                    text = stringResource(R.string.approval_risk, risk),
                    style = MaterialTheme.typography.bodySmall,
                )
            }
            val session = challenge.session
            if (session != null) {
                Text(
                    text = stringResource(R.string.approval_session, session),
                    style = MaterialTheme.typography.bodySmall,
                )
            }
            Text(
                text = if (state.isTerminal) {
                    stringResource(
                        if (state.phase == ApprovalPhase.Expired) R.string.approval_expired else R.string.approval_handled,
                    )
                } else {
                    stringResource(R.string.approval_expires, ApprovalActions.countdown(state.secondsRemaining))
                },
                style = MaterialTheme.typography.labelMedium,
                color = if (state.phase == ApprovalPhase.Expired) {
                    MaterialTheme.colorScheme.error
                } else {
                    MaterialTheme.colorScheme.primary
                },
            )
            Row(
                modifier = Modifier.fillMaxWidth().padding(top = 4.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Button(
                    onClick = onAllow,
                    enabled = actionable,
                    modifier = Modifier.weight(1f),
                ) {
                    Text(stringResource(R.string.action_allow))
                }
                OutlinedButton(
                    onClick = onDeny,
                    enabled = actionable,
                    modifier = Modifier.weight(1f),
                ) {
                    Text(stringResource(R.string.action_deny))
                }
            }
            if (!connected) {
                Box(Modifier.fillMaxWidth(), contentAlignment = Alignment.CenterStart) {
                    Text(
                        text = stringResource(R.string.banner_offline),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }
    }
}
