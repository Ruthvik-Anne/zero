package ai.zero.app.share

import android.content.Intent
import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import ai.zero.app.MainActivity
import ai.zero.app.R
import ai.zero.app.ZeroApplication
import ai.zero.app.ui.components.LoadingBox
import ai.zero.app.ui.components.MessageState
import ai.zero.app.ui.components.RetryBox
import ai.zero.app.ui.theme.ZeroTheme
import ai.zero.core.model.SessionSummary
import ai.zero.core.model.ShareKind
import ai.zero.core.share.ShareAttachment
import kotlinx.coroutines.delay
import android.view.WindowManager

/**
 * Exported ACTION_SEND target. It validates the shared item, lets the user pick
 * a session, and forwards it through the mesh repository. No content is stored
 * after the sheet closes.
 */
class ShareActivity : FragmentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        val app = application as ZeroApplication
        val incoming = intent?.let { Intent(it) }
        if (app.container.pairing.paired() != null) {
            ai.zero.app.service.SessionService.start(this)
        }
        setContent {
            ZeroTheme(app.container.settings.theme) {
                val vm: ShareViewModel = viewModel(
                    factory = viewModelFactory {
                        initializer { ShareViewModel(applicationContext, app.container.mesh, incoming ?: Intent()) }
                    },
                )
                val state by vm.state.collectAsState()
                ShareSheet(
                    state = state,
                    onSelect = vm::select,
                    onSend = vm::send,
                    onRetry = vm::retrySessions,
                    onClose = { finish() },
                    onPair = {
                        startActivity(Intent(this, MainActivity::class.java))
                        finish()
                    },
                )
            }
        }
    }
}

@Composable
private fun previewLabel(attachment: ShareAttachment?): String {
    if (attachment == null) return ""
    return when (attachment.kind) {
        ShareKind.Url -> stringResource(R.string.share_preview_link, attachment.url.orEmpty())
        ShareKind.Image -> stringResource(
            R.string.share_preview_image,
            attachment.mime,
            attachment.bytes.size,
        )
        ShareKind.Text -> stringResource(R.string.share_preview_text, attachment.bytes.size)
        ShareKind.File -> stringResource(
            R.string.share_preview_file,
            attachment.name ?: attachment.mime,
            attachment.bytes.size,
        )
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun ShareSheet(
    state: ShareUiState,
    onSelect: (String) -> Unit,
    onSend: () -> Unit,
    onRetry: () -> Unit,
    onClose: () -> Unit,
    onPair: () -> Unit,
) {
    LaunchedEffect(state.done) {
        if (state.done) {
            delay(900)
            onClose()
        }
    }
    Surface(
        modifier = Modifier.fillMaxSize().padding(12.dp),
        shape = MaterialTheme.shapes.extraLarge,
        tonalElevation = 3.dp,
    ) {
        Scaffold(
            topBar = {
                TopAppBar(
                    title = { Text(stringResource(R.string.share_title)) },
                    navigationIcon = {
                        IconButton(onClick = onClose) {
                            Icon(Icons.Filled.Close, contentDescription = stringResource(R.string.action_close))
                        }
                    },
                )
            },
        ) { padding ->
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(padding)
                    .padding(horizontal = 16.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                when {
                    state.loading -> LoadingBox(
                        modifier = Modifier.fillMaxWidth().padding(top = 24.dp),
                        label = stringResource(R.string.share_loading),
                    )
                    state.needsPairing -> {
                        MessageState(
                            title = stringResource(R.string.share_not_paired),
                            actionLabel = stringResource(R.string.share_pair_first),
                            onAction = onPair,
                        )
                    }
                    state.needsConnection -> {
                        MessageState(
                            title = stringResource(R.string.share_needs_connection),
                            actionLabel = stringResource(R.string.action_retry),
                            onAction = onRetry,
                        )
                    }
                    state.done -> {
                        MessageState(title = stringResource(R.string.share_done))
                    }
                    state.error != null && state.attachment == null -> {
                        MessageState(
                            title = stringResource(R.string.share_error, state.error.orEmpty()),
                        )
                    }
                    else -> {
                        Text(
                            text = stringResource(R.string.share_pick_session),
                            style = MaterialTheme.typography.titleMedium,
                        )
                        Text(
                            text = previewLabel(state.attachment),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 3,
                            overflow = TextOverflow.Ellipsis,
                        )
                        Text(
                            text = stringResource(R.string.share_pick_body),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        if (state.sessionsLoading) {
                            Box(Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
                                CircularProgressIndicator()
                            }
                        } else if (state.sessions.isEmpty()) {
                            RetryBox(
                                message = state.error ?: stringResource(R.string.sessions_empty_title),
                                onRetry = onRetry,
                            )
                        } else {
                            LazyColumn(
                                modifier = Modifier.fillMaxWidth().heightIn(max = 280.dp),
                                verticalArrangement = Arrangement.spacedBy(4.dp),
                            ) {
                                items(state.sessions, key = SessionSummary::id) { session ->
                                    Row(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .padding(vertical = 2.dp),
                                        verticalAlignment = Alignment.CenterVertically,
                                    ) {
                                        RadioButton(
                                            selected = state.selected == session.id,
                                            onClick = { onSelect(session.id) },
                                            modifier = Modifier.semantics {
                                                contentDescription = session.name.ifBlank { session.id }
                                            },
                                        )
                                        Text(
                                            text = session.name.ifBlank { session.id },
                                            style = MaterialTheme.typography.bodyLarge,
                                            maxLines = 2,
                                            overflow = TextOverflow.Ellipsis,
                                        )
                                    }
                                }
                            }
                        }
                        if (state.error != null) {
                            Text(
                                text = state.error,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.error,
                            )
                        }
                        Button(
                            onClick = onSend,
                            enabled = state.selected != null && !state.sending,
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            if (state.sending) {
                                CircularProgressIndicator(
                                    modifier = Modifier.padding(end = 8.dp).size(18.dp),
                                )
                            }
                            Text(
                                stringResource(
                                    if (state.sending) R.string.share_sending else R.string.share_send,
                                ),
                            )
                        }
                    }
                }
            }
        }
    }
}
