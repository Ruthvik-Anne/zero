package ai.zero.app.ui.transcript

import java.text.DateFormat
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowBack
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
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
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import ai.zero.app.R
import ai.zero.app.ui.components.ConnectionBanner
import ai.zero.app.ui.components.LoadingBox
import ai.zero.app.ui.components.RetryBox
import ai.zero.app.ui.state.ComposerActions
import ai.zero.core.model.ConnectionState
import ai.zero.core.model.DeliveryMode
import ai.zero.core.model.TranscriptEntry

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun TranscriptScreen(
    viewModel: TranscriptViewModel,
    onBack: () -> Unit,
) {
    val state by viewModel.state.collectAsState()
    val connection by viewModel.connection.collectAsState()
    val listState = rememberLazyListState()
    val snackbar = remember { SnackbarHostState() }
    var draft by rememberSaveable { mutableStateOf("") }

    val sentLabel = stringResource(R.string.composer_sent)
    val queuedLabel = stringResource(R.string.composer_queued)

    LaunchedEffect(Unit) {
        viewModel.feedback.collect { outcome ->
            when (outcome) {
                ComposerOutcome.Sent -> {
                    draft = ""
                    snackbar.showSnackbar(sentLabel)
                }
                ComposerOutcome.Queued -> {
                    draft = ""
                    snackbar.showSnackbar(queuedLabel)
                }
                is ComposerOutcome.Failed -> snackbar.showSnackbar(outcome.message)
            }
        }
    }

    LaunchedEffect(state.entries.size) {
        if (state.entries.isNotEmpty()) {
            listState.animateScrollToItem(state.entries.lastIndex)
        }
    }

    val actions = ComposerActions.forSession(
        connected = connection is ConnectionState.Connected,
        textNonBlank = draft.isNotBlank(),
        busy = state.sending,
        hasSession = true,
    )

    Scaffold(
        snackbarHost = { SnackbarHost(snackbar) },
        topBar = {
            TopAppBar(
                title = {
                    Text(
                        text = viewModel.sessionName.ifBlank { stringResource(R.string.transcript_title) },
                        maxLines = 1,
                    )
                },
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
                .padding(padding)
                .imePadding(),
        ) {
            ConnectionBanner(connection)
            Box(modifier = Modifier.weight(1f)) {
                when {
                    state.loading && state.entries.isEmpty() -> {
                        LoadingBox(
                            modifier = Modifier.align(Alignment.Center),
                            label = stringResource(R.string.transcript_loading),
                        )
                    }
                    state.error != null && state.entries.isEmpty() -> {
                        RetryBox(
                            message = stringResource(R.string.transcript_error, state.error.orEmpty()),
                            onRetry = viewModel::reload,
                            modifier = Modifier.align(Alignment.Center),
                        )
                    }
                    state.entries.isEmpty() -> {
                        Text(
                            text = stringResource(R.string.transcript_empty),
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            textAlign = TextAlign.Center,
                            modifier = Modifier.align(Alignment.Center).padding(24.dp),
                        )
                    }
                    else -> {
                        LazyColumn(
                            state = listState,
                            modifier = Modifier.fillMaxSize(),
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 10.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            if (state.nextCursor != null) {
                                item {
                                    Box(Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
                                        TextButton(
                                            onClick = viewModel::loadMore,
                                            enabled = !state.loadingMore,
                                        ) {
                                            if (state.loadingMore) {
                                                CircularProgressIndicator(modifier = Modifier.size(16.dp))
                                                Spacer(Modifier.width(8.dp))
                                            }
                                            Text(stringResource(R.string.transcript_load_more))
                                        }
                                    }
                                }
                            }
                            items(state.entries, key = { entry -> entry.id.ifBlank { entry.cursor } }) { entry ->
                                EntryBubble(entry)
                            }
                        }
                    }
                }
            }

            if (state.error != null && state.entries.isNotEmpty()) {
                Text(
                    text = state.error.orEmpty(),
                    color = MaterialTheme.colorScheme.error,
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp),
                )
            }

            HorizontalDivider()
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .navigationBarsPadding()
                    .padding(horizontal = 12.dp, vertical = 8.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                OutlinedTextField(
                    value = draft,
                    onValueChange = { draft = it },
                    label = { Text(stringResource(R.string.composer_label)) },
                    placeholder = { Text(stringResource(R.string.composer_hint)) },
                    minLines = 1,
                    maxLines = 4,
                    enabled = !state.sending,
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    Button(
                        onClick = { viewModel.send(draft, DeliveryMode.FollowUp) },
                        enabled = actions.promptEnabled,
                        modifier = Modifier.weight(1f),
                    ) {
                        Text(stringResource(R.string.composer_prompt))
                    }
                    OutlinedButton(
                        onClick = { viewModel.send(draft, DeliveryMode.Steer) },
                        enabled = actions.steerEnabled,
                        modifier = Modifier.weight(1f),
                    ) {
                        Text(stringResource(R.string.composer_steer))
                    }
                    OutlinedButton(
                        onClick = { viewModel.send(draft, DeliveryMode.Queue) },
                        enabled = actions.queueEnabled,
                        modifier = Modifier.weight(1f),
                    ) {
                        Text(stringResource(R.string.composer_queue))
                    }
                }
                OutlinedButton(
                    onClick = viewModel::cancelTurn,
                    enabled = actions.cancelEnabled,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(stringResource(R.string.composer_cancel))
                }
                if (actions.showOfflineHint) {
                    Text(
                        text = stringResource(R.string.composer_offline),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                if (state.sending) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        CircularProgressIndicator(modifier = Modifier.size(14.dp))
                        Spacer(Modifier.width(8.dp))
                        Text(stringResource(R.string.share_sending), style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
        }
    }
}

@Composable
private fun EntryBubble(entry: TranscriptEntry) {
    val isUser = entry.role.equals("user", ignoreCase = true)
    val isSystem = entry.role.equals("system", ignoreCase = true)
    val alignment = when {
        isSystem -> Alignment.Center
        isUser -> Alignment.CenterEnd
        else -> Alignment.CenterStart
    }
    val container = when {
        isSystem -> MaterialTheme.colorScheme.surfaceVariant
        isUser -> MaterialTheme.colorScheme.primaryContainer
        else -> MaterialTheme.colorScheme.surfaceVariant
    }
    val label = when {
        isSystem -> stringResource(R.string.transcript_role_system)
        isUser -> stringResource(R.string.transcript_role_user)
        else -> stringResource(R.string.transcript_role_assistant)
    }
    Box(modifier = Modifier.fillMaxWidth(), contentAlignment = alignment) {
        Surface(
            color = container,
            shape = RoundedCornerShape(14.dp),
            modifier = Modifier.fillMaxWidth(if (isSystem) 0.9f else 0.82f),
        ) {
            Column(modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        text = label,
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    if (entry.atMs > 0) {
                        Spacer(Modifier.width(8.dp))
                        Text(
                            text = DateFormat.getTimeInstance(DateFormat.SHORT).format(entry.atMs),
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
                Spacer(Modifier.height(2.dp))
                Text(text = entry.text, style = MaterialTheme.typography.bodyMedium)
            }
        }
    }
}
