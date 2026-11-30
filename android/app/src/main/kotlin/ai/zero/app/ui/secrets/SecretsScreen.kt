package ai.zero.app.ui.secrets

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowBack
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import ai.zero.app.R
import ai.zero.app.ui.components.ConnectionBanner
import ai.zero.app.ui.components.MessageState
import ai.zero.app.ui.components.SecureScreen
import ai.zero.core.model.ConnectionState
import ai.zero.core.model.SecretPromptView

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SecretsScreen(viewModel: SecretsViewModel, onBack: () -> Unit) {
    SecureScreen()
    val prompts by viewModel.prompts.collectAsState()
    val submitting by viewModel.submitting.collectAsState()
    val connection by viewModel.connection.collectAsState()
    val snackbar = remember { SnackbarHostState() }
    val sentLabel = stringResource(R.string.secret_submitted)

    LaunchedEffect(Unit) {
        viewModel.feedback.collect { feedback ->
            when (feedback) {
                SecretFeedback.Sent -> snackbar.showSnackbar(sentLabel)
                is SecretFeedback.Failed -> snackbar.showSnackbar(feedback.message)
            }
        }
    }

    Scaffold(
        snackbarHost = { SnackbarHost(snackbar) },
        topBar = {
            TopAppBar(
                title = { Text(stringResource(R.string.secrets_title)) },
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
            if (prompts.isEmpty()) {
                MessageState(
                    title = stringResource(R.string.secrets_empty),
                    body = stringResource(R.string.secrets_empty_body),
                )
            } else {
                LazyColumn(
                    modifier = Modifier.fillMaxSize(),
                    contentPadding = androidx.compose.foundation.layout.PaddingValues(16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    items(prompts, key = { it.handle }) { prompt ->
                        SecretCard(
                            prompt = prompt,
                            submitting = submitting.contains(prompt.handle),
                            connected = connection is ConnectionState.Connected,
                            onSubmit = { value -> viewModel.submit(prompt, value) },
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun SecretCard(
    prompt: SecretPromptView,
    submitting: Boolean,
    connected: Boolean,
    onSubmit: (String) -> Unit,
) {
    // Deliberately not rememberSaveable: a secret value must not enter saved
    // instance state, and this composable clears it as soon as it is submitted.
    var value by remember(prompt.handle) { mutableStateOf("") }
    var reveal by remember(prompt.handle) { mutableStateOf(false) }

    Card(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(
                text = prompt.tag.ifBlank { stringResource(R.string.secrets_title) },
                style = MaterialTheme.typography.titleMedium,
            )
            Text(
                text = stringResource(R.string.secret_handle) + ": " + prompt.handle,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            if (prompt.session != null) {
                Text(
                    text = stringResource(R.string.secret_session) + ": " + prompt.session,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            OutlinedTextField(
                value = value,
                onValueChange = { value = it },
                label = { Text(stringResource(R.string.secret_value_label)) },
                placeholder = { Text(stringResource(R.string.secret_value_hint)) },
                singleLine = true,
                enabled = !submitting,
                visualTransformation = if (reveal) {
                    VisualTransformation.None
                } else {
                    PasswordVisualTransformation()
                },
                trailingIcon = {
                    IconButton(onClick = { reveal = !reveal }) {
                        Icon(
                            imageVector = if (reveal) Icons.Filled.VisibilityOff else Icons.Filled.Visibility,
                            contentDescription = stringResource(
                                if (reveal) R.string.secret_hide else R.string.secret_show,
                            ),
                        )
                    }
                },
                modifier = Modifier.fillMaxWidth(),
            )
            Text(
                text = stringResource(R.string.secret_warning),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Button(
                onClick = {
                    val submitted = value
                    value = ""
                    onSubmit(submitted)
                },
                enabled = value.isNotBlank() && !submitting && connected,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(stringResource(R.string.secret_submit))
            }
            if (!connected) {
                Text(
                    text = stringResource(R.string.banner_offline),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error,
                )
            }
        }
    }
}
