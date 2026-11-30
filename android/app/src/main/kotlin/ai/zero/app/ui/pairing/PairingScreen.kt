package ai.zero.app.ui.pairing

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import ai.zero.app.R
import ai.zero.app.ui.components.BiometricUnlock
import ai.zero.app.ui.components.ConnectionBanner
import ai.zero.app.ui.state.PairingStage

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun PairingScreen(
    viewModel: PairingViewModel,
    onPaired: () -> Unit,
) {
    val context = LocalContext.current
    val stage by viewModel.stage.collectAsState()
    val connection by viewModel.connection.collectAsState()
    val formError by viewModel.formError.collectAsState()
    val needsEndpoint by viewModel.needsEndpoint.collectAsState()
    val tokenReceived by viewModel.tokenReceived.collectAsState()

    var hostPort by remember { mutableStateOf("") }
    var token by remember { mutableStateOf("") }
    var peerId by remember { mutableStateOf("") }
    var unlocked by remember { mutableStateOf(false) }
    var revealToken by remember { mutableStateOf(false) }
    var biometricMessage by remember { mutableStateOf<String?>(null) }

    LaunchedEffect(stage) {
        if (stage == PairingStage.Connected) onPaired()
    }

    val activity = context as? FragmentActivity
    val unlockTitle = stringResource(R.string.pair_biometric_title)
    val unlockSubtitle = stringResource(R.string.pair_biometric_subtitle)
    val unavailable = stringResource(R.string.pair_biometric_unavailable)
    val failed = stringResource(R.string.pair_biometric_failed)

    fun requestUnlock() {
        if (activity == null) {
            biometricMessage = unavailable
            return
        }
        BiometricUnlock.authenticate(
            activity = activity,
            title = unlockTitle,
            subtitle = unlockSubtitle,
            onSuccess = {
                unlocked = true
                biometricMessage = null
            },
            onFailure = { reason ->
                biometricMessage = if (reason == "unavailable") unavailable else failed
            },
        )
    }

    val busy = stage == PairingStage.Connecting || stage == PairingStage.WaitingForApproval
    val failureDetail = (connection as? ai.zero.core.model.ConnectionState.Failed)?.message

    Scaffold(
        topBar = {
            TopAppBar(title = { Text(stringResource(R.string.pairing_title)) })
        },
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .verticalScroll(rememberScrollState()),
        ) {
            ConnectionBanner(connection)
            Column(
                modifier = Modifier.padding(horizontal = 20.dp, vertical = 12.dp),
                verticalArrangement = Arrangement.spacedBy(16.dp),
            ) {
                Text(
                    text = stringResource(R.string.pairing_intro),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )

                if (busy || stage == PairingStage.Denied || stage == PairingStage.Error) {
                    Card(
                        colors = CardDefaults.cardColors(
                            containerColor = when (stage) {
                                PairingStage.Denied, PairingStage.Error -> MaterialTheme.colorScheme.errorContainer
                                else -> MaterialTheme.colorScheme.secondaryContainer
                            },
                        ),
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth().padding(16.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            if (busy) {
                                CircularProgressIndicator(modifier = Modifier.width(20.dp).height(20.dp))
                                Spacer(Modifier.width(12.dp))
                            }
                            Text(
                                text = when (stage) {
                                    PairingStage.WaitingForApproval -> stringResource(R.string.pair_waiting)
                                    PairingStage.Connecting -> stringResource(R.string.pair_connecting)
                                    PairingStage.Denied -> stringResource(R.string.pair_denied)
                                    PairingStage.Error -> if (failureDetail != null) {
                                        stringResource(R.string.error_generic, failureDetail)
                                    } else {
                                        stringResource(R.string.pair_connecting)
                                    }
                                    else -> ""
                                },
                                style = MaterialTheme.typography.bodyMedium,
                            )
                        }
                    }
                }

                Card {
                    Column(
                        modifier = Modifier.padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Text(stringResource(R.string.pair_scan_title), style = MaterialTheme.typography.titleMedium)
                        CameraFrame(onDecoded = viewModel::onQr)
                        CameraHint()
                    }
                }

                Card {
                    Column(
                        modifier = Modifier.padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Text(stringResource(R.string.pair_manual_title), style = MaterialTheme.typography.titleMedium)
                        if (!unlocked) {
                            Text(
                                text = stringResource(R.string.pair_manual_locked),
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                            Button(onClick = ::requestUnlock, enabled = !busy) {
                                Icon(Icons.Filled.Lock, contentDescription = null, modifier = Modifier.width(18.dp))
                                Spacer(Modifier.width(8.dp))
                                Text(stringResource(R.string.pair_unlock))
                            }
                            if (biometricMessage != null) {
                                Text(
                                    text = biometricMessage!!,
                                    color = MaterialTheme.colorScheme.error,
                                    style = MaterialTheme.typography.bodySmall,
                                )
                            }
                        } else {
                            OutlinedTextField(
                                value = hostPort,
                                onValueChange = { hostPort = it },
                                label = { Text(stringResource(R.string.pair_host_label)) },
                                placeholder = { Text(stringResource(R.string.pair_host_hint)) },
                                singleLine = true,
                                enabled = !busy,
                                keyboardOptions = KeyboardOptions(
                                    keyboardType = KeyboardType.Uri,
                                    imeAction = ImeAction.Next,
                                ),
                                modifier = Modifier.fillMaxWidth(),
                            )
                            OutlinedTextField(
                                value = token,
                                onValueChange = { token = it },
                                label = { Text(stringResource(R.string.pair_token_label)) },
                                placeholder = { Text(stringResource(R.string.pair_token_hint)) },
                                singleLine = true,
                                enabled = !busy,
                                visualTransformation = if (revealToken) {
                                    VisualTransformation.None
                                } else {
                                    PasswordVisualTransformation()
                                },
                                trailingIcon = {
                                    IconButton(
                                        onClick = { revealToken = !revealToken },
                                        enabled = !busy,
                                    ) {
                                        Icon(
                                            imageVector = if (revealToken) {
                                                Icons.Filled.VisibilityOff
                                            } else {
                                                Icons.Filled.Visibility
                                            },
                                            contentDescription = stringResource(
                                                if (revealToken) R.string.pair_hide_token else R.string.pair_reveal_token,
                                            ),
                                        )
                                    }
                                },
                                keyboardOptions = KeyboardOptions(
                                    keyboardType = KeyboardType.Password,
                                    imeAction = ImeAction.Next,
                                ),
                                modifier = Modifier.fillMaxWidth(),
                            )
                            OutlinedTextField(
                                value = peerId,
                                onValueChange = { peerId = it },
                                label = { Text(stringResource(R.string.pair_peer_label)) },
                                singleLine = true,
                                enabled = !busy,
                                keyboardOptions = KeyboardOptions(imeAction = ImeAction.Done),
                                keyboardActions = KeyboardActions(
                                    onDone = { viewModel.connectManual(hostPort, token, peerId) },
                                ),
                                modifier = Modifier.fillMaxWidth(),
                            )
                            if (tokenReceived) {
                                Text(
                                    text = stringResource(R.string.pair_token_received),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.primary,
                                )
                            }
                            if (needsEndpoint) {
                                Text(
                                    text = stringResource(R.string.pair_scan_hint),
                                    style = MaterialTheme.typography.bodySmall,
                                )
                            }
                            Button(
                                onClick = { viewModel.connectManual(hostPort, token, peerId) },
                                enabled = !busy && hostPort.isNotBlank(),
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Text(stringResource(R.string.pair_connect))
                            }
                        }
                    }
                }

                if (formError != null) {
                    Text(
                        text = stringResource(R.string.pair_invalid, formError.orEmpty()),
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodyMedium,
                        textAlign = TextAlign.Start,
                    )
                }
            }
        }
    }
}
