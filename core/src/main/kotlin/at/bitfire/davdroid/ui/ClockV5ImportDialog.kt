/*
 * Copyright © All Contributors. See LICENSE and AUTHORS in the root directory for details.
 */

package at.bitfire.davdroid.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import at.bitfire.davdroid.R
import at.bitfire.davdroid.clockv5.CalendarImport
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import okhttp3.HttpUrl.Companion.toHttpUrl
import java.time.ZoneId
import java.util.logging.Level
import java.util.logging.Logger

private val logger = Logger.getLogger("at.bitfire.davdroid.clockv5")

/**
 * Debug-only clock-v5 calendar import (read-only): pastes a phone invite (§8.6
 * QR payload), unlocks it, pulls the calendar window [today-1 .. today+21] and
 * shows a preview of the decrypted events. Nothing is written to the Android
 * CalendarProvider.
 */
@Composable
fun ClockV5ImportDialog(onDismiss: () -> Unit) {
    val coroutineScope = rememberCoroutineScope()

    var serverUrl by remember { mutableStateOf("") }
    var inviteJson by remember { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    var homeTz by remember { mutableStateOf(ZoneId.systemDefault().id) }
    var busy by remember { mutableStateOf(false) }
    var result by remember { mutableStateOf<String?>(null) }

    AlertDialog(
        onDismissRequest = { if (!busy) onDismiss() },
        title = { Text(stringResource(R.string.clockv5_import_title)) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                OutlinedTextField(
                    value = serverUrl,
                    onValueChange = { serverUrl = it },
                    label = { Text(stringResource(R.string.clockv5_import_server_url)) },
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
                    singleLine = true,
                    enabled = !busy
                )
                OutlinedTextField(
                    value = inviteJson,
                    onValueChange = { inviteJson = it },
                    label = { Text(stringResource(R.string.clockv5_import_invite_label)) },
                    minLines = 3,
                    maxLines = 5,
                    enabled = !busy,
                    modifier = Modifier.padding(top = 8.dp)
                )
                OutlinedTextField(
                    value = password,
                    onValueChange = { password = it },
                    label = { Text(stringResource(R.string.clockv5_import_password_label)) },
                    singleLine = true,
                    enabled = !busy,
                    modifier = Modifier.padding(top = 8.dp)
                )
                OutlinedTextField(
                    value = homeTz,
                    onValueChange = { homeTz = it },
                    label = { Text(stringResource(R.string.clockv5_import_tz_label)) },
                    singleLine = true,
                    enabled = !busy,
                    modifier = Modifier.padding(top = 8.dp)
                )
                result?.let { resultText ->
                    Text(
                        resultText,
                        style = MaterialTheme.typography.bodySmall,
                        modifier = Modifier.padding(top = 8.dp)
                    )
                }
            }
        },
        confirmButton = {
            Button(
                enabled = !busy,
                onClick = {
                    busy = true
                    result = null
                    coroutineScope.launch {
                        val outcome = withContext(Dispatchers.IO) {
                            try {
                                runImport(serverUrl, inviteJson, password, homeTz)
                            } catch (e: Exception) {
                                logger.log(Level.WARNING, "clock-v5 import failed", e)
                                "Import failed: ${e.message}"
                            }
                        }
                        result = outcome
                        busy = false
                    }
                }
            ) { Text(stringResource(R.string.clockv5_import_button)) }
        },
        dismissButton = {
            OutlinedButton(
                enabled = !busy,
                onClick = onDismiss
            ) { Text(stringResource(android.R.string.cancel)) }
        }
    )
}

private fun runImport(serverUrl: String, inviteJson: String, password: String, homeTzId: String): String {
    val url = serverUrl.trim().toHttpUrl()
    val homeTz = ZoneId.of(homeTzId.trim())

    val result = CalendarImport().pullFromInvite(
        inviteJson = inviteJson.trim(),
        password = password.takeIf { it.isNotBlank() },
        baseUrl = url,
        homeTz = homeTz
    )

    val lines = result.events.map { event ->
        "${event.date}  ${event.hh.toString().padStart(2, '0')}:${event.mm.toString().padStart(2, '0')}  ${event.title}  [${event.id}, pri ${event.priority}]"
    }

    return buildString {
        appendLine("${result.buckets} bucket(s), ${result.events.size} event(s) decrypted (preview only, no calendar writes)")
        for (warning in result.warnings)
            appendLine("Warning: $warning")
        for (line in lines.take(50))
            appendLine(line)
        if (lines.size > 50)
            appendLine("(and ${lines.size - 50} more)")
    }
}
