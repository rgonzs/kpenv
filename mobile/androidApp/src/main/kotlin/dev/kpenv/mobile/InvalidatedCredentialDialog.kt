package dev.kpenv.mobile

import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.res.stringResource

@Composable
internal fun InvalidatedCredentialDialog(onDismiss: () -> Unit, onConfirm: () -> Unit) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.biometric_changed_title)) },
        text = { Text(stringResource(R.string.biometric_changed_message)) },
        confirmButton = {
            TextButton(onClick = onConfirm) { Text(stringResource(R.string.biometric_delete_credential)) }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text(stringResource(R.string.cancel)) }
        }
    )
}
