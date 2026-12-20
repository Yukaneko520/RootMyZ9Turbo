package com.timerz9turbo.app.ui

import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.timerz9turbo.app.R
import com.timerz9turbo.app.shizuku.RootMode
import top.yukonga.miuix.kmp.overlay.OverlayBottomSheet

internal val ROOT_MODE_OPTIONS = listOf(RootMode.TIMER, RootMode.HISTOGRAM, RootMode.WACOM)

@Composable
internal fun rootModeLabel(mode: RootMode): String = stringResource(
    when (mode) {
        RootMode.TIMER -> R.string.root_mode_option_timer
        RootMode.HISTOGRAM -> R.string.root_mode_option_histogram
        RootMode.WACOM -> R.string.root_mode_option_wacom
    },
)

@Composable
internal fun TimerRootModePickerSheet(
    state: TimerUiState,
    actions: TimerActions,
) {
    OverlayBottomSheet(
        show = state.rootModePickerVisible,
        title = stringResource(R.string.root_mode_label),
        onDismissRequest = actions::onCloseRootModePicker,
        content = {
            LazyColumn(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(max = 480.dp)
                    .navigationBarsPadding()
                    .selectableGroup(),
            ) {
                items(ROOT_MODE_OPTIONS) { mode ->
                    PickerOptionRow(
                        label = rootModeLabel(mode),
                        selected = state.rootMode == mode,
                        onClick = { actions.onRootModeSelected(mode) },
                    )
                }
            }
        },
    )
}
