package com.timerz9turbo.app.ui

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.expandVertically
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.runtime.Composable
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.Modifier
import androidx.compose.ui.input.nestedscroll.nestedScroll
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.timerz9turbo.app.R
import top.yukonga.miuix.kmp.basic.ButtonDefaults
import top.yukonga.miuix.kmp.basic.Icon
import top.yukonga.miuix.kmp.basic.IconButton
import top.yukonga.miuix.kmp.basic.MiuixScrollBehavior
import top.yukonga.miuix.kmp.theme.MiuixTheme
import top.yukonga.miuix.kmp.basic.Scaffold
import top.yukonga.miuix.kmp.basic.TextButton
import top.yukonga.miuix.kmp.basic.TopAppBar
import top.yukonga.miuix.kmp.basic.rememberTopAppBarState
import top.yukonga.miuix.kmp.icon.MiuixIcons
import top.yukonga.miuix.kmp.icon.extended.Back
import top.yukonga.miuix.kmp.overlay.OverlayDialog
import top.yukonga.miuix.kmp.preference.ArrowPreference
import top.yukonga.miuix.kmp.preference.SwitchPreference
import top.yukonga.miuix.kmp.utils.overScrollVertical
import top.yukonga.miuix.kmp.utils.scrollEndHaptic

@Composable
internal fun AdvancedScreen(
    state: TimerUiState,
    actions: TimerActions,
) {
    val scrollBehavior = MiuixScrollBehavior(rememberTopAppBarState())
    val showExperimentDialog = remember { mutableStateOf(false) }
    if (showExperimentDialog.value) {
        OverlayDialog(
            show = showExperimentDialog.value,
            title = stringResource(R.string.experiment_99491_dialog_title),
            summary = stringResource(R.string.experiment_99491_dialog_message),
            onDismissRequest = { showExperimentDialog.value = false },
            content = {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    TextButton(
                        text = stringResource(R.string.action_cancel),
                        onClick = { showExperimentDialog.value = false },
                        modifier = Modifier.weight(1f),
                    )
                    TextButton(
                        text = stringResource(R.string.experiment_99491_dialog_confirm),
                        colors = ButtonDefaults.textButtonColorsPrimary(),
                        onClick = {
                            showExperimentDialog.value = false
                            actions.onExperiment99491Changed(true)
                        },
                        modifier = Modifier.weight(1f),
                    )
                }
            },
        )
    }
    Scaffold(
        containerColor = Color.Transparent,
        topBar = {
            TopAppBar(
                color = if (LocalAppearance.current.settings.mode == BackgroundMode.DEFAULT) MiuixTheme.colorScheme.background else Color.Transparent,
                title = stringResource(R.string.advanced_settings),
                scrollBehavior = scrollBehavior,
                navigationIcon = {
                    IconButton(onClick = actions::onCloseAdvanced) {
                        Icon(
                            imageVector = MiuixIcons.Back,
                            contentDescription = stringResource(R.string.action_back),
                        )
                    }
                },
            )
        },
    ) { paddingValues ->
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .imePadding()
                .scrollEndHaptic()
                .overScrollVertical()
                .nestedScroll(scrollBehavior.nestedScrollConnection),
            contentPadding = pageContentPadding(paddingValues),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            item(key = "appearance") {
                AppearanceCard {
                    ArrowPreference(
                        title = stringResource(R.string.appearance_title),
                        summary = stringResource(R.string.appearance_summary),
                        onClick = actions::onOpenAppearance,
                    )
                }
            }
            item(key = "adb-root") {
                AppearanceCard {
                    ArrowPreference(
                        title = stringResource(R.string.adb_root_settings),
                        summary = stringResource(R.string.adb_root_settings_summary),
                        onClick = actions::onOpenAdbRoot,
                    )
                }
            }
            item(key = "diagnose") {
                AppearanceCard {
                    ArrowPreference(
                        title = stringResource(R.string.diagnose),
                        summary = stringResource(R.string.diagnose_summary),
                        onClick = actions::onRunDiagnose,
                    )
                }
            }
            item(key = "experiment-99491") {
                AppearanceCard {
                    SwitchPreference(
                        checked = state.experiment99491Enabled,
                        onCheckedChange = { enabled ->
                            // Enabling is the risky direction: the wacom chain
                            // only ships tested against SukiSU and KernelSU, and
                            // a wrong kernel profile can panic.  Make the user
                            // acknowledge that before the switch flips.
                            if (enabled) showExperimentDialog.value = true
                            else actions.onExperiment99491Changed(false)
                        },
                        title = stringResource(R.string.experiment_99491),
                        summary = stringResource(R.string.experiment_99491_summary),
                    )
                }
            }
            item(key = "export") {
                AppearanceCard {
                    Column {
                        SwitchPreference(
                            checked = state.debugExportEnabled,
                            onCheckedChange = actions::onDebugExportChanged,
                            title = stringResource(R.string.debug_export_log),
                            summary = stringResource(R.string.debug_export_log_summary),
                        )
                        AnimatedVisibility(
                            visible = state.debugExportEnabled,
                            enter = expandVertically(),
                            exit = shrinkVertically(),
                        ) {
                            Column {
                                ArrowPreference(
                                    title = stringResource(R.string.debug_export_location),
                                    summary = state.debugExportLocation,
                                    onClick = actions::onDebugExportLocationPick,
                                )
                            }
                        }
                    }
                }
            }
            item(key = "about") {
                AppearanceCard {
                    ArrowPreference(
                        title = stringResource(R.string.about),
                        summary = stringResource(R.string.about_summary),
                        onClick = actions::onShowAbout,
                    )
                }
            }
        }
    }
}
