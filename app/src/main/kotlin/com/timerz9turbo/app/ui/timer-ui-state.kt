package com.timerz9turbo.app.ui

import com.timerz9turbo.app.data.ManagerScanner
import com.timerz9turbo.app.R
import com.timerz9turbo.app.domain.model.AdbLinkStatus
import com.timerz9turbo.app.domain.model.AdbRootSettings
import com.timerz9turbo.app.domain.model.AdbSetupSnapshot
import com.timerz9turbo.app.domain.model.LogEntry
import com.timerz9turbo.app.domain.model.ShizukuStatus
import com.timerz9turbo.app.shizuku.RootMode

data class TimerUiState(
    val deviceName: String = "",
    val kernelRelease: String = "",
    val socName: String = "",
    val androidVersion: String = "",
    val kernelSupported: Boolean = false,
    val shizukuStatus: ShizukuStatus = ShizukuStatus.NOT_RUNNING,
    val running: Boolean = false,
    val safeModeEnabled: Boolean = false,
    val executionSheetVisible: Boolean = false,
    val executionSheetDismissible: Boolean = false,
    val logLines: List<LogEntry> = emptyList(),
    val advancedScreenVisible: Boolean = false,
    val aboutVisible: Boolean = false,
    val appearanceScreenVisible: Boolean = false,
    val adbRootScreenVisible: Boolean = false,
    val debugExportEnabled: Boolean = true,
    val debugExportLocation: String = "",
    val rootMode: RootMode = RootMode.DEFAULT,
    val rootModePickerVisible: Boolean = false,
    val managerCandidates: List<ManagerScanner.Candidate> = emptyList(),
    val selectedManagerPackage: String? = null,
    val managerPickerVisible: Boolean = false,
    val managerLoading: Boolean = false,
    val managerLoadFailed: Boolean = false,
    val adbSettings: AdbRootSettings = AdbRootSettings(),
    val adbSnapshot: AdbSetupSnapshot = AdbSetupSnapshot(),
    val adbBusy: Boolean = false,
    val adbLinkStatus: AdbLinkStatus = AdbLinkStatus.DISABLED,
    val uptimeCooldownSeconds: Int = 60,
    val uptimeCooldownPickerVisible: Boolean = false,
)

internal fun TimerUiState.managerPickerMessage(showAll: Boolean): Int? = when {
    managerLoading -> R.string.manager_picker_loading
    managerLoadFailed -> R.string.manager_picker_error
    managerCandidates.isEmpty() -> R.string.manager_picker_empty
    !showAll && managerCandidates.none { it.hasKsud } -> R.string.manager_picker_no_detected
    else -> null
}

interface TimerActions {
    fun onRun()
    fun onRunDiagnose()
    fun onStatusClick()
    fun onRunBlocked()
    fun onCloseExecutionSheet()
    fun onCopyLogs()
    fun onSafeModeChanged(enabled: Boolean)
    fun onOpenManagerPicker()
    fun onCloseManagerPicker()
    fun onManagerSelected(pkg: String?)
    fun onOpenAdvanced()
    fun onCloseAdvanced()
    fun onOpenAppearance()
    fun onCloseAppearance()
    fun onShowAbout()
    fun onCloseAbout()
    fun onDebugExportChanged(enabled: Boolean)
    fun onDebugExportLocationPick()
    fun onOpenRootModePicker()
    fun onCloseRootModePicker()
    fun onRootModeSelected(mode: RootMode)
    fun onAdbStatusClick()
    fun onOpenAdbRoot()
    fun onCloseAdbRoot()
    fun onAdbApplyPort()
    fun onAdbInstallKey()
    fun onAdbResetSetup()
    fun onAdbManualChanged(enabled: Boolean)
    fun onOpenUptimeCooldownPicker()
    fun onCloseUptimeCooldownPicker()
    fun onUptimeCooldownSelected(seconds: Int)
}

sealed interface TimerEffect {
    data object PickDebugFolder : TimerEffect
    data class Toast(val resourceId: Int) : TimerEffect
    data class ToastText(val text: String) : TimerEffect
    data class ToastFormatted(val resourceId: Int, val arg: String) : TimerEffect
    data class Clipboard(val text: String) : TimerEffect
    data class KeepScreenAwake(val enabled: Boolean) : TimerEffect
    data object OpenShizuku : TimerEffect
}
