package com.timerz9turbo.app.data

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.SystemClock
import androidx.core.content.edit
import com.timerz9turbo.app.BuildConfig
import com.timerz9turbo.app.BuildInfo
import com.timerz9turbo.app.R
import com.timerz9turbo.app.adb.AdbConnectionManager
import com.timerz9turbo.app.adb.AdbKeyManager
import com.timerz9turbo.app.adb.AdbRootCoordinator
import com.timerz9turbo.app.adb.AdbRootPreferences
import com.timerz9turbo.app.adb.AdbSetupManager
import com.timerz9turbo.app.domain.model.AdbLinkStatus
import com.timerz9turbo.app.domain.model.AdbRootSettings
import com.timerz9turbo.app.domain.model.AdbSetupSnapshot
import com.timerz9turbo.app.domain.model.DebugSettings
import com.timerz9turbo.app.domain.model.SetupActionResult
import com.timerz9turbo.app.domain.model.TimerSnapshot
import com.timerz9turbo.app.adb.ShellResult
import com.timerz9turbo.app.adb.defaultExecuteSu
import com.timerz9turbo.app.shizuku.BACKEND_HISTOGRAM
import com.timerz9turbo.app.shizuku.BACKEND_TIMER
import com.timerz9turbo.app.shizuku.BACKEND_WACOM
import com.timerz9turbo.app.shizuku.RootMode
import com.timerz9turbo.app.shizuku.ShizukuTimerRunner
import com.timerz9turbo.app.shizuku.knownKernelProfile
import com.timerz9turbo.app.shizuku.nativeAssetForBackend
import com.timerz9turbo.app.shizuku.rootModeFromLegacySwitches
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext

class TimerRepository internal constructor(
    context: Context,
    suRunner: (String) -> ShellResult,
) {
    constructor(context: Context) : this(context, ::defaultExecuteSu)

    private companion object {
        const val PREF_ROOT_MODE = "root_mode"
        const val PREF_LEGACY_EXPERIMENT_99491 = "experiment_cve_99491"
        const val PREF_LEGACY_EXPERIMENT_99235 = "experiment_cve_99235"
    }
    private val context = context.applicationContext
    // Preserve manager and debug preferences from existing installations.
    private val preferences = this.context.getSharedPreferences("ghostlock_prefs", Context.MODE_PRIVATE)
    private val runner = ShizukuTimerRunner(this.context)
    private val adbPreferences = AdbRootPreferences(this.context)
    private val adbKeys = AdbKeyManager(this.context)
    private val adbConnection = AdbConnectionManager(this.context, adbPreferences, adbKeys)
    private val adbSetup = AdbSetupManager(this.context, adbPreferences, adbKeys, adbConnection, suRunner)
    private val adbCoordinator = AdbRootCoordinator(this.context, adbConnection)
    private var safeModeEnabled = false

    fun snapshot(): TimerSnapshot {
        val snap = timerDeviceSnapshot(safeModeEnabled, runner.status())
        // Wacom and Histogram have their own kernel gate (target-<release>.h)
        // and refuse to run on an unknown release, so the device model is not
        // checked here.
        return snap.copy(kernelSupported = snap.kernelSupported ||
            (selectedBackend() != BACKEND_TIMER && knownKernelProfile(snap.kernelRelease) != null))
    }
    fun setSafeModeEnabled(enabled: Boolean) { safeModeEnabled = enabled }
    fun rootMode(): RootMode {
        RootMode.fromPreference(preferences.getString(PREF_ROOT_MODE, null))?.let { return it }
        // Older versions had two experiment switches; preserve their effective choice.
        return rootModeFromLegacySwitches(
            histogramEnabled = preferences.getBoolean(PREF_LEGACY_EXPERIMENT_99235, false),
            experiment99491 = preferences.getBoolean(PREF_LEGACY_EXPERIMENT_99491, true),
        )
    }
    fun setRootMode(mode: RootMode) { preferences.edit { putString(PREF_ROOT_MODE, mode.backend) } }
    private fun selectedBackend(): String = rootMode().backend
    fun selectedManagerPackage(): String? = preferences.getString(ManagerScanner.PREF_KEY, null)?.takeIf { it.isNotBlank() }
    fun setSelectedManagerPackage(pkg: String?) { preferences.edit { putString(ManagerScanner.PREF_KEY, pkg) } }

    suspend fun installedManagers(): List<ManagerScanner.Candidate> = withContext(Dispatchers.IO) {
        ManagerScanner.scan(context.packageManager, context.packageName)
    }

    fun debugSettings(): DebugSettings {
        val savedLocation = normalizeDebugLocation(preferences.getString("debug_export_location", null))
        val legacyDefault = savedLocation == "Download/timerZ9Turbo-log" &&
            preferences.getString("debug_export_tree_uri", null) == null
        return DebugSettings(
            exportEnabled = preferences.getBoolean("debug_export_enabled", true),
            exportLocation = if (legacyDefault) DebugSettings().exportLocation else savedLocation,
        )
    }

    fun setDebugExportEnabled(enabled: Boolean) { preferences.edit { putBoolean("debug_export_enabled", enabled) } }
    fun setDebugExportLocation(location: String, treeUri: String? = null) {
        treeUri?.let {
            context.contentResolver.takePersistableUriPermission(Uri.parse(it),
                Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION)
        }
        preferences.edit {
            putString("debug_export_location", normalizeDebugLocation(location))
            putString("debug_export_tree_uri", treeUri)
        }
    }
    fun requestShizukuPermission() = runner.requestPermission()
    fun setShizukuStatusListener(listener: (() -> Unit)?) = runner.setStatusListener(listener)
    fun close() = runner.close()

    fun adbSettings(): AdbRootSettings = adbPreferences.settings()
    fun adbLocalSnapshot(): AdbSetupSnapshot = adbSetup.localSnapshot()
    fun adbLinkStatus(): AdbLinkStatus = adbConnection.status()
    fun setAdbManualEnabled(enabled: Boolean) { adbPreferences.manualAdbEnabled = enabled }

    suspend fun adbRefreshSetup(): AdbSetupSnapshot = adbSetup.snapshot()

    internal suspend fun adbApplyPersistPort(): SetupActionResult = adbSetup.applyPersistPort()
    internal suspend fun adbInstallKey(): SetupActionResult = adbSetup.installKey()
    internal suspend fun adbResetSetup(): SetupActionResult = adbSetup.resetSetup()

    fun uptimeCooldownSeconds(): Int = preferences.getInt("uptime_cooldown_seconds", 60)
    fun setUptimeCooldownSeconds(seconds: Int) {
        preferences.edit { putInt("uptime_cooldown_seconds", seconds) }
    }

    suspend fun run(diagnose: Boolean, onLog: (String) -> Unit): Int =
        runLogged("Shizuku", logKind(diagnose), diagnose, onLog) { log, debugDir ->
            if (diagnose) runner.runDiagnose(log) else runner.run(
                safeModeEnabled,
                debugDir,
                selectedManagerPackage(),
                selectedBackend(),
                log,
            )
        }

    suspend fun runAdb(diagnose: Boolean, safeMode: Boolean, onLog: (String) -> Unit): Int =
        runLogged("ADB", logKind(diagnose), diagnose, onLog) { log, _ ->
            adbCoordinator.runManual(
                safeMode, selectedManagerPackage(), diagnose,
                selectedBackend(), log,
            )
        }

    /** Debug log name and the backend label used in the run header. */
    private fun logKind(diagnose: Boolean): String = when {
        diagnose -> "diagnose"
        else -> when (rootMode()) {
            RootMode.HISTOGRAM -> "histogram-99235"
            RootMode.WACOM -> "wacom-99491"
            RootMode.TIMER -> "timer"
        }
    }

    private suspend fun runLogged(
        mode: String,
        kind: String,
        diagnose: Boolean,
        onLog: (String) -> Unit,
        execute: suspend ((String) -> Unit, String?) -> Int,
    ): Int {
        // Diagnose always drives the timer binary (`timer ids`), so the
        // selected root mode backend is only used for an actual run.
        val backend = if (diagnose) BACKEND_TIMER else selectedBackend()
        val asset = nativeAssetForBackend(System.getProperty("os.version", "").orEmpty(), backend)
        val settings = debugSettings()
        val archive = if (settings.exportEnabled) runCatching {
            DebugAttackLog.open(context, kind, settings.exportLocation,
                preferences.getString("debug_export_tree_uri", null)?.let(Uri::parse))
        }.getOrNull() else null
        if (settings.exportEnabled && archive == null) onLog("<k> warning: cannot create debug log; choose Save location again")
        var writeFailureReported = false
        val log: (String) -> Unit = { line ->
            val previouslyUsedFallback = archive?.usedFallback
            val write = runCatching { archive?.append(line) }
            if (write.isFailure && !writeFailureReported) {
                writeFailureReported = true
                onLog("<k> warning: cannot write debug log; file logging unavailable")
            }
            if (write.isSuccess && archive != null && previouslyUsedFallback == false && archive.usedFallback) {
                onLog("<k> warning: SAF log write failed; continuing debug log: ${archive.folderPath}/${archive.displayName}")
            }
            onLog(line)
        }
        return try {
            if (archive?.usedFallback == true) {
                log("<k> warning: cannot write to selected SAF folder; using MediaStore Downloads")
            }
            log("<k> ${context.getString(R.string.app_name)} ${BuildConfig.VERSION_NAME}+${BuildConfig.VERSION_CODE} build ${BuildInfo.BUILD_TIME_LABEL}")
            log("<k> Device: ${Build.MANUFACTURER} ${Build.MODEL} (${Build.DEVICE})")
            log("<k> Root mode: $mode")
            log("<k> Backend: $backend ($asset) -> /data/local/tmp/$backend")

            if (!diagnose) {
                val cooldownSec = uptimeCooldownSeconds()
                val uptimeSec = SystemClock.elapsedRealtime() / 1000L
                val remaining = if (cooldownSec > 0 && uptimeSec < cooldownSec) cooldownSec - uptimeSec else 0L
                if (remaining > 0L) {
                    log("<k> Uptime cooldown: scheduled (${remaining}s remaining | uptime: ${uptimeSec}s / target: ${cooldownSec}s)")
                    log("<s> Waiting for uptime cooldown (${remaining}s remaining)...")
                    for (sec in remaining downTo 1) {
                        if (sec == remaining || sec % 10L == 0L || sec <= 5L) {
                            log("<s> Countdown: ${sec}s...")
                        }
                        delay(1000L)
                    }
                    val finishedUptime = SystemClock.elapsedRealtime() / 1000L
                    log("[+] Cooldown completed (uptime: ${finishedUptime}s), starting payload")
                } else if (cooldownSec > 0) {
                    log("<k> Uptime cooldown: none (uptime: ${uptimeSec}s >= target: ${cooldownSec}s)")
                } else {
                    log("<k> Uptime cooldown: disabled (0s)")
                }
            } else {
                log("<k> Uptime cooldown: skipped (diagnose mode)")
            }

            if (backend == BACKEND_WACOM) log("<s> root mode: CVE-2026-99491 (wacom backend, default)")
            if (backend == BACKEND_HISTOGRAM) log("<s> root mode: CVE-2026-99235 (histogram backend, experimental)")
            archive?.let { log("<k> debug log: ${it.folderPath}/${it.displayName}") }
            execute(log, archive?.folderFile?.absolutePath)
        } finally {
            runCatching { archive?.close() }
        }
    }
}

internal fun normalizeDebugLocation(value: String?): String = value?.trim()?.trim('/')?.replace(Regex("/{2,}"), "/")
    ?.takeIf { path -> path.isNotEmpty() && path.split('/').none { it == "." || it == ".." } }
    ?: DebugSettings().exportLocation
