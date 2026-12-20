package com.timerz9turbo.app.shizuku

import android.content.Context
import android.os.Process
import androidx.annotation.Keep
import com.timerz9turbo.app.data.KsudLibrary
import com.timerz9turbo.app.data.ManagerScanner
import java.io.File
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

@Keep
class TimerUserService(private val context: Context) : ITimerUserService.Stub() {
    private val running = AtomicBoolean(false)

    override fun runTimer(
        safeMode: Boolean,
        debugDir: String?,
        managerPackage: String?,
        backend: String?,
        callback: ITimerCallback,
    ) =
        execute(callback) {
            val resolvedBackend = backend ?: BACKEND_TIMER
            withTemporaryKsud(File("/data/local/tmp/ksud"), callback::onLog) { daemon ->
                val payload = installPayload(resolvedBackend)
                try {
                    runLocked(payload, daemon, safeMode, debugDir, managerPackage, resolvedBackend, callback)
                } finally {
                    // The staged payload is this app's litter, not the chain's.
                    // The detached native process has already exited by the time
                    // awaitTimerLoaded returns, so unlinking it is safe here.
                    runCatching { callback.onLog(if (payload.delete()) "[ksu] temporary payload removed" else "[!] cannot remove temporary payload") }
                }
            }
        }

    private fun runLocked(
        payload: File,
        daemon: File,
        safeMode: Boolean,
        debugDir: String?,
        managerPackage: String?,
        backend: String,
        callback: ITimerCallback,
    ): Int {
        val resolved = requireNotNull(ManagerScanner.resolveKsud(context.packageManager, managerPackage)) {
            "No unambiguous ksud daemon found in the selected root manager"
        }
        KsudLibrary.stage(resolved.file, daemon).also {
            callback.onLog("<s> ksud copied: ${resolved.file.absolutePath} -> ${it.absolutePath}")
        }
        require(daemon.canExecute()) { "ksud is not executable: ${daemon.absolutePath}" }
        File("/data/local/tmp/su_manager_pkg").writeText(resolved.packageName + "\n")
        File("/data/local/tmp/ksud_path").writeText(daemon.absolutePath + "\n")
        callback.onLog("<s> SU manager resolved: ${resolved.packageName}")
        callback.onLog("<s> ksud resolved: ${daemon.absolutePath}")
        callback.onLog("<b> safemode ${if (safeMode) "ON" else "OFF"}")

        // The wacom chain's tracefs setup can fail in a process even though the
        // same binary succeeds in the next one (measured: 20s of retries inside
        // one process saw no records, the next process found them in 0.19s).
        // A fresh process is what changes the outcome, so pre-flight it with
        // `leak` (calibrate only: no UAF, no kernel write).
        if (backendNeedsTracePrecheck(backend)) {
            val attempts = 5
            var ready = false
            for (attempt in 1..attempts) {
                callback.onLog("<b> tracefs pre-check $attempt/$attempts")
                val probe = ProcessBuilder(payload.absolutePath, "leak")
                    .directory(File("/data/local/tmp"))
                    .redirectErrorStream(true).start()
                // 1s native budget; the process must be gone quickly because a
                // stuck tracefs never recovers inside one process and the app
                // retries with a fresh one instead.
                val finished = probe.waitFor(3, TimeUnit.SECONDS)
                if (!finished) probe.destroyForcibly()
                val output = probe.inputStream.bufferedReader().use { it.readText() }
                val code = if (finished) probe.exitValue() else -1
                output.lineSequence().filter { it.isNotBlank() }.forEach { callback.onLog(it) }
                if (code == 0) { ready = true; break }
            }
            if (!ready) {
                callback.onLog("[!] tracefs never became ready; not starting the chain")
                return 1
            }
        }

        val workDir = File("/data/local/tmp/timerZ9").apply {
            require(isDirectory || mkdirs()) { "cannot create $absolutePath" }
        }
        val logFile = File(workDir, "${payload.name}.log")
        require(!logFile.exists() || logFile.delete()) { "cannot clear the previous run log" }
        val args = nativeArgsForBackend(backend, safeMode)
        callback.onLog("<b> starting ${backendShortLabel(backend)}: ${payload.absolutePath} $args")
        // Detach so the parked native process continues holding its credential page.
        val command = "cd /data/local/tmp && setsid ${payload.absolutePath} $args" +
            " >${logFile.absolutePath} 2>&1 </dev/null &"
        val completion = File(workDir, "complete-${System.nanoTime()}.bin")
        check(completion.createNewFile()) { "cannot create payload completion file" }
        val loaded = try {
            val launcher = ProcessBuilder("/system/bin/sh", "-c", command)
            launcher.environment()["TIMERZ9_COMPLETION_PATH"] = completion.absolutePath
            launcher.environment()["WACOM99491_COMPLETION_PATH"] = completion.absolutePath
            require(launcher.start().waitFor() == 0) { "cannot launch payload" }
            awaitTimerLoaded(logFile, completion, confirmKernel = { confirmKernelLoaded(daemon, callback) }) { line ->
                runCatching { callback.onLog(line) }
            }
        } finally {
            completion.delete()
            if (!debugDir.isNullOrBlank() && logFile.isFile) runCatching {
                File(debugDir).mkdirs()
                logFile.copyTo(File(debugDir, "${payload.name}-${System.currentTimeMillis()}.log"), overwrite = true)
            }
            // The run is over: remove this attempt's native log so the work
            // directory holds nothing between runs.
            logFile.delete()
        }
        require(loaded) {
            if (backend != BACKEND_TIMER) "KernelSU not confirmed by kernel API after the ${backendShortLabel(backend)} run (retry when the device is idle)"
            else "KernelSU not confirmed by kernel API after Timer completion (reboot then retry)"
        }
        callback.onLog(
            if (backend != BACKEND_TIMER) "[+] KernelSU confirmed"
            else "[+] KernelSU confirmed; native credential holder remains parked",
        )
        return 0
    }

    override fun runDiagnose(callback: ITimerCallback) = execute(callback) {
        val timer = installTimer()
        callback.onLog("[*] diagnose: timer ids (no UAF, safe to retry)")
        val process = ProcessBuilder(timer.absolutePath, "ids").directory(File("/data/local/tmp"))
            .redirectErrorStream(true).start()
        process.inputStream.bufferedReader().useLines { lines ->
            lines.filter { it.isNotBlank() }.forEach { callback.onLog(it) }
        }
        val code = process.waitFor()
        runCatching {
            val dmesg = ProcessBuilder("/system/bin/sh", "-c", "dmesg 2>&1 | tail -50")
                .redirectErrorStream(true).start()
            val text = dmesg.inputStream.bufferedReader().use { it.readText() }
            dmesg.waitFor()
            if (text.contains("Permission denied") || text.isBlank()) {
                callback.onLog("[*] kernel log not permitted, skipped")
            } else text.lines().takeLast(20).forEach { callback.onLog("[k] $it") }
        }
        code
    }

    private fun confirmKernelLoaded(daemon: File, callback: ITimerCallback): Boolean = runCatching {
        val probe = ProcessBuilder(daemon.absolutePath, "debug", "version").redirectErrorStream(true).start()
        try {
            if (!probe.waitFor(3, TimeUnit.SECONDS)) {
                probe.destroyForcibly()
                error("kernel probe timed out")
            }
            val output = probe.inputStream.bufferedReader().use { it.readText() }
            val version = kernelVersionFromOutput(output)
            check(probe.exitValue() == 0 && version != null) { "kernel probe not confirmed: ${output.trim().take(200)}" }
            runCatching { callback.onLog("[ksu] kernel confirmed: version=$version") }
            true
        } finally {
            probe.destroy()
        }
    }.getOrElse {
        runCatching { callback.onLog("[!] kernel verification: ${it.message}") }
        false
    }

    private fun installTimer(): File {
        val asset = timerAssetFor(System.getProperty("os.version", "").orEmpty())
        return context.assets.open(asset).use { KsudLibrary.stage(it, File("/data/local/tmp/timer")) }
    }

    /** Stage the payload for the selected backend. */
    private fun installPayload(backend: String): File {
        val release = System.getProperty("os.version", "").orEmpty()
        val asset = nativeAssetForBackend(release, backend)
        val remote = nativeRemoteForBackend(backend)
        return context.assets.open(asset).use { KsudLibrary.stage(it, File(remote)) }
    }

    private fun execute(callback: ITimerCallback, operation: () -> Int) {
        if (!running.compareAndSet(false, true)) {
            callback.onLog("<s> error: another root operation is already running")
            callback.onComplete(1)
            return
        }
        Thread({
            val code = runCatching {
                require(Process.myUid() == Process.SHELL_UID) { "UserService must run as shell (uid 2000)" }
                require(Regex("(?m)^Seccomp:\\s*0$").containsMatchIn(File("/proc/self/status").readText())) {
                    "Shizuku UserService is still seccomp-filtered"
                }
                callback.onLog("<s> Shizuku ready: uid=${Process.myUid()} Seccomp=0")
                callback.onLog("<s> kernel: ${System.getProperty("os.version")}")
                operation()
            }.getOrElse {
                runCatching { callback.onLog("<s> error: ${it.message}") }
                1
            }
            running.set(false)
            runCatching { callback.onComplete(code) }
        }, "timerz9-shizuku").start()
    }

    override fun destroy() { if (!running.get()) kotlin.system.exitProcess(0) }
}

internal fun timerAssetFor(release: String): String = when (knownKernelProfile(release)) {
    "6.1.57" -> "timer-6.1.57"
    "6.1.124" -> "timer-6.1.124"
    else -> "timer"
}

internal const val BACKEND_TIMER = "timer"
internal const val BACKEND_WACOM = "wacom"
internal const val BACKEND_HISTOGRAM = "histogram"

/** Root modes shown in the Root mode menu; [backend] is also the persisted value. */
enum class RootMode(val backend: String) {
    TIMER(BACKEND_TIMER),
    HISTOGRAM(BACKEND_HISTOGRAM),
    WACOM(BACKEND_WACOM),
    ;

    companion object {
        val DEFAULT = WACOM

        fun fromPreference(value: String?): RootMode? = entries.firstOrNull { it.backend == value }
    }
}

/** Maps the two experiment switches of older versions to the single Root mode. */
internal fun rootModeFromLegacySwitches(histogramEnabled: Boolean, experiment99491: Boolean): RootMode =
    when {
        histogramEnabled -> RootMode.HISTOGRAM
        experiment99491 -> RootMode.WACOM
        else -> RootMode.TIMER
    }

internal fun nativeAssetForBackend(release: String, backend: String): String = when (backend) {
    BACKEND_HISTOGRAM -> when (knownKernelProfile(release)) {
        "6.1.57" -> "histogram-6.1.57"
        "6.1.124" -> "histogram-6.1.124"
        else -> "histogram"
    }
    BACKEND_WACOM -> when (knownKernelProfile(release)) {
        "6.1.57" -> "wacom-6.1.57"
        "6.1.124" -> "wacom-6.1.124"
        else -> "wacom"
    }
    else -> timerAssetFor(release)
}

internal fun nativeRemoteForBackend(backend: String): String = "/data/local/tmp/$backend"

internal fun backendLabel(backend: String): String = when (backend) {
    BACKEND_WACOM -> "Wacom 99491"
    BACKEND_HISTOGRAM -> "Histogram 99235"
    else -> "Timer"
}

internal fun backendShortLabel(backend: String): String = when (backend) {
    BACKEND_WACOM -> "wacom 99491"
    BACKEND_HISTOGRAM -> "histogram 99235"
    else -> "timer"
}

internal fun backendNeedsTracePrecheck(backend: String): Boolean = backend != BACKEND_TIMER

/**
 * CLI arguments for the selected backend.
 *
 * Safe mode is a real action in every backend: the timer binary takes
 * `fake safemode`, the wacom and histogram binaries take `run safemode`, and
 * all of them disable every /data/adb/modules entry before ksud loads. It
 * must never be mapped to a logging flag.
 */
internal fun nativeArgsForBackend(backend: String, safeMode: Boolean): String =
    if (backend == BACKEND_TIMER) {
        if (safeMode) "fake safemode" else "fake"
    } else {
        if (safeMode) "run safemode" else "run"
    }

/** Kernel release substring identifying a shipped Timer backend, or null when unknown. */
internal fun knownKernelProfile(release: String): String? =
    listOf("6.1.57", "6.1.124", "6.1.145").firstOrNull { it in release }

internal fun withTemporaryKsud(file: File, onLog: (String) -> Unit, operation: (File) -> Int): Int = try {
    operation(file)
} finally {
    if (file.exists()) {
        val removed = file.delete()
        runCatching { onLog(if (removed) "[ksu] temporary ksud removed" else "[!] cannot remove temporary ksud") }
    }
}
