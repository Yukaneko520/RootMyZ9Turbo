package com.timerz9turbo.app.data

import android.content.Context
import android.net.Uri
import android.os.Environment
import com.timerz9turbo.app.domain.model.DebugSettings
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowBuild

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class TimerRepositoryTest {
    @Test
    fun `fresh install uses the branded log destination`() {
        val repository = TimerRepository(RuntimeEnvironment.getApplication())
        try {
            assertEquals(DebugSettings(true, "Download/RootMyZ9Turbo-log"), repository.debugSettings())
        } finally { repository.close() }
    }

    @Test
    fun `legacy default migrates without changing existing log files or export toggle`() {
        val context = RuntimeEnvironment.getApplication()
        context.getSharedPreferences("ghostlock_prefs", Context.MODE_PRIVATE).edit()
            .putString("debug_export_location", "Download/timerZ9Turbo-log")
            .putBoolean("debug_export_enabled", false).commit()
        val directory = File(Environment.getExternalStorageDirectory(), "Download/timerZ9Turbo-log")
        directory.mkdirs()
        val existing = File.createTempFile("timerz9turbo-timer-", ".log", directory).apply { writeText("saved session") }
        val repository = TimerRepository(context)
        try {
            assertEquals(DebugSettings(false, "Download/RootMyZ9Turbo-log"), repository.debugSettings())
            assertEquals("saved session", existing.readText())
            assertTrue(directory.listFiles()!!.contains(existing))
        } finally {
            repository.close()
            existing.delete()
        }
    }

    @Test
    fun `legacy folder explicitly selected through SAF retains its destination and tree`() {
        val context = RuntimeEnvironment.getApplication()
        val tree = "content://com.android.externalstorage.documents/tree/primary%3ADownload%2FtimerZ9Turbo-log"
        val repository = TimerRepository(context)
        try {
            repository.setDebugExportLocation("Download/timerZ9Turbo-log", tree)
            assertEquals("Download/timerZ9Turbo-log", repository.debugSettings().exportLocation)
            val prefs = context.getSharedPreferences("ghostlock_prefs", Context.MODE_PRIVATE)
            assertEquals(tree, prefs.getString("debug_export_tree_uri", null))
        } finally { repository.close() }
    }

    @Test
    fun `custom paths and similarly named legacy folders remain unchanged`() {
        val repository = TimerRepository(RuntimeEnvironment.getApplication())
        try {
            for (path in listOf("Download/custom", "Download/timerZ9Turbo-log/archive", "Download/TimerZ9Turbo-log")) {
                repository.setDebugExportLocation(path)
                assertEquals(path, repository.debugSettings().exportLocation)
            }
        } finally { repository.close() }
    }

    @Test
    fun `selected log folder retains its URI and access permission`() {
        val context = RuntimeEnvironment.getApplication()
        val tree = Uri.parse("content://com.android.externalstorage.documents/tree/primary%3AZ9tb")
        val first = TimerRepository(context)
        try {
            first.setDebugExportLocation("Z9tb", tree.toString())
        } finally { first.close() }
        val second = TimerRepository(context)
        try {
            assertEquals("Z9tb", second.debugSettings().exportLocation)
            val prefs = context.getSharedPreferences("ghostlock_prefs", Context.MODE_PRIVATE)
            assertEquals(tree.toString(), prefs.getString("debug_export_tree_uri", null))
            val permission = context.contentResolver.persistedUriPermissions.single { it.uri == tree }
            assertTrue(permission.isReadPermission && permission.isWritePermission)
            second.setDebugExportLocation("Download/Timer")
            assertNull(prefs.getString("debug_export_tree_uri", null))
        } finally { second.close() }
    }

    @Test
    fun `manager and export preferences survive repository recreation`() {
        val context = RuntimeEnvironment.getApplication()
        context.getSharedPreferences("ghostlock_prefs", Context.MODE_PRIVATE).edit().clear()
            .putString("manager_package", "com.sukisu.ultra").commit()
        val first = TimerRepository(context)
        try {
            assertEquals("com.sukisu.ultra", first.selectedManagerPackage())
            first.setDebugExportLocation("Download/Timer")
            first.setDebugExportEnabled(false)
        } finally { first.close() }
        val second = TimerRepository(context)
        try {
            assertEquals("com.sukisu.ultra", second.selectedManagerPackage())
            assertEquals(DebugSettings(false, "Download/Timer"), second.debugSettings())
        } finally { second.close() }
    }

    @Test
    fun `uptime cooldown defaults to 60 and persists across instances`() {
        val context = RuntimeEnvironment.getApplication()
        val first = TimerRepository(context)
        try {
            assertEquals(60, first.uptimeCooldownSeconds())
            first.setUptimeCooldownSeconds(180)
            assertEquals(180, first.uptimeCooldownSeconds())
        } finally { first.close() }
        val second = TimerRepository(context)
        try {
            assertEquals(180, second.uptimeCooldownSeconds())
        } finally { second.close() }
    }

    @Test
    fun `experiment 99491 defaults on and preserves an explicit opt out`() {
        val context = RuntimeEnvironment.getApplication()
        val first = TimerRepository(context)
        try {
            assertTrue(first.experiment99491Enabled())
            first.setExperiment99491Enabled(false)
            assertFalse(first.experiment99491Enabled())
        } finally { first.close() }
        val second = TimerRepository(context)
        try {
            assertFalse(second.experiment99491Enabled())
        } finally { second.close() }
    }

    @Test
    fun `device support does not depend on removed profiles`() {
        ShadowBuild.setDevice("PD2352")
        val repository = TimerRepository(RuntimeEnvironment.getApplication())
        try {
            assertTrue(repository.snapshot().kernelSupported)
            repository.setSafeModeEnabled(true)
            assertTrue(repository.snapshot().safeModeEnabled)
            ShadowBuild.setDevice("unrelated-device")
            ShadowBuild.setProduct("unrelated-product")
            ShadowBuild.setModel("unrelated-model")
            assertFalse(repository.snapshot().kernelSupported)
        } finally { repository.close() }
    }

    @Test
    fun `experiment 99491 bypasses the device gate for known kernels`() {
        val previous = System.getProperty("os.version")
        try {
            System.setProperty("os.version", "6.1.57-android14-11-maybe-dirty")
            ShadowBuild.setDevice("unrelated-device")
            ShadowBuild.setProduct("unrelated-product")
            ShadowBuild.setModel("unrelated-model")
            val repository = TimerRepository(RuntimeEnvironment.getApplication())
            try {
                repository.setExperiment99491Enabled(false)
                assertFalse(repository.snapshot().kernelSupported)
                repository.setExperiment99491Enabled(true)
                assertTrue(repository.snapshot().kernelSupported)
                repository.setExperiment99491Enabled(false)
                assertFalse(repository.snapshot().kernelSupported)
            } finally { repository.close() }
        } finally {
            if (previous != null) System.setProperty("os.version", previous)
        }
    }

    @Test
    fun `experiment 99491 stays closed for unknown kernels`() {
        val previous = System.getProperty("os.version")
        try {
            System.setProperty("os.version", "6.6.89-android15-8-g0879e4330b3c")
            ShadowBuild.setDevice("unrelated-device")
            ShadowBuild.setProduct("unrelated-product")
            ShadowBuild.setModel("unrelated-model")
            val repository = TimerRepository(RuntimeEnvironment.getApplication())
            try {
                repository.setExperiment99491Enabled(true)
                assertFalse(repository.snapshot().kernelSupported)
                repository.setExperiment99491Enabled(false)
            } finally { repository.close() }
        } finally {
            if (previous != null) System.setProperty("os.version", previous)
        }
    }

    @Test
    fun `export location rejects traversal and normalizes repeated separators`() {
        assertEquals("Download/Timer", normalizeDebugLocation(" /Download//Timer/ "))
        assertEquals(DebugSettings().exportLocation, normalizeDebugLocation("Download/../other"))
        assertEquals(DebugSettings().exportLocation, normalizeDebugLocation(null))
    }
}
