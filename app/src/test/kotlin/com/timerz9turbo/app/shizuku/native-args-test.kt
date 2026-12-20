package com.timerz9turbo.app.shizuku

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/**
 * Pins the contracts the native backends depend on.
 *
 * 1. Safe mode is a real action, not a verbosity flag, for every backend.
 * 2. Each backend takes its own CLI word and asset.
 * 3. The three Root mode menu entries map to the expected native backend.
 */
class NativeArgsTest {
    @Test
    fun `safe mode is passed to the timer backend as the safemode word`() {
        assertEquals("fake", nativeArgsForBackend(BACKEND_TIMER, safeMode = false))
        assertEquals("fake safemode", nativeArgsForBackend(BACKEND_TIMER, safeMode = true))
    }

    @Test
    fun `safe mode is passed to the wacom backend as the safemode word`() {
        assertEquals("run", nativeArgsForBackend(BACKEND_WACOM, safeMode = false))
        assertEquals("run safemode", nativeArgsForBackend(BACKEND_WACOM, safeMode = true))
    }

    @Test
    fun `safe mode never degrades to a logging flag`() {
        for (backend in listOf(BACKEND_TIMER, BACKEND_WACOM, BACKEND_HISTOGRAM)) {
            val args = nativeArgsForBackend(backend, safeMode = true)
            assertEquals("$args must not use --quiet", false, args.contains("--quiet"))
            assertEquals("$args must carry the safemode word", true,
                args.split(' ').contains("safemode"))
        }
    }

    @Test
    fun `wacom backend selects the wacom asset per release`() {
        assertEquals("wacom", nativeAssetForBackend("6.1.145-android14-11-maybe-dirty", BACKEND_WACOM))
        assertEquals("wacom-6.1.124", nativeAssetForBackend("6.1.124-android14-11-maybe-dirty", BACKEND_WACOM))
        assertEquals("wacom-6.1.57", nativeAssetForBackend("6.1.57-android14-11-maybe-dirty", BACKEND_WACOM))
        assertEquals("/data/local/tmp/wacom", nativeRemoteForBackend(BACKEND_WACOM))
    }

    @Test
    fun `timer mode selects the timer asset per release`() {
        assertEquals("timer", nativeAssetForBackend("6.1.145-android14-11-maybe-dirty", BACKEND_TIMER))
        assertEquals("timer-6.1.124", nativeAssetForBackend("6.1.124-android14-11-maybe-dirty", BACKEND_TIMER))
        assertEquals("timer-6.1.57", nativeAssetForBackend("6.1.57-android14-11-maybe-dirty", BACKEND_TIMER))
        assertEquals("/data/local/tmp/timer", nativeRemoteForBackend(BACKEND_TIMER))
    }

    @Test
    fun `histogram backend selects its own assets and run arguments`() {
        assertEquals("histogram", nativeAssetForBackend("6.1.145-android14-11-maybe-dirty", BACKEND_HISTOGRAM))
        assertEquals("histogram-6.1.124", nativeAssetForBackend("6.1.124-android14-11-maybe-dirty", BACKEND_HISTOGRAM))
        assertEquals("histogram-6.1.57", nativeAssetForBackend("6.1.57-android14-11-maybe-dirty", BACKEND_HISTOGRAM))
        assertEquals("run", nativeArgsForBackend(BACKEND_HISTOGRAM, safeMode = false))
        assertEquals("run safemode", nativeArgsForBackend(BACKEND_HISTOGRAM, safeMode = true))
        assertEquals("/data/local/tmp/histogram", nativeRemoteForBackend(BACKEND_HISTOGRAM))
    }

    @Test
    fun `root modes map to their native backends and default to wacom`() {
        assertEquals(RootMode.WACOM, RootMode.DEFAULT)
        assertEquals(BACKEND_TIMER, RootMode.TIMER.backend)
        assertEquals(BACKEND_HISTOGRAM, RootMode.HISTOGRAM.backend)
        assertEquals(BACKEND_WACOM, RootMode.WACOM.backend)
        assertEquals(RootMode.TIMER, RootMode.fromPreference("timer"))
        assertEquals(RootMode.HISTOGRAM, RootMode.fromPreference("histogram"))
        assertEquals(RootMode.WACOM, RootMode.fromPreference("wacom"))
        assertNull(RootMode.fromPreference(null))
        assertNull(RootMode.fromPreference("unknown"))
    }

    @Test
    fun `legacy experiment switches migrate to the effective root mode`() {
        assertEquals(RootMode.HISTOGRAM, rootModeFromLegacySwitches(histogramEnabled = true, experiment99491 = false))
        assertEquals(RootMode.HISTOGRAM, rootModeFromLegacySwitches(histogramEnabled = true, experiment99491 = true))
        assertEquals(RootMode.WACOM, rootModeFromLegacySwitches(histogramEnabled = false, experiment99491 = true))
        assertEquals(RootMode.TIMER, rootModeFromLegacySwitches(histogramEnabled = false, experiment99491 = false))
    }
}
