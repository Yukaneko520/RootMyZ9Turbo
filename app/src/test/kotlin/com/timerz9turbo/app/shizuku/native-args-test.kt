package com.timerz9turbo.app.shizuku

import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * Pins the two contracts the native backends depend on.
 *
 * 1. Safe mode is a real action, not a verbosity flag.  The wacom backend
 *    previously received `run --quiet`, which only silenced logging, so the
 *    module-disable step never ran.
 * 2. Both backends take their own CLI word; the app must not reuse one for
 *    the other.
 */
class NativeArgsTest {
    @Test
    fun `safe mode is passed to the timer backend as the safemode word`() {
        assertEquals("fake", nativeArgs(experiment99491 = false, safeMode = false))
        assertEquals("fake safemode", nativeArgs(experiment99491 = false, safeMode = true))
    }

    @Test
    fun `safe mode is passed to the wacom backend as the safemode word`() {
        assertEquals("run", nativeArgs(experiment99491 = true, safeMode = false))
        assertEquals("run safemode", nativeArgs(experiment99491 = true, safeMode = true))
    }

    @Test
    fun `safe mode never degrades to a logging flag`() {
        for (experiment in listOf(false, true)) {
            val args = nativeArgs(experiment, true)
            assertEquals("$args must not use --quiet", false, args.contains("--quiet"))
            assertEquals("$args must carry the safemode word", true,
                args.split(' ').contains("safemode"))
        }
    }

    @Test
    fun `experiment mode selects the wacom asset per release`() {
        assertEquals("wacom", nativeAssetFor("6.1.145-android14-11-maybe-dirty", true))
        assertEquals("wacom-6.1.124", nativeAssetFor("6.1.124-android14-11-maybe-dirty", true))
        assertEquals("wacom-6.1.57", nativeAssetFor("6.1.57-android14-11-maybe-dirty", true))
    }

    @Test
    fun `default mode selects the timer asset per release`() {
        assertEquals("timer", nativeAssetFor("6.1.145-android14-11-maybe-dirty", false))
        assertEquals("timer-6.1.124", nativeAssetFor("6.1.124-android14-11-maybe-dirty", false))
        assertEquals("timer-6.1.57", nativeAssetFor("6.1.57-android14-11-maybe-dirty", false))
    }
}
