package com.timerz9turbo.app.ui

import com.timerz9turbo.app.shizuku.RootMode
import org.junit.Assert.assertEquals
import org.junit.Test

class TimerRootModeTest {
    @Test
    fun `root mode picker lists timer histogram then wacom default`() {
        assertEquals(listOf(RootMode.TIMER, RootMode.HISTOGRAM, RootMode.WACOM), ROOT_MODE_OPTIONS)
        assertEquals(RootMode.WACOM, TimerUiState().rootMode)
    }
}
