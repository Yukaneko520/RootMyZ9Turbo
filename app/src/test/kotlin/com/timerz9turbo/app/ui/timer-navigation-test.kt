package com.timerz9turbo.app.ui

import org.junit.Assert.assertEquals
import org.junit.Test
import top.yukonga.miuix.kmp.nav.core.navBackStackOf

class TimerNavigationTest {
    @Test
    fun `main advanced adb root appearance and about participate in navigation`() {
        assertEquals(listOf(TimerScreen.Main), navigationPath(TimerUiState()))
        assertEquals(listOf(TimerScreen.Main, TimerScreen.Advanced), navigationPath(TimerUiState(advancedScreenVisible = true)))
        assertEquals(listOf(TimerScreen.Main, TimerScreen.Advanced, TimerScreen.AdbRoot),
            navigationPath(TimerUiState(advancedScreenVisible = true, adbRootScreenVisible = true)))
        assertEquals(listOf(TimerScreen.Main, TimerScreen.Advanced, TimerScreen.About),
            navigationPath(TimerUiState(advancedScreenVisible = true, aboutVisible = true)))
        assertEquals(listOf(TimerScreen.Main), navigationPath(TimerUiState(aboutVisible = true)))
        assertEquals(listOf(TimerScreen.Main, TimerScreen.Advanced, TimerScreen.Appearance),
            navigationPath(TimerUiState(advancedScreenVisible = true, appearanceScreenVisible = true)))
        assertEquals(listOf(TimerScreen.Main), navigationPath(TimerUiState(appearanceScreenVisible = true)))
        // The status banner opens the ADB setup without the Advanced screen.
        assertEquals(listOf(TimerScreen.Main, TimerScreen.AdbRoot),
            navigationPath(TimerUiState(adbRootScreenVisible = true)))
    }

    @Test
    fun `closing advanced removes its nested screens`() {
        for (child in listOf(TimerScreen.Appearance, TimerScreen.About)) {
            val stack = navBackStackOf(TimerScreen.Main, TimerScreen.Advanced, child)
            syncNavigationPath(stack, navigationPath(TimerUiState(appearanceScreenVisible = true, aboutVisible = true)))
            assertEquals(listOf(TimerScreen.Main), stack.toList())
        }
    }

    @Test
    fun `closing appearance returns to advanced and switching children replaces the old child`() {
        val stack = navBackStackOf(TimerScreen.Main, TimerScreen.Advanced, TimerScreen.Appearance)
        syncNavigationPath(stack, navigationPath(TimerUiState(advancedScreenVisible = true)))
        assertEquals(listOf(TimerScreen.Main, TimerScreen.Advanced), stack.toList())
        syncNavigationPath(stack, navigationPath(TimerUiState(advancedScreenVisible = true, aboutVisible = true)))
        assertEquals(listOf(TimerScreen.Main, TimerScreen.Advanced, TimerScreen.About), stack.toList())
        syncNavigationPath(stack, navigationPath(TimerUiState(advancedScreenVisible = true, appearanceScreenVisible = true)))
        assertEquals(listOf(TimerScreen.Main, TimerScreen.Advanced, TimerScreen.Appearance), stack.toList())
    }
}
