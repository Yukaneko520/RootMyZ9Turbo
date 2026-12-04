package com.timerz9turbo.app.ui

import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.GraphicsLayerScope
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.unit.LayoutDirection
import org.junit.Assert.assertEquals
import org.junit.Test
import top.yukonga.miuix.kmp.nav.runtime.NavChange
import top.yukonga.miuix.kmp.nav.transition.NavGesture
import top.yukonga.miuix.kmp.nav.transition.NavRole
import top.yukonga.miuix.kmp.nav.transition.NavSwipeEdge
import top.yukonga.miuix.kmp.nav.transition.NavTransitionScope

class BackgroundNavTransitionTest {
    @Test
    fun `covered scenes are hidden at rest and throughout push`() {
        for (depth in listOf(1f, 2f)) {
            assertEquals(0f, layer(depth).alpha, 0f)
        }
        for (change in listOf(NavChange.Push, NavChange.MultiPush(2))) {
            for (depth in listOf(.01f, .5f, 1f)) {
                assertEquals(0f, layer(depth, change).alpha, 0f)
            }
        }
        assertEquals(1f, layer(0f).alpha, 0f)
    }

    @Test
    fun `pop reveals the covered scene as the outgoing scene moves away`() {
        assertEquals(0f, layer(1f, NavChange.Pop).alpha, 0f)
        assertEquals(.5f, layer(.5f, NavChange.Pop).alpha, 0f)
        assertEquals(.75f, layer(.25f, NavChange.Pop).alpha, 0f)
        assertEquals(1f, layer(0f, NavChange.Pop).alpha, 0f)
    }

    @Test
    fun `back swipe reveals covered content even before the push change is replaced`() {
        val gesture = NavGesture(progress = .5f, swipeEdge = NavSwipeEdge.Left, touchY = 400f)
        assertEquals(.5f, layer(.5f, NavChange.Push, gesture).alpha, 0f)
        assertEquals(200f, layer(-.5f, NavChange.Push, gesture).translationX, 0f)
    }

    @Test
    fun `rtl mirrors incoming outgoing and covered horizontal movement`() {
        for ((depth, expectedLtr) in listOf(-1f to 400f, -.5f to 200f, 0f to 0f, .5f to -50f, 1f to -100f)) {
            val ltr = layer(depth, NavChange.Pop)
            val rtl = layer(depth, NavChange.Pop, direction = LayoutDirection.Rtl)
            assertEquals(expectedLtr, ltr.translationX, 0f)
            assertEquals(-expectedLtr, rtl.translationX, 0f)
            assertEquals(ltr.alpha, rtl.alpha, 0f)
        }
    }

    private fun layer(
        depth: Float,
        change: NavChange = NavChange.None,
        gesture: NavGesture? = null,
        direction: LayoutDirection = LayoutDirection.Ltr,
    ): GraphicsLayerScope {
        val scope = object : NavTransitionScope {
            override val relativeDepth = depth
            override val role = if (depth > 0f) NavRole.Covered else NavRole.Top
            override val change = change
            override val gesture = gesture
            override val layoutSize = IntSize(400, 800)
            override val layoutDirection = direction
            override val density = Density(1f)
        }
        val modifier = with(backgroundNavTransition) { Modifier.transformEntry(scope) }
        val element = modifier.foldIn(emptyList<Modifier.Element>()) { elements, item -> elements + item }.single()
        // Execute the real graphicsLayer block without needing a rendered Compose hierarchy.
        val blockField = element.javaClass.getDeclaredField("block").apply { isAccessible = true }
        @Suppress("UNCHECKED_CAST")
        val block = blockField.get(element) as GraphicsLayerScope.() -> Unit
        return GraphicsLayerScope().apply(block)
    }
}
