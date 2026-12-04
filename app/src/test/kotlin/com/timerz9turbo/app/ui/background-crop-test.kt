package com.timerz9turbo.app.ui

import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.geometry.Size
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class BackgroundCropTest {
    @Test
    fun `landscape image fills portrait viewport and pans to either horizontal edge`() {
        val source = Size(400f, 200f)
        val viewport = Size(100f, 200f)
        assertRect(Rect(-150f, 0f, 250f, 200f), backgroundRect(source, viewport, BackgroundCrop()))
        assertRect(Rect(0f, 0f, 400f, 200f), backgroundRect(source, viewport, BackgroundCrop(x = 0f)))
        assertRect(Rect(-300f, 0f, 100f, 200f), backgroundRect(source, viewport, BackgroundCrop(x = 1f)))
    }

    @Test
    fun `portrait image fills landscape viewport and pans to either vertical edge`() {
        val source = Size(200f, 400f)
        val viewport = Size(200f, 100f)
        assertRect(Rect(0f, -150f, 200f, 250f), backgroundRect(source, viewport, BackgroundCrop()))
        assertRect(Rect(0f, 0f, 200f, 400f), backgroundRect(source, viewport, BackgroundCrop(y = 0f)))
        assertRect(Rect(0f, -300f, 200f, 100f), backgroundRect(source, viewport, BackgroundCrop(y = 1f)))
    }

    @Test
    fun `square image covers tall viewport without stretching`() {
        assertRect(
            Rect(-50f, 0f, 150f, 200f),
            backgroundRect(Size(250f, 250f), Size(100f, 200f), BackgroundCrop()),
        )
    }

    @Test
    fun `zoom preserves the chosen position within both overflows`() {
        assertRect(
            Rect(-75f, -75f, 325f, 125f),
            backgroundRect(Size(400f, 200f), Size(100f, 100f), BackgroundCrop(.25f, .75f, 2f)),
        )
        assertRect(
            Rect(-.375f, -.75f, 2.625f, 1.25f),
            backgroundRect(Size(3f, 2f), Size(1.5f, 1f), BackgroundCrop(.25f, .75f, 2f)),
        )
    }

    @Test
    fun `extreme aspect ratios still fill the viewport`() {
        val viewport = Size(100f, 200f)
        assertRect(Rect(-999950f, 0f, 1000050f, 200f),
            backgroundRect(Size(10000f, 1f), viewport, BackgroundCrop()))
        assertRect(Rect(0f, -499900f, 100f, 500100f),
            backgroundRect(Size(1f, 10000f), viewport, BackgroundCrop()))
    }

    @Test
    fun `invalid source or viewport dimensions have no drawable rectangle`() {
        val valid = Size(100f, 200f)
        for (invalid in listOf(0f, -1f, Float.NaN, Float.POSITIVE_INFINITY, Float.NEGATIVE_INFINITY)) {
            for (size in listOf(Size(invalid, 200f), Size(100f, invalid))) {
                assertEquals("source $size", Rect.Zero, backgroundRect(size, valid, BackgroundCrop()))
                assertEquals("viewport $size", Rect.Zero, backgroundRect(valid, size, BackgroundCrop()))
            }
        }
    }

    @Test
    fun `invalid crop values clamp or return to a centered unzoomed image`() {
        assertEquals(BackgroundCrop(0f, 1f, 5f), BackgroundCrop(-2f, 3f, 10f).validated())
        assertEquals(BackgroundCrop(1f, 0f, 1f), BackgroundCrop(2f, -3f, -10f).validated())
        for (invalid in listOf(Float.NaN, Float.POSITIVE_INFINITY, Float.NEGATIVE_INFINITY)) {
            assertEquals(BackgroundCrop(), BackgroundCrop(invalid, invalid, invalid).validated())
            assertRect(Rect(-50f, 0f, 150f, 100f),
                backgroundRect(Size(400f, 200f), Size(100f, 100f), BackgroundCrop(invalid, invalid, invalid)))
        }
    }

    @Test
    fun `all pan positions cover the viewport and keep the source aspect ratio`() {
        val viewport = Size(117f, 253f)
        for (source in listOf(Size(320f, 181f), Size(181f, 320f), Size(100f, 100f))) {
            for (position in listOf(0f, .3f, 1f)) {
                for (zoom in listOf(1f, 1.7f, 5f)) {
                    val rect = backgroundRect(source, viewport, BackgroundCrop(position, 1f - position, zoom))
                    assertTrue(rect.left <= .001f && rect.top <= .001f)
                    assertTrue(rect.right >= viewport.width - .001f && rect.bottom >= viewport.height - .001f)
                    assertEquals(source.width / source.height, rect.width / rect.height, .0001f)
                }
            }
        }
    }

    private fun assertRect(expected: Rect, actual: Rect) {
        assertEquals(expected.left, actual.left, .001f)
        assertEquals(expected.top, actual.top, .001f)
        assertEquals(expected.right, actual.right, .001f)
        assertEquals(expected.bottom, actual.bottom, .001f)
    }
}
