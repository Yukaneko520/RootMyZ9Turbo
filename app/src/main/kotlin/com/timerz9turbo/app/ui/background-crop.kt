package com.timerz9turbo.app.ui

import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.geometry.Size
import kotlin.math.max

// Normalized position within the available overflow; shared by image, video and crop preview.
internal data class BackgroundCrop(val x: Float = .5f, val y: Float = .5f, val zoom: Float = 1f) {
    fun validated() = BackgroundCrop(x.bounded(0f, 1f, .5f), y.bounded(0f, 1f, .5f), zoom.bounded(1f, 5f, 1f))
}

internal fun backgroundRect(source: Size, viewport: Size, crop: BackgroundCrop): Rect {
    if (!source.width.isFinite() || !source.height.isFinite() || !viewport.width.isFinite() || !viewport.height.isFinite() ||
        source.width <= 0f || source.height <= 0f || viewport.width <= 0f || viewport.height <= 0f) return Rect.Zero
    val c = crop.validated()
    val scale = max(viewport.width / source.width, viewport.height / source.height) * c.zoom
    val w = source.width * scale
    val h = source.height * scale
    val x = -(w - viewport.width).coerceAtLeast(0f) * c.x
    val y = -(h - viewport.height).coerceAtLeast(0f) * c.y
    return Rect(x, y, x + w, y + h)
}
