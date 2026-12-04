package com.timerz9turbo.app.ui

import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.core.content.edit

internal enum class BackgroundMode { DEFAULT, AURORA, IMAGE, VIDEO }

internal data class AppearanceSettings(
    val mode: BackgroundMode = BackgroundMode.DEFAULT,
    val mediaUri: String = "",
    val mediaVideo: Boolean = false,
    val crop: BackgroundCrop = BackgroundCrop(),
    val cardOpacity: Float = 1f,
    val cardBlur: Float = 0f,
    val backgroundDim: Float = 0f,
    val cornerRadius: Float = 16f,
    val glassBorder: Float = 0f,
    val videoVolume: Float = 0f,
) {
    fun validated() = copy(
        crop = crop.validated(),
        cardOpacity = cardOpacity.bounded(0f, 1f, 1f),
        cardBlur = cardBlur.bounded(0f, 60f, 0f),
        backgroundDim = backgroundDim.bounded(0f, 1f, 0f),
        cornerRadius = cornerRadius.bounded(0f, 48f, 16f),
        glassBorder = glassBorder.bounded(0f, 3f, 0f),
        videoVolume = videoVolume.bounded(0f, 1f, 0f),
    )
}

internal fun Float.bounded(min: Float, max: Float, fallback: Float): Float =
    if (isFinite()) coerceIn(min, max) else fallback

internal class AppearanceStore(context: Context) {
    private val resolver = context.contentResolver
    private val prefs = context.getSharedPreferences("appearance", Context.MODE_PRIVATE)
    var settings by mutableStateOf(load())
        private set

    private fun load(): AppearanceSettings = runCatching {
        AppearanceSettings(
            mode = when (val mode = prefs.getString("mode", "DEFAULT")) {
                "MESH" -> BackgroundMode.AURORA
                else -> BackgroundMode.valueOf(mode!!)
            },
            mediaUri = prefs.getString("uri", "").orEmpty(),
            mediaVideo = prefs.getBoolean("video", false),
            crop = BackgroundCrop(prefs.getFloat("x", .5f), prefs.getFloat("y", .5f), prefs.getFloat("zoom", 1f)),
            cardOpacity = prefs.getFloat("opacity", 1f),
            cardBlur = prefs.getFloat("blur", 0f),
            backgroundDim = prefs.getFloat("dim", 0f),
            cornerRadius = prefs.getFloat("radius", 16f),
            glassBorder = prefs.getFloat("border", 0f),
            videoVolume = prefs.getFloat("volume", 0f),
        ).validated()
    }.getOrDefault(AppearanceSettings())

    fun preview(value: AppearanceSettings) {
        settings = value.validated()
    }

    fun update(value: AppearanceSettings) {
        val previousUri = prefs.getString("uri", "").orEmpty()
        preview(value)
        prefs.edit {
            putString("mode", settings.mode.name); remove("palette")
            putString("uri", settings.mediaUri); putBoolean("video", settings.mediaVideo)
            putFloat("x", settings.crop.x); putFloat("y", settings.crop.y); putFloat("zoom", settings.crop.zoom)
            putFloat("opacity", settings.cardOpacity); putFloat("blur", settings.cardBlur)
            putFloat("dim", settings.backgroundDim); putFloat("radius", settings.cornerRadius)
            putFloat("border", settings.glassBorder); putFloat("volume", settings.videoVolume)
        }
        if (previousUri.isNotEmpty() && previousUri != settings.mediaUri) {
            runCatching { resolver.releasePersistableUriPermission(Uri.parse(previousUri), Intent.FLAG_GRANT_READ_URI_PERMISSION) }
        }
    }
}

internal val LocalAppearance = staticCompositionLocalOf<AppearanceStore> { error("AppearanceStore missing") }
