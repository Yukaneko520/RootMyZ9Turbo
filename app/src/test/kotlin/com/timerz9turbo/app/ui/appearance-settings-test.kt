package com.timerz9turbo.app.ui

import android.content.Context
import org.junit.Assert.assertEquals
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class AppearanceSettingsTest {
    private lateinit var context: Context

    @Before
    fun clearPreferences() {
        context = RuntimeEnvironment.getApplication()
        context.getSharedPreferences("appearance", Context.MODE_PRIVATE).edit().clear().commit()
    }

    @Test
    fun `fresh install preserves the original background and card appearance`() {
        val settings = AppearanceStore(context).settings
        assertEquals(BackgroundMode.DEFAULT, settings.mode)
        assertEquals("", settings.mediaUri)
        assertEquals(false, settings.mediaVideo)
        assertEquals(BackgroundCrop(.5f, .5f, 1f), settings.crop)
        assertEquals(1f, settings.cardOpacity, 0f)
        assertEquals(0f, settings.cardBlur, 0f)
        assertEquals(0f, settings.backgroundDim, 0f)
        assertEquals(16f, settings.cornerRadius, 0f)
        assertEquals(0f, settings.glassBorder, 0f)
        assertEquals(0f, settings.videoVolume, 0f)
    }

    @Test
    fun `every background mode round trips with media and visual settings`() {
        val store = AppearanceStore(context)
        for (mode in BackgroundMode.entries) {
            val settings = AppearanceSettings(
                mode = mode, mediaUri = "content://media/external/video/media/123",
                mediaVideo = true, crop = BackgroundCrop(.2f, .8f, 2.5f), cardOpacity = .6f,
                cardBlur = 22.5f, backgroundDim = .3f, cornerRadius = 31.5f,
                glassBorder = 1.5f, videoVolume = .25f,
            )
            store.update(settings)
            assertEquals(settings, store.settings)
            assertEquals(settings, AppearanceStore(context).settings)
        }
    }

    @Test
    fun `changing one preference leaves all other defaults intact`() {
        val store = AppearanceStore(context)
        store.update(store.settings.copy(mode = BackgroundMode.AURORA))
        assertEquals(AppearanceSettings(mode = BackgroundMode.AURORA), AppearanceStore(context).settings)
        store.update(AppearanceSettings())
        assertEquals(AppearanceSettings(), AppearanceStore(context).settings)
    }

    @Test
    fun `legacy mesh migrates to aurora while retaining media and visual settings`() {
        val expected = AppearanceSettings(
            mode = BackgroundMode.AURORA, mediaUri = "content://media/external/video/media/123",
            mediaVideo = true, crop = BackgroundCrop(.2f, .8f, 2.5f), cardOpacity = .6f,
            cardBlur = 22.5f, backgroundDim = .3f, cornerRadius = 31.5f,
            glassBorder = 1.5f, videoVolume = .25f,
        )
        val preferences = context.getSharedPreferences("appearance", Context.MODE_PRIVATE)
        AppearanceStore(context).update(expected)
        preferences.edit().putString("mode", "MESH").putString("palette", "DREAMY").commit()

        val migrated = AppearanceStore(context)
        assertEquals(expected, migrated.settings)
        migrated.update(migrated.settings)
        assertEquals("AURORA", preferences.getString("mode", null))
        assertEquals(false, preferences.contains("palette"))
        assertEquals(expected, AppearanceStore(context).settings)
    }

    @Test
    fun `preview sanitizes in memory and only update persists the selection`() {
        val store = AppearanceStore(context)
        val saved = AppearanceSettings(mode = BackgroundMode.AURORA, cardOpacity = .7f)
        store.update(saved)
        val preview = saved.copy(mode = BackgroundMode.IMAGE, cardOpacity = 2f, cardBlur = Float.NaN)

        store.preview(preview)
        assertEquals(preview.validated(), store.settings)
        assertEquals(saved, AppearanceStore(context).settings)

        store.update(store.settings)
        assertEquals(preview.validated(), AppearanceStore(context).settings)
    }

    @Test
    fun `finite values outside slider ranges clamp to their endpoints`() {
        assertEquals(AppearanceSettings(cardOpacity = 0f, cardBlur = 0f, backgroundDim = 0f,
            cornerRadius = 0f, glassBorder = 0f, videoVolume = 0f), allNumbers(-10f).validated())
        assertEquals(AppearanceSettings(cardOpacity = 1f, cardBlur = 60f, backgroundDim = 1f,
            cornerRadius = 48f, glassBorder = 3f, videoVolume = 1f), allNumbers(100f).validated())
    }

    @Test
    fun `nonfinite visual settings return to defaults and persist sanitized values`() {
        val store = AppearanceStore(context)
        for (invalid in listOf(Float.NaN, Float.POSITIVE_INFINITY, Float.NEGATIVE_INFINITY)) {
            val settings = allNumbers(invalid).copy(crop = BackgroundCrop(invalid, invalid, invalid))
            assertEquals(AppearanceSettings(), settings.validated())
            store.update(settings)
            assertEquals(AppearanceSettings(), store.settings)
            assertEquals(AppearanceSettings(), AppearanceStore(context).settings)
        }
    }

    @Test
    fun `stored invalid numeric values are sanitized on load`() {
        context.getSharedPreferences("appearance", Context.MODE_PRIVATE).edit()
            .putFloat("opacity", Float.NaN).putFloat("blur", Float.POSITIVE_INFINITY)
            .putFloat("dim", 9f).putFloat("radius", -2f).putFloat("border", 50f)
            .putFloat("volume", Float.NEGATIVE_INFINITY)
            .putFloat("x", -4f).putFloat("y", Float.NaN).putFloat("zoom", 0f).commit()
        assertEquals(AppearanceSettings(crop = BackgroundCrop(0f, .5f, 1f),
            backgroundDim = 1f, cornerRadius = 0f, glassBorder = 3f), AppearanceStore(context).settings)
    }

    @Test
    fun `unknown enum or wrong stored type safely falls back to defaults`() {
        val preferences = context.getSharedPreferences("appearance", Context.MODE_PRIVATE)
        for (key in listOf("mode", "palette")) {
            preferences.edit().clear().putString(key, "REMOVED_VALUE").commit()
            assertEquals(AppearanceSettings(), AppearanceStore(context).settings)
        }
        preferences.edit().clear().putString("opacity", "not a float").commit()
        assertEquals(AppearanceSettings(), AppearanceStore(context).settings)
    }

    private fun allNumbers(value: Float) = AppearanceSettings(
        cardOpacity = value, cardBlur = value, backgroundDim = value,
        cornerRadius = value, glassBorder = value, videoVolume = value,
    )
}
