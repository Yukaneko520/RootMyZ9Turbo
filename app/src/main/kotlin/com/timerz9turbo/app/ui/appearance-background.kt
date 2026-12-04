package com.timerz9turbo.app.ui

import android.widget.Toast
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.runtime.withFrameNanos
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.BlurEffect
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.TileMode
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.scale
import androidx.compose.ui.graphics.layer.GraphicsLayer
import androidx.compose.ui.graphics.layer.drawLayer
import androidx.compose.ui.draw.drawWithContent
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.layout.positionInRoot
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.timerz9turbo.app.R
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.sin

internal class AppearanceBackdrop(val layer: GraphicsLayer, val blurredLayer: GraphicsLayer) {
    var origin = Offset.Zero
    var frame by mutableIntStateOf(0)
}
internal val LocalBackdrop = staticCompositionLocalOf<AppearanceBackdrop> { error("Backdrop missing") }

@Composable
internal fun AppearanceBackground(settings: AppearanceSettings, backdrop: AppearanceBackdrop) {
    val context = LocalContext.current
    val blur = with(LocalDensity.current) { settings.cardBlur.dp.toPx() }
    val blurEffect = remember(blur) { if (blur > 0f) BlurEffect(blur / 2f, blur / 2f, TileMode.Clamp) else null }
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    var active by remember(lifecycle) { mutableStateOf(lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)) }
    DisposableEffect(lifecycle) {
        val observer = LifecycleEventObserver { _, _ -> active = lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED) }
        lifecycle.addObserver(observer)
        onDispose { lifecycle.removeObserver(observer) }
    }
    var phase by remember { mutableFloatStateOf(0f) }
    LaunchedEffect(active, settings.mode) {
        if (active && settings.mode == BackgroundMode.AURORA) {
            var previous = withFrameNanos { it }
            while (true) withFrameNanos { now ->
                phase = (phase + (now - previous) / 24_000_000_000f) % 1f
                previous = now
                backdrop.frame++
            }
        }
    }
    var preview by remember(settings.mediaUri, settings.mediaVideo) { mutableStateOf<ImageBitmap?>(null) }
    var failed by remember(settings.mode, settings.mediaUri) { mutableStateOf(false) }
    LaunchedEffect(failed) {
        if (failed) Toast.makeText(context, R.string.appearance_media_error, Toast.LENGTH_LONG).show()
    }
    LaunchedEffect(settings.mode, settings.mediaUri, settings.mediaVideo) {
        if (settings.mode == BackgroundMode.IMAGE) {
            preview = loadBackgroundPreview(context, settings.mediaUri, false)?.asImageBitmap()
            if (preview == null) failed = true
        }
    }
    Box(Modifier.fillMaxSize().onGloballyPositioned { backdrop.origin = it.positionInRoot() }
        .drawWithContent {
            if (blur > 0f && settings.cardOpacity < 1f) {
                // Record the native texture directly; blur needs only a quarter of the pixel area.
                backdrop.frame
                backdrop.layer.record { this@drawWithContent.drawContent() }
                backdrop.blurredLayer.record(size = IntSize((size.width / 2f).toInt(), (size.height / 2f).toInt())) {
                    scale(.5f, .5f, pivot = Offset.Zero) { drawLayer(backdrop.layer) }
                }
                backdrop.blurredLayer.renderEffect = blurEffect
                drawLayer(backdrop.layer)
            } else {
                drawContent()
            }
        }) {
        Canvas(Modifier.fillMaxSize()) {
            drawRect(Color.Black)
            when {
                failed -> Unit
                settings.mode == BackgroundMode.AURORA -> drawAurora(phase)
                settings.mode == BackgroundMode.IMAGE -> preview?.let { drawBackgroundImage(it, settings.crop) }
            }
        }
        if (settings.mode == BackgroundMode.VIDEO && !failed) VideoBackground(
            uri = settings.mediaUri, crop = settings.crop, volume = settings.videoVolume,
            trackFrames = blur > 0f && settings.cardOpacity < 1f,
            onFrame = { backdrop.frame++ }, onError = { failed = true }, modifier = Modifier.fillMaxSize(),
        )
        if (settings.backgroundDim > 0f) Canvas(Modifier.fillMaxSize()) {
            drawRect(Color.Black.copy(alpha = settings.backgroundDim))
        }
    }
}

internal fun DrawScope.drawBackgroundImage(bitmap: ImageBitmap, crop: BackgroundCrop) {
    val rect = backgroundRect(Size(bitmap.width.toFloat(), bitmap.height.toFloat()), size, crop)
    drawImage(bitmap, dstOffset = IntOffset(rect.left.toInt(), rect.top.toInt()),
        dstSize = IntSize(rect.width.toInt().coerceAtLeast(1), rect.height.toInt().coerceAtLeast(1)))
}

private val auroraColors = listOf(Color(0xFF183E60), Color(0xFF40BFA3), Color(0xFF7462B8), Color(0xFF152D49))

private fun DrawScope.drawAurora(phase: Float) {
    val colors = auroraColors
    drawRect(colors.last())
    val angle = phase * 2f * PI.toFloat()
    colors.forEachIndexed { index, color ->
        val a = angle + index * 2f * PI.toFloat() / colors.size
        val center = Offset(size.width * (.5f + .46f * cos(a)), size.height * (.5f + .43f * sin(a * 1.0f)))
        drawRect(Brush.radialGradient(listOf(color, color.copy(alpha = 0f)), center,
            radius = size.maxDimension * .85f))
    }
}
