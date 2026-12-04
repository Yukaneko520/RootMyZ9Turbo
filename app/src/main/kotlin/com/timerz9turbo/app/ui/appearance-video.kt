package com.timerz9turbo.app.ui

import android.content.Context
import android.graphics.Matrix
import android.graphics.SurfaceTexture
import android.media.MediaPlayer
import android.net.Uri
import android.view.Surface
import android.view.TextureView
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.viewinterop.AndroidView
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner

@Composable
internal fun VideoBackground(
    uri: String, crop: BackgroundCrop, volume: Float, trackFrames: Boolean,
    onFrame: () -> Unit, onError: () -> Unit, modifier: Modifier = Modifier,
) {
    val context = LocalContext.current
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    val frame by rememberUpdatedState(onFrame)
    val error by rememberUpdatedState(onError)
    val view = remember(context, uri, lifecycle) { BackgroundVideoView(context, uri, { frame() }, { error() }) }
    DisposableEffect(view, lifecycle) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_START) view.setActive(true)
            if (event == Lifecycle.Event.ON_STOP) view.setActive(false)
        }
        lifecycle.addObserver(observer)
        view.setActive(lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED))
        onDispose { lifecycle.removeObserver(observer); view.dispose() }
    }
    key(view) {
        AndroidView(factory = { view }, modifier = modifier, update = { it.update(crop, volume, trackFrames) })
    }
}

private class BackgroundVideoView(
    context: Context, private val uri: String,
    private val onFrame: () -> Unit, private val onError: () -> Unit,
) : TextureView(context), TextureView.SurfaceTextureListener {
    private var player: MediaPlayer? = null
    private var surface: Surface? = null
    private var prepared = false
    private var active = false
    private var disposed = false
    private var failed = false
    private var crop = BackgroundCrop()
    private var volume = 0f
    private var trackFrames = false
    private var videoSize = Size.Zero
    private var framePending = false
    private val frameTask = Runnable {
        framePending = false
        if (trackFrames && active && prepared && !disposed && isAvailable) onFrame()
    }

    init { isOpaque = false; surfaceTextureListener = this }

    fun update(crop: BackgroundCrop, volume: Float, trackFrames: Boolean) {
        if (disposed) return
        if (this.crop != crop) {
            this.crop = crop
            applyCrop()
        }
        val boundedVolume = volume.bounded(0f, 1f, 0f)
        if (this.volume != boundedVolume) {
            this.volume = boundedVolume
            try { player?.setVolume(boundedVolume, boundedVolume) } catch (_: RuntimeException) { fail() }
        }
        this.trackFrames = trackFrames
        if (!trackFrames) cancelFrame()
    }

    fun setActive(value: Boolean) {
        if (active == value || disposed) return
        active = value
        if (!value) cancelFrame()
        if (prepared) try {
            if (value) player?.start() else player?.pause()
        } catch (_: RuntimeException) { fail() }
    }

    override fun onSurfaceTextureAvailable(texture: SurfaceTexture, width: Int, height: Int) {
        if (disposed || failed) return
        try {
            surface = Surface(texture)
            val next = MediaPlayer()
            player = next
            next.setOnPreparedListener {
                if (player === it && !disposed) {
                    prepared = true
                    videoSize = Size(it.videoWidth.toFloat(), it.videoHeight.toFloat())
                    if (videoSize.width <= 0 || videoSize.height <= 0) { fail(); return@setOnPreparedListener }
                    applyCrop()
                    try { if (active) it.start() } catch (_: RuntimeException) { fail() }
                }
            }
            next.setOnVideoSizeChangedListener { current, w, h ->
                if (player === current) { videoSize = Size(w.toFloat(), h.toFloat()); applyCrop() }
            }
            next.setOnErrorListener { current, _, _ -> if (player === current) fail(); true }
            next.isLooping = true
            next.setVolume(volume, volume)
            next.setSurface(surface)
            next.setDataSource(context, Uri.parse(uri))
            next.prepareAsync()
        } catch (_: Exception) { fail() }
    }

    private fun applyCrop() {
        if (width <= 0 || height <= 0 || videoSize == Size.Zero) return
        // MediaPlayer reports display dimensions and the surface applies encoded rotation.
        val rect = backgroundRect(videoSize, Size(width.toFloat(), height.toFloat()), crop)
        setTransform(Matrix().apply {
            setScale(rect.width / width, rect.height / height)
            postTranslate(rect.left, rect.top)
        })
    }

    override fun onSurfaceTextureSizeChanged(texture: SurfaceTexture, width: Int, height: Int) = applyCrop()

    override fun onSurfaceTextureUpdated(texture: SurfaceTexture) {
        if (!trackFrames || framePending || !active || !prepared || disposed) return
        framePending = true
        // TextureView updates during drawing; notify Compose on the next animation frame.
        postOnAnimation(frameTask)
    }

    private fun cancelFrame() {
        removeCallbacks(frameTask)
        framePending = false
    }

    override fun onSurfaceTextureDestroyed(texture: SurfaceTexture): Boolean {
        releasePlayer()
        return true
    }

    private fun fail() {
        if (disposed || failed) return
        failed = true
        releasePlayer()
        onError()
    }

    private fun releasePlayer() {
        cancelFrame()
        val previous = player
        player = null
        prepared = false
        previous?.setOnPreparedListener(null)
        previous?.setOnVideoSizeChangedListener(null)
        previous?.setOnErrorListener(null)
        try { previous?.release() } catch (_: RuntimeException) { /* Already unusable; still release the surface. */ } finally {
            surface?.release(); surface = null
        }
    }

    fun dispose() {
        if (disposed) return
        disposed = true
        releasePlayer()
        surfaceTextureListener = null
    }
}
