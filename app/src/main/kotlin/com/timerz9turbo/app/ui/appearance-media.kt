package com.timerz9turbo.app.ui

import android.content.Context
import android.graphics.Bitmap
import android.graphics.ImageDecoder
import android.media.MediaMetadataRetriever
import android.net.Uri
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlin.coroutines.coroutineContext
import kotlin.math.max
import kotlin.math.roundToInt

internal suspend fun loadBackgroundPreview(context: Context, uri: String, video: Boolean): Bitmap? =
    withContext(Dispatchers.IO) {
        try {
            val source = Uri.parse(uri)
            val bitmap = if (video) {
                MediaMetadataRetriever().use { retriever ->
                    retriever.setDataSource(context, source)
                    // Android's retriever applies the encoded rotation, including portrait video.
                    retriever.getScaledFrameAtTime(
                        0, MediaMetadataRetriever.OPTION_CLOSEST_SYNC, 2048, 2048,
                    )
                }
            } else {
                ImageDecoder.decodeBitmap(ImageDecoder.createSource(context.contentResolver, source)) { decoder, info, _ ->
                    val scale = (2048f / max(info.size.width, info.size.height)).coerceAtMost(1f)
                    decoder.setTargetSize(
                        (info.size.width * scale).roundToInt().coerceAtLeast(1),
                        (info.size.height * scale).roundToInt().coerceAtLeast(1),
                    )
                    decoder.allocator = ImageDecoder.ALLOCATOR_SOFTWARE
                }
            }
            try {
                coroutineContext.ensureActive()
                bitmap
            } catch (cancelled: CancellationException) {
                bitmap?.recycle()
                throw cancelled
            }
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            null
        }
    }
