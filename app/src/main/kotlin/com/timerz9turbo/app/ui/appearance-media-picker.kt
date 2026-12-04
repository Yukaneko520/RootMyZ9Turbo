package com.timerz9turbo.app.ui

import android.content.Intent
import android.graphics.Bitmap
import android.media.MediaMetadataRetriever
import android.net.Uri
import android.widget.Toast
import androidx.activity.compose.BackHandler
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.MutableState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.listSaver
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext
import com.timerz9turbo.app.R
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

internal data class AppearancePendingMedia(
    val uri: String = "",
    val video: Boolean = false,
    val crop: BackgroundCrop = BackgroundCrop(),
    val imported: Boolean = false,
)

internal class AppearanceMediaPicker(
    private val pendingState: MutableState<AppearancePendingMedia>,
    private val close: (Boolean) -> Unit,
) {
    var pending: AppearancePendingMedia
        get() = pendingState.value
        set(value) {
            if (value.uri != pending.uri || value.video != pending.video) bitmap = null
            pendingState.value = value
        }
    var bitmap by mutableStateOf<Bitmap?>(null)
    val busy get() = pending.uri.isNotEmpty() && bitmap == null
    fun cancel() { bitmap = null; close(true) }
    fun applied() { bitmap = null; close(false) }
}

@Composable
internal fun rememberAppearanceMediaPicker(): AppearanceMediaPicker {
    val context = LocalContext.current
    val store = LocalAppearance.current
    val saved = rememberSaveable(stateSaver = listSaver(
        save = { value: AppearancePendingMedia -> listOf(value.uri, value.video, value.crop.x, value.crop.y, value.crop.zoom, value.imported) },
        restore = { values -> AppearancePendingMedia(
            values[0] as String, values[1] as Boolean,
            BackgroundCrop(values[2] as Float, values[3] as Float, values[4] as Float), values[5] as Boolean,
        ) },
    )) { mutableStateOf(AppearancePendingMedia()) }
    val picker = remember {
        AppearanceMediaPicker(saved) { cancelled ->
            val pending = saved.value
            if (cancelled && pending.imported && pending.uri != store.settings.mediaUri) {
                runCatching {
                    context.contentResolver.releasePersistableUriPermission(
                        Uri.parse(pending.uri), Intent.FLAG_GRANT_READ_URI_PERMISSION,
                    )
                }
            }
            saved.value = AppearancePendingMedia()
        }
    }
    val pending = picker.pending
    BackHandler(enabled = pending.uri.isNotEmpty(), onBack = picker::cancel)
    LaunchedEffect(pending.uri) {
        picker.bitmap = null
        if (pending.uri.isEmpty()) return@LaunchedEffect
        try {
            if (pending.imported) context.contentResolver.takePersistableUriPermission(
                Uri.parse(pending.uri), Intent.FLAG_GRANT_READ_URI_PERMISSION,
            )
            val video = if (!pending.imported) pending.video else withContext(Dispatchers.IO) {
                val source = Uri.parse(pending.uri)
                val mime = runCatching { context.contentResolver.getType(source) }.getOrNull()
                when {
                    mime?.startsWith("video/") == true -> true
                    mime?.startsWith("image/") == true -> false
                    else -> runCatching {
                        MediaMetadataRetriever().use { retriever ->
                            retriever.setDataSource(context, source)
                            retriever.extractMetadata(MediaMetadataRetriever.METADATA_KEY_HAS_VIDEO) == "yes"
                        }
                    }.getOrDefault(false)
                }
            }
            val bitmap = loadBackgroundPreview(context, pending.uri, video) ?: error("Unsupported media")
            if (picker.pending.uri != pending.uri) return@LaunchedEffect
            picker.pending = picker.pending.copy(video = video)
            picker.bitmap = bitmap
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            picker.cancel()
            Toast.makeText(context, R.string.appearance_media_error, Toast.LENGTH_LONG).show()
        }
    }
    return picker
}
