package com.timerz9turbo.app.ui

import android.graphics.Bitmap
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.detectTransformGestures
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalWindowInfo
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import com.timerz9turbo.app.R
import top.yukonga.miuix.kmp.basic.ButtonDefaults
import top.yukonga.miuix.kmp.basic.Card
import top.yukonga.miuix.kmp.basic.Icon
import top.yukonga.miuix.kmp.basic.IconButton
import top.yukonga.miuix.kmp.basic.Scaffold
import top.yukonga.miuix.kmp.basic.SmallTopAppBar
import top.yukonga.miuix.kmp.basic.Text
import top.yukonga.miuix.kmp.basic.TextButton
import top.yukonga.miuix.kmp.icon.MiuixIcons
import top.yukonga.miuix.kmp.icon.extended.Back
import top.yukonga.miuix.kmp.theme.MiuixTheme

internal data class AppearanceCropRequest(
    val uri: String,
    val video: Boolean,
    val bitmap: Bitmap,
    val crop: BackgroundCrop,
)

@Composable
internal fun AppearanceCropScreen(
    request: AppearanceCropRequest,
    onCancel: () -> Unit,
    onCropChange: (BackgroundCrop) -> Unit,
    onApply: (BackgroundCrop) -> Unit,
) {
    val draft by rememberUpdatedState(request.crop)
    val window = LocalWindowInfo.current.containerSize
    val aspect = window.width.coerceAtLeast(1).toFloat() / window.height.coerceAtLeast(1)
    val description = stringResource(R.string.appearance_crop_instructions)
    BackHandler(onBack = onCancel)
    Scaffold(
        containerColor = MiuixTheme.colorScheme.surface,
        topBar = {
            SmallTopAppBar(
                title = stringResource(R.string.appearance_crop),
                color = MiuixTheme.colorScheme.surface,
                navigationIcon = {
                    IconButton(onClick = onCancel) {
                        Icon(MiuixIcons.Back, stringResource(R.string.action_cancel))
                    }
                },
                actions = {
                    TextButton(
                        text = stringResource(R.string.appearance_apply),
                        onClick = { onApply(draft.validated()) },
                        colors = ButtonDefaults.textButtonColorsPrimary(),
                    )
                },
            )
        },
    ) { padding ->
        Column(Modifier.fillMaxSize().padding(padding).padding(horizontal = 16.dp)) {
            BoxWithConstraints(
                Modifier.weight(1f).fillMaxWidth().padding(vertical = 12.dp),
                contentAlignment = Alignment.Center,
            ) {
                // Match the complete app viewport, including the area behind system bars.
                val width = minOf(maxWidth, maxHeight * aspect)
                CropViewport(request.bitmap, draft, onCropChange, description,
                    Modifier.size(width, width / aspect).clip(RoundedCornerShape(16.dp)))
            }
            Card(Modifier.fillMaxWidth().padding(bottom = 12.dp)) {
                Row(Modifier.fillMaxWidth().padding(start = 20.dp, end = 8.dp, top = 8.dp),
                    verticalAlignment = Alignment.CenterVertically) {
                    Text(description, modifier = Modifier.weight(1f).padding(end = 12.dp),
                        color = MiuixTheme.colorScheme.onSurfaceVariantSummary)
                    TextButton(stringResource(R.string.appearance_crop_reset),
                        onClick = { onCropChange(BackgroundCrop()) })
                }
                AppearanceSlider(stringResource(R.string.appearance_crop_zoom), draft.zoom, 1f..5f, "×") {
                    onCropChange(draft.copy(zoom = it))
                }
            }
        }
    }
}

@Composable
private fun CropViewport(
    bitmap: Bitmap,
    crop: BackgroundCrop,
    onCropChange: (BackgroundCrop) -> Unit,
    description: String,
    modifier: Modifier,
) {
    val draft by rememberUpdatedState(crop)
    var viewport by remember { mutableStateOf(Size.Zero) }
    val image = remember(bitmap) { bitmap.asImageBitmap() }
    val source = Size(image.width.toFloat(), image.height.toFloat())
    Canvas(
        modifier.background(Color.Black)
            .onSizeChanged { viewport = Size(it.width.toFloat(), it.height.toFloat()) }
            .semantics { contentDescription = description }
            .pointerInput(bitmap) {
                detectTransformGestures { centroid, pan, zoom, _ ->
                    val old = backgroundRect(source, viewport, draft)
                    val nextZoom = (draft.zoom * zoom).coerceIn(1f, 5f)
                    val next = backgroundRect(source, viewport, draft.copy(zoom = nextZoom))
                    val ratio = nextZoom / draft.zoom
                    val left = centroid.x - (centroid.x - old.left) * ratio + pan.x
                    val top = centroid.y - (centroid.y - old.top) * ratio + pan.y
                    val overflowX = next.width - viewport.width
                    val overflowY = next.height - viewport.height
                    onCropChange(BackgroundCrop(
                        x = if (overflowX > 0f) (-left / overflowX).coerceIn(0f, 1f) else .5f,
                        y = if (overflowY > 0f) (-top / overflowY).coerceIn(0f, 1f) else .5f,
                        zoom = nextZoom,
                    ))
                }
            },
    ) {
        drawBackgroundImage(image, draft)
        for (index in 1..2) {
            val x = size.width * index / 3f
            val y = size.height * index / 3f
            drawLine(Color.White.copy(alpha = .3f), Offset(x, 0f), Offset(x, size.height), 1.dp.toPx())
            drawLine(Color.White.copy(alpha = .3f), Offset(0f, y), Offset(size.width, y), 1.dp.toPx())
        }
    }
}
