package com.timerz9turbo.app.ui

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.input.nestedscroll.nestedScroll
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.timerz9turbo.app.R
import top.yukonga.miuix.kmp.basic.Icon
import top.yukonga.miuix.kmp.basic.Card
import top.yukonga.miuix.kmp.basic.BasicComponent
import top.yukonga.miuix.kmp.basic.IconButton
import top.yukonga.miuix.kmp.basic.Scaffold
import top.yukonga.miuix.kmp.basic.TopAppBar
import top.yukonga.miuix.kmp.basic.MiuixScrollBehavior
import top.yukonga.miuix.kmp.basic.rememberTopAppBarState
import top.yukonga.miuix.kmp.icon.MiuixIcons
import top.yukonga.miuix.kmp.icon.extended.Back
import top.yukonga.miuix.kmp.preference.ArrowPreference
import top.yukonga.miuix.kmp.theme.MiuixTheme
import top.yukonga.miuix.kmp.utils.overScrollVertical
import top.yukonga.miuix.kmp.utils.scrollEndHaptic

@Composable
internal fun AppearanceScreen(onBack: () -> Unit) {
    val store = LocalAppearance.current
    val settings = store.settings
    val media = rememberAppearanceMediaPicker()
    val scrollBehavior = MiuixScrollBehavior(rememberTopAppBarState())
    val busy = media.busy
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) media.pending = AppearancePendingMedia(uri.toString(), imported = true)
    }
    val chooseMedia = { if (!busy) picker.launch(arrayOf("image/*", "video/*")) }
    val recrop: () -> Unit = {
        if (!busy && settings.mediaUri.isNotEmpty()) {
            media.pending = AppearancePendingMedia(settings.mediaUri, settings.mediaVideo, settings.crop)
        }
    }
    val pending = media.pending
    val bitmap = media.bitmap
    if (pending.uri.isNotEmpty() && bitmap != null) {
        AppearanceCropScreen(
            request = AppearanceCropRequest(pending.uri, pending.video, bitmap, pending.crop),
            onCancel = media::cancel,
            onCropChange = { media.pending = media.pending.copy(crop = it) },
            onApply = { crop ->
                store.update(store.settings.copy(
                    mode = if (pending.video) BackgroundMode.VIDEO else BackgroundMode.IMAGE,
                    mediaUri = pending.uri, mediaVideo = pending.video, crop = crop,
                ))
                media.applied()
            },
        )
        return
    }
    Scaffold(
        containerColor = Color.Transparent,
        topBar = {
            TopAppBar(
                title = stringResource(R.string.appearance_title),
                color = if (settings.mode == BackgroundMode.DEFAULT) MiuixTheme.colorScheme.background else Color.Transparent,
                scrollBehavior = scrollBehavior,
                navigationIcon = {
                    IconButton(onClick = { if (busy) media.cancel() else onBack() }) {
                        Icon(MiuixIcons.Back, stringResource(R.string.action_back))
                    }
                },
            )
        },
    ) { padding ->
        LazyColumn(
            modifier = Modifier.fillMaxSize().scrollEndHaptic().overScrollVertical()
                .nestedScroll(scrollBehavior.nestedScrollConnection),
            contentPadding = pageContentPadding(padding),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            item {
                AppearanceCard {
                    BasicComponent(
                        title = stringResource(R.string.appearance_preview),
                        summary = stringResource(R.string.appearance_preview_summary),
                    )
                }
            }
            item {
                AppearanceSection(stringResource(R.string.appearance_background)) {
                    AppearanceModeControls(settings, store::update, chooseMedia)
                    AppearanceSeparator()
                    ArrowPreference(
                        title = stringResource(R.string.appearance_choose_media),
                        summary = if (busy) stringResource(R.string.appearance_loading) else null,
                        onClick = chooseMedia,
                    )
                    if (settings.mediaUri.isNotEmpty()) {
                        AppearanceSeparator()
                        ArrowPreference(
                            title = stringResource(R.string.appearance_crop),
                            summary = if (busy) stringResource(R.string.appearance_loading) else null,
                            onClick = recrop,
                        )
                    }
                    AppearanceSeparator()
                    AppearanceSlider(stringResource(R.string.appearance_dim), settings.backgroundDim, 0f..1f,
                        onFinished = { store.update(store.settings) }) {
                        store.preview(store.settings.copy(backgroundDim = it))
                    }
                }
            }
            item { AppearanceGlassControls(settings) }
            if (settings.mode == BackgroundMode.VIDEO) item {
                AppearanceSection(stringResource(R.string.appearance_video_audio)) {
                    AppearanceSlider(stringResource(R.string.appearance_volume), settings.videoVolume, 0f..1f,
                        onFinished = { store.update(store.settings) }) {
                        store.preview(store.settings.copy(videoVolume = it))
                    }
                }
            }
            item {
                Card {
                    ArrowPreference(
                        title = stringResource(R.string.appearance_reset),
                        onClick = { if (!busy) store.update(AppearanceSettings()) },
                    )
                }
            }
        }
    }
}
