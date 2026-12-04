package com.timerz9turbo.app.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.padding
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.timerz9turbo.app.R
import kotlin.math.roundToInt
import top.yukonga.miuix.kmp.basic.Card
import top.yukonga.miuix.kmp.basic.HorizontalDivider
import top.yukonga.miuix.kmp.basic.SmallTitle
import top.yukonga.miuix.kmp.preference.OverlayDropdownPreference
import top.yukonga.miuix.kmp.preference.SliderPreference

@Composable
internal fun AppearanceModeControls(
    value: AppearanceSettings,
    update: (AppearanceSettings) -> Unit,
    onChooseCustom: () -> Unit,
) {
    OverlayDropdownPreference(
        title = stringResource(R.string.appearance_background),
        items = listOf(
            stringResource(R.string.appearance_default),
            stringResource(R.string.appearance_aurora),
            stringResource(R.string.appearance_custom),
        ),
        selectedIndex = when (value.mode) {
            BackgroundMode.DEFAULT -> 0
            BackgroundMode.AURORA -> 1
            else -> 2
        },
        onSelectedIndexChange = { index ->
            when (index) {
                0 -> update(value.copy(mode = BackgroundMode.DEFAULT))
                1 -> update(value.copy(mode = BackgroundMode.AURORA))
                2 -> if (value.mediaUri.isNotEmpty()) update(value.copy(
                    mode = if (value.mediaVideo) BackgroundMode.VIDEO else BackgroundMode.IMAGE,
                )) else onChooseCustom()
            }
        },
    )
}

@Composable
internal fun AppearanceSection(title: String, content: @Composable ColumnScope.() -> Unit) {
    Column {
        SmallTitle(text = title)
        Card(content = content)
    }
}

@Composable
internal fun AppearanceSeparator() {
    HorizontalDivider(Modifier.padding(horizontal = 20.dp))
}

@Composable
internal fun AppearanceGlassControls(value: AppearanceSettings) {
    val store = LocalAppearance.current
    val finished = { store.update(store.settings) }
    AppearanceSection(stringResource(R.string.appearance_card_effects)) {
        AppearanceSlider(stringResource(R.string.appearance_opacity), value.cardOpacity, 0f..1f,
            onFinished = finished) { store.preview(store.settings.copy(cardOpacity = it)) }
        AppearanceSeparator()
        AppearanceSlider(stringResource(R.string.appearance_blur), value.cardBlur, 0f..60f, "dp",
            onFinished = finished) { store.preview(store.settings.copy(cardBlur = it)) }
        AppearanceSeparator()
        AppearanceSlider(stringResource(R.string.appearance_radius), value.cornerRadius, 0f..48f, "dp",
            onFinished = finished) { store.preview(store.settings.copy(cornerRadius = it)) }
        AppearanceSeparator()
        AppearanceSlider(stringResource(R.string.appearance_border), value.glassBorder, 0f..3f, "dp",
            onFinished = finished) { store.preview(store.settings.copy(glassBorder = it)) }
    }
}

@Composable
internal fun AppearanceSlider(
    label: String,
    value: Float,
    range: ClosedFloatingPointRange<Float>,
    unit: String = "%",
    onFinished: () -> Unit = {},
    onChange: (Float) -> Unit,
) {
    val shown = if (unit == "%") "${(value * 100).roundToInt()}%" else "${(value * 10).roundToInt() / 10f} $unit"
    SliderPreference(
        title = label,
        value = value,
        valueText = shown,
        valueRange = range,
        onValueChange = onChange,
        onValueChangeFinished = onFinished,
        insideMargin = PaddingValues(horizontal = 20.dp, vertical = 16.dp),
    )
}
