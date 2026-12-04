package com.timerz9turbo.app.ui

import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawWithContent
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.layer.drawLayer
import androidx.compose.ui.graphics.drawscope.translate
import androidx.compose.ui.graphics.drawscope.scale
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.layout.positionInRoot
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import top.yukonga.miuix.kmp.basic.Card
import top.yukonga.miuix.kmp.basic.CardColors
import top.yukonga.miuix.kmp.basic.CardDefaults
import top.yukonga.miuix.kmp.squircle.squircleClip
import top.yukonga.miuix.kmp.squircle.squircleBorder
import top.yukonga.miuix.kmp.utils.PressFeedbackType

@Composable
internal fun AppearanceCard(
    modifier: Modifier = Modifier,
    cornerRadius: Dp = LocalAppearance.current.settings.cornerRadius.dp,
    insideMargin: PaddingValues = CardDefaults.InsideMargin,
    colors: CardColors = CardDefaults.defaultColors(),
    pressFeedbackType: PressFeedbackType = PressFeedbackType.None,
    showIndication: Boolean = true,
    onClick: (() -> Unit)? = null,
    content: @Composable ColumnScope.() -> Unit,
) {
    val settings = LocalAppearance.current.settings
    val backdrop = LocalBackdrop.current
    val position = remember { mutableStateOf(Offset.Zero) }
    val glass = modifier.squircleClip(cornerRadius).onGloballyPositioned { position.value = it.positionInRoot() }
        .drawWithContent {
            if (settings.cardBlur > 0f && settings.cardOpacity < 1f) {
                backdrop.frame
                val delta = backdrop.origin - position.value
                translate(delta.x, delta.y) {
                    scale(2f, 2f, pivot = Offset.Zero) { drawLayer(backdrop.blurredLayer) }
                }
            }
            drawContent()
        }.then(if (settings.glassBorder > 0f) Modifier.squircleBorder(settings.glassBorder.dp, Color.White.copy(alpha = .45f), cornerRadius) else Modifier)
    val cardColors = colors.copy(color = colors.color.copy(alpha = colors.color.alpha * settings.cardOpacity))
    if (onClick == null) {
        Card(modifier = glass, cornerRadius = cornerRadius, insideMargin = insideMargin, colors = cardColors, content = content)
    } else {
        Card(modifier = glass, cornerRadius = cornerRadius, insideMargin = insideMargin, colors = cardColors,
            pressFeedbackType = pressFeedbackType, showIndication = showIndication, onClick = onClick, content = content)
    }
}
