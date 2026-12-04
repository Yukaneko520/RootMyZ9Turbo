package com.timerz9turbo.app.ui

import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.requiredSize
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.derivedStateOf
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.input.nestedscroll.nestedScroll
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.res.colorResource
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.timerz9turbo.app.BuildConfig
import com.timerz9turbo.app.R
import top.yukonga.miuix.kmp.basic.CardDefaults
import top.yukonga.miuix.kmp.basic.Icon
import top.yukonga.miuix.kmp.basic.IconButton
import top.yukonga.miuix.kmp.basic.MiuixScrollBehavior
import top.yukonga.miuix.kmp.basic.Scaffold
import top.yukonga.miuix.kmp.basic.SmallTitle
import top.yukonga.miuix.kmp.basic.SmallTopAppBar
import top.yukonga.miuix.kmp.basic.Text
import top.yukonga.miuix.kmp.basic.rememberTopAppBarState
import top.yukonga.miuix.kmp.icon.MiuixIcons
import top.yukonga.miuix.kmp.icon.extended.Back
import top.yukonga.miuix.kmp.preference.ArrowPreference
import top.yukonga.miuix.kmp.theme.MiuixTheme
import top.yukonga.miuix.kmp.utils.overScrollVertical
import top.yukonga.miuix.kmp.utils.scrollEndHaptic

@Composable
internal fun AboutScreen(onBack: () -> Unit) {
    val scrollBehavior = MiuixScrollBehavior(rememberTopAppBarState())
    val listState = rememberLazyListState()
    val heroHeight = 300.dp
    val heroHeightPx = with(LocalDensity.current) { heroHeight.toPx() }
    val scrollProgress = remember(listState, heroHeightPx) {
        derivedStateOf {
            if (listState.firstVisibleItemIndex > 0) 1f
            else (listState.firstVisibleItemScrollOffset / heroHeightPx).coerceIn(0f, 1f)
        }
    }
    val uriHandler = LocalUriHandler.current

    Scaffold(
        containerColor = Color.Transparent,
        topBar = {
            SmallTopAppBar(
                color = if (LocalAppearance.current.settings.mode == BackgroundMode.DEFAULT) MiuixTheme.colorScheme.background else Color.Transparent,
                title = stringResource(R.string.about),
                titleColor = MiuixTheme.colorScheme.onSurface.copy(
                    alpha = ((scrollProgress.value - 0.35f) / 0.65f).coerceIn(0f, 1f),
                ),
                scrollBehavior = scrollBehavior,
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(
                            imageVector = MiuixIcons.Back,
                            contentDescription = stringResource(R.string.action_back),
                        )
                    }
                },
            )
        },
    ) { paddingValues ->
        LazyColumn(
            state = listState,
            modifier = Modifier
                .fillMaxSize()
                .scrollEndHaptic()
                .overScrollVertical()
                .nestedScroll(scrollBehavior.nestedScrollConnection),
            contentPadding = pageContentPadding(
                paddingValues, top = 0.dp, bottom = 0.dp, horizontalMin = 0.dp,
            ),
        ) {
            item(key = "hero") {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(heroHeight),
                    contentAlignment = Alignment.Center,
                ) {
                    Column(
                        modifier = Modifier.graphicsLayer {
                            alpha = (1f - scrollProgress.value * 1.4f).coerceIn(0f, 1f)
                            translationY = scrollProgress.value * heroHeightPx * 0.18f
                        },
                        horizontalAlignment = Alignment.CenterHorizontally,
                    ) {
                        top.yukonga.miuix.kmp.basic.Card(
                            modifier = Modifier.size(88.dp),
                            cornerRadius = 24.dp,
                            insideMargin = PaddingValues(0.dp),
                            colors = CardDefaults.defaultColors(
                                color = colorResource(R.color.launcher_icon_background),
                            ),
                        ) {
                            Box(
                                modifier = Modifier.fillMaxSize(),
                                contentAlignment = Alignment.Center,
                            ) {
                                Image(
                                painter = painterResource(R.mipmap.ic_launcher),
                                    contentDescription = null,
                                    modifier = Modifier.requiredSize(132.dp),
                                )
                            }
                        }
                        Text(
                            text = stringResource(R.string.app_name),
                            modifier = Modifier.padding(top = 12.dp),
                            fontSize = 35.sp,
                            fontWeight = FontWeight.Bold,
                            color = MiuixTheme.colorScheme.onBackground,
                        )
                        Text(
                            text = "v${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE})",
                            modifier = Modifier.padding(top = 4.dp),
                            fontSize = 14.sp,
                            color = MiuixTheme.colorScheme.onSurfaceVariantSummary,
                        )
                    }
                }
            }

            item(key = "project-title") {
                SmallTitle(text = stringResource(R.string.about_project))
            }
            item(key = "project-source") {
                AboutLink(
                    title = "Source code",
                    summary = "github.com/Yukaneko520/RootMyZ9Turbo",
                    onClick = { uriHandler.openUri("https://github.com/Yukaneko520/RootMyZ9Turbo") },
                )
            }
            item(key = "source") {
                AboutLink(
                    title = stringResource(R.string.about_source_code),
                    summary = "github.com/YuKongA/ghostlock-app",
                    onClick = { uriHandler.openUri("https://github.com/YuKongA/ghostlock-app") },
                )
            }
            item(key = "origins-title") {
                SmallTitle(text = stringResource(R.string.about_origins))
            }
            item(key = "cve98260") {
                AboutLink("CVE-2026-98260", "github.com/YuKongA/CVE-2026-98260") {
                    uriHandler.openUri("https://github.com/YuKongA/CVE-2026-98260")
                }
            }
            item(key = "timerroot") {
                AboutLink("TimerRoot", "github.com/kpgc10kai/TimerRoot") {
                    uriHandler.openUri("https://github.com/kpgc10kai/TimerRoot")
                }
            }
            item(key = "infinitycore") {
                AboutLink("InfinityCore-Android-CVE-2026-98260", "github.com/ylh440104/InfinityCore-Android-CVE-2026-98260") {
                    uriHandler.openUri("https://github.com/ylh440104/InfinityCore-Android-CVE-2026-98260")
                }
            }
            item(key = "cve99491") {
                AboutLink("CVE-2026-99491", "github.com/woshigenm/CVE-2026-99491") {
                    uriHandler.openUri("https://github.com/woshigenm/CVE-2026-99491")
                }
            }

            item(key = "licenses-title") {
                SmallTitle(text = stringResource(R.string.about_open_source))
            }
            item(key = "license-native") {
                AboutLink("MIT (native timer)", "github.com/YuKongA/CVE-2026-98260/LICENSE") {
                    uriHandler.openUri("https://github.com/YuKongA/CVE-2026-98260/blob/main/LICENSE")
                }
            }
            item(key = "license-wacom") {
                AboutLink("GPL-2.0-only (wacom CVE-2026-99491)", "github.com/woshigenm/CVE-2026-99491") {
                    uriHandler.openUri("https://github.com/woshigenm/CVE-2026-99491")
                }
            }
            item(key = "license") {
                AboutLink("Apache License 2.0 (app)", "github.com/YukongA/ghostlock-app/LICENSE") {
                    uriHandler.openUri("https://github.com/YuKongA/ghostlock-app/blob/main/LICENSE")
                }
            }
            item(key = "miuix") {
                AboutLink("miuix", "github.com/compose-miuix-ui/miuix") {
                    uriHandler.openUri("https://github.com/compose-miuix-ui/miuix")
                }
            }
            item(key = "shizuku") {
                AboutLink("Shizuku", "github.com/RikkaApps/Shizuku") {
                    uriHandler.openUri("https://github.com/RikkaApps/Shizuku")
                }
            }
            item(key = "copyright") {
                Text(
                    text = stringResource(R.string.opensource_info),
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 28.dp, vertical = 16.dp),
                    textAlign = TextAlign.Center,
                    fontSize = 13.sp,
                    color = MiuixTheme.colorScheme.onSurfaceVariantSummary,
                )
            }
            item(key = "bottom-space") {
                Spacer(
                    Modifier
                        .height(24.dp)
                        .navigationBarsPadding()
                )
            }
        }
    }
}

@Composable
private fun AboutLink(title: String, summary: String, onClick: () -> Unit) {
    AppearanceCard(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 12.dp)
            .padding(bottom = 12.dp)
    ) {
        ArrowPreference(title = title, summary = summary, onClick = onClick)
    }
}
