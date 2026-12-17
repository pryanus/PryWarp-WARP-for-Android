package com.prywarp.android

import android.graphics.Bitmap
import android.graphics.Canvas
import androidx.activity.ComponentActivity
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import com.prywarp.android.data.AiDnsProbeItem
import com.prywarp.android.data.AiDnsProvider
import com.prywarp.android.data.AppRouteMode
import com.prywarp.android.data.AwgProfile
import com.prywarp.android.data.InstalledAppInfo
import com.prywarp.android.data.PryWarpSettings
import com.prywarp.android.data.RuleItem
import com.prywarp.android.data.TunnelRuntimeState
import com.prywarp.android.data.TunnelStatus
import com.prywarp.android.ui.MainTab
import com.prywarp.android.ui.PryWarpScreenContent
import com.prywarp.android.ui.theme.PryWarpTheme
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import org.robolectric.shadows.ShadowLooper
import java.io.File
import java.io.FileOutputStream

@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [34], qualifiers = "w390dp-h844dp-xxhdpi")
class PryWarpScreenshotTest {

    @get:Rule
    val composeRule = createAndroidComposeRule<ComponentActivity>()

    private val outDirs = listOf(
        File("build/screenshots"),
    )

    private val sampleRuntimeConnected = TunnelRuntimeState(
        status = TunnelStatus.CONNECTED,
        activeProfile = "turbo",
        activeEndpoint = "162.159.192.10:880",
        latencyMs = 42,
        speedMbps = 32.4,
        warpColo = "ARN",
        warpIp = "104.28.214.19",
        logs = listOf(
            "[11:42:01] Ключ WARP зарегистрирован (172.16.0.2)",
            "[11:42:02] Ядро AmneziaWG (turbo) запущено",
            "[11:42:03] WARP активен [OK · BBR]: ARN · turbo · 42 мс · 32.4 Мбит/с",
        ),
    )

    private val sampleApps = listOf(
        InstalledAppInfo("com.google.android.apps.bard", "Gemini", AppRouteMode.FORCE_WARP, false),
        InstalledAppInfo("com.openai.chatgpt", "ChatGPT", AppRouteMode.FORCE_WARP, false),
        InstalledAppInfo("com.spotify.music", "Spotify", AppRouteMode.FORCE_WARP, true),
        InstalledAppInfo("tv.twitch.android.app", "Twitch", AppRouteMode.BY_RULES, false),
        InstalledAppInfo("com.android.chrome", "Chrome", AppRouteMode.BY_RULES, false),
    )

    private val sampleCustomRules = listOf(
        RuleItem(
            domain = "spotify.com",
            enabled = true,
            includeSubdomains = true,
            relatedDomains = listOf("scdn.co", "spotifycdn.com", "audio-ak-spotify-com.akamaized.net"),
        ),
        RuleItem(
            domain = "twitch.tv",
            enabled = true,
            includeSubdomains = true,
            relatedDomains = listOf("ttvnw.net", "jtvnw.net", "twitchcdn.net", "twitchsvc.net", "live-video.net"),
        ),
    )

    private fun saveScreenshot(fileName: String) {
        composeRule.waitForIdle()
        ShadowLooper.idleMainLooper()
        var bmp: Bitmap? = null
        composeRule.runOnUiThread {
            val view = composeRule.activity.window.decorView
            val w = view.width.coerceAtLeast(1080)
            val h = view.height.coerceAtLeast(2200)
            val bitmap = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888)
            val canvas = Canvas(bitmap)
            view.draw(canvas)
            bmp = bitmap
        }
        val finalBmp = requireNotNull(bmp)
        assertTrue(finalBmp.width > 0 && finalBmp.height > 0)
        for (dir in outDirs) {
            dir.mkdirs()
            FileOutputStream(File(dir, fileName)).use { fos ->
                finalBmp.compress(Bitmap.CompressFormat.PNG, 100, fos)
            }
        }
    }

    @Test
    fun render01SitesSelected() {
        composeRule.setContent {
            PryWarpTheme {
                PryWarpScreenContent(
                    settings = PryWarpSettings(
                        routeAllSites = false,
                        customRules = emptyList(),
                    ),
                    runtime = sampleRuntimeConnected,
                    installedApps = sampleApps,
                    initialTab = MainTab.SITES,
                )
            }
        }
        saveScreenshot("screen_01_sites_selected.png")
    }

    @Test
    fun render02SitesAllMode() {
        composeRule.setContent {
            PryWarpTheme {
                PryWarpScreenContent(
                    settings = PryWarpSettings(
                        routeAllSites = true,
                        customRules = sampleCustomRules,
                    ),
                    runtime = sampleRuntimeConnected,
                    installedApps = sampleApps,
                    initialTab = MainTab.SITES,
                    toastMessage = "Весь трафик через WARP",
                )
            }
        }
        saveScreenshot("screen_02_sites_all_mode.png")
    }

    @Test
    fun render03AppsTab() {
        composeRule.setContent {
            PryWarpTheme {
                PryWarpScreenContent(
                    settings = PryWarpSettings(
                        appModes = mapOf(
                            "com.google.android.apps.bard" to AppRouteMode.FORCE_WARP,
                            "com.openai.chatgpt" to AppRouteMode.FORCE_WARP,
                            "ru.sberbankmobile" to AppRouteMode.BYPASS_VPN,
                        ),
                    ),
                    runtime = sampleRuntimeConnected,
                    installedApps = sampleApps,
                    initialTab = MainTab.APPS,
                    toastMessage = "Приложение: через WARP (+8 доменов)",
                )
            }
        }
        saveScreenshot("screen_03_apps_tab.png")
    }

    @Test
    fun render04SettingsTab() {
        composeRule.setContent {
            PryWarpTheme {
                PryWarpScreenContent(
                    settings = PryWarpSettings(
                        awgProfile = AwgProfile.AUTO,
                        mtu = 1280,
                        ipv6Enabled = false,
                    ),
                    runtime = sampleRuntimeConnected,
                    installedApps = sampleApps,
                    initialTab = MainTab.SETTINGS,
                )
            }
        }
        saveScreenshot("screen_04_settings_tab.png")
    }

    @Test
    fun render05BatteryBanner() {
        composeRule.setContent {
            PryWarpTheme {
                PryWarpScreenContent(
                    settings = PryWarpSettings(
                        routeAllSites = false,
                        customRules = sampleCustomRules,
                    ),
                    runtime = sampleRuntimeConnected,
                    installedApps = sampleApps,
                    isBatteryUnrestricted = false,
                    initialTab = MainTab.SITES,
                )
            }
        }
        saveScreenshot("screen_05_battery_banner.png")
    }

    @Test
    fun render06AiDnsTab() {
        composeRule.setContent {
            PryWarpTheme {
                PryWarpScreenContent(
                    settings = PryWarpSettings(
                        aiDnsProvider = AiDnsProvider.AUTO,
                        aiDnsOnlyMode = false,
                    ),
                    runtime = sampleRuntimeConnected.copy(activeAiDnsName = "Comss DNS"),
                    installedApps = sampleApps,
                    aiDnsProbes = listOf(
                        AiDnsProbeItem("comss", "Comss DNS", "https://dns.comss.one/dns-query", "OK", 3, 3, 210, "3/3 AI · 210 мс", true, true, true),
                        AiDnsProbeItem("zapret", "Zapret DNS", "https://dns.zapret.moe/dns-query", "OK", 3, 3, 620, "3/3 AI · 620 мс", true, true, true),
                        AiDnsProbeItem("xbox", "Xbox DNS", "https://xbox-dns.ru/dns-query", "PARTIAL", 1, 3, 310, "1/3 AI · 310 мс", true, false, false),
                    ),
                    initialTab = MainTab.AI_DNS,
                )
            }
        }
        saveScreenshot("screen_06_ai_dns_tab.png")
    }
}
