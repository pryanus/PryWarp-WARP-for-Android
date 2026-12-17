package com.prywarp.android.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.prywarp.android.BuildConfig
import com.prywarp.android.R
import com.prywarp.android.data.AiDnsCatalog
import com.prywarp.android.data.AiDnsProbeItem
import com.prywarp.android.data.AiDnsProvider
import com.prywarp.android.data.AppRouteMode
import com.prywarp.android.data.AwgProfile
import com.prywarp.android.data.CdnScanner
import com.prywarp.android.data.DomainDatabase
import com.prywarp.android.data.InstalledAppInfo
import com.prywarp.android.data.PryWarpRepository
import com.prywarp.android.data.PryWarpSettings
import com.prywarp.android.data.RuleItem
import com.prywarp.android.data.TunnelRuntimeState
import com.prywarp.android.data.TunnelStatus
import com.prywarp.android.data.UpdateCheckState
import com.prywarp.android.data.UpdateChecker
import com.prywarp.android.data.UpdateStatus
import com.prywarp.android.ui.theme.PryColors
import com.prywarp.android.vpn.PryWarpVpnService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

internal enum class MainTab { SITES, APPS, AI_DNS, SETTINGS }
private enum class AppFilter { ALL, WARP, BYPASS }

@Composable
fun PryWarpScreen(
    repo: PryWarpRepository,
    isBatteryUnrestricted: Boolean = true,
    batteryBannerSnoozed: Boolean = false,
    onRequestBatteryUnrestricted: () -> Unit = {},
    onOpenAppBatterySettings: () -> Unit = {},
    onDismissBatteryBanner: () -> Unit = {},
    onToggleTunnel: () -> Unit,
    onRotateTunnel: () -> Unit,
    onReloadTunnelIfActive: () -> Unit,
    onExportJson: () -> Unit,
    onImportJson: () -> Unit,
    onCheckUpdates: () -> Unit,
    onDownloadAndInstallUpdate: () -> Unit = {},
    onOpenUrl: (String) -> Unit,
    toastMessage: String,
    onShowToast: (String) -> Unit,
) {
    val settings by repo.settings.collectAsState()
    val runtime by repo.runtime.collectAsState()
    val installedApps by repo.installedApps.collectAsState()
    val updateState by repo.updateState.collectAsState()
    val aiDnsProbes by repo.aiDnsProbeResults.collectAsState()
    var scanningDomain by remember { mutableStateOf<String?>(null) }
    var probingAiDns by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()

    PryWarpScreenContent(
        settings = settings,
        runtime = runtime,
        installedApps = installedApps,
        updateState = updateState,
        aiDnsProbes = aiDnsProbes,
        probingAiDns = probingAiDns,
        isBatteryUnrestricted = isBatteryUnrestricted,
        batteryBannerSnoozed = batteryBannerSnoozed,
        onRequestBatteryUnrestricted = onRequestBatteryUnrestricted,
        onOpenAppBatterySettings = onOpenAppBatterySettings,
        onDismissBatteryBanner = onDismissBatteryBanner,
        scanningDomain = scanningDomain,
        toastMessage = toastMessage,
        onToggleTunnel = onToggleTunnel,
        onRotateTunnel = onRotateTunnel,
        onToggleRouteAll = {
            val nextAll = !settings.routeAllSites
            repo.updateSettings { it.copy(routeAllSites = nextAll) }
            onReloadTunnelIfActive()
            onShowToast(if (nextAll) "Весь трафик через WARP" else "Только избранные адреса и приложения")
        },
        onAddDomain = { raw ->
            val res = repo.addCustomDomain(raw)
            res.onSuccess { item ->
                onReloadTunnelIfActive()
                val cdnCount = item.relatedDomains.size
                val msg = if (cdnCount > 0) "Добавлен ${item.domain} (+$cdnCount CDN)" else "Добавлен ${item.domain}"
                onShowToast(msg)
            }
            res.exceptionOrNull()?.message
        },
        onToggleDiscord = {
            repo.updateSettings { it.copy(discordEnabled = !it.discordEnabled) }
            onReloadTunnelIfActive()
        },
        onToggleYoutube = {
            repo.updateSettings { it.copy(youtubeEnabled = !it.youtubeEnabled) }
            onReloadTunnelIfActive()
        },
        onToggleSpotify = {
            repo.updateSettings { it.copy(spotifyEnabled = !it.spotifyEnabled) }
            onReloadTunnelIfActive()
        },
        onToggleTelegram = {
            repo.updateSettings { it.copy(telegramEnabled = !it.telegramEnabled) }
            onReloadTunnelIfActive()
        },
        onToggleCustom = { dom ->
            repo.toggleCustomDomain(dom)
            onReloadTunnelIfActive()
        },
        onRemoveCustom = { dom ->
            repo.removeCustomDomain(dom)
            onReloadTunnelIfActive()
            onShowToast("Удалён $dom")
        },
        onScanCdn = { rule ->
            if (scanningDomain == null) {
                scanningDomain = rule.domain
                scope.launch {
                    val found = CdnScanner.discoverForDomain(
                        domain = rule.domain,
                        useLocalSocks = runtime.status == TunnelStatus.CONNECTED,
                        domainDb = repo.domainDb,
                    )
                    val merged = (rule.relatedDomains + found).distinct()
                    val added = merged.size - rule.relatedDomains.size
                    if (added > 0) {
                        repo.updateSettings { s ->
                            s.copy(
                                customRules = s.customRules.map { r ->
                                    if (r.domain == rule.domain) r.copy(relatedDomains = merged) else r
                                }
                            )
                        }
                        onReloadTunnelIfActive()
                        onShowToast("+$added CDN для ${rule.domain}")
                    } else {
                        onShowToast("Новых CDN для ${rule.domain} не найдено")
                    }
                    scanningDomain = null
                }
            }
        },
        onAppModeChange = { pkg, mode ->
            repo.setAppMode(pkg, mode)
            onReloadTunnelIfActive()
            val extraCount = if (mode == AppRouteMode.FORCE_WARP) {
                repo.domainDb.getCompanionDomainsForPackage(pkg).size
            } else 0
            val label = when (mode) {
                AppRouteMode.FORCE_WARP -> if (extraCount > 0) "через WARP (+$extraCount доменов)" else "через WARP"
                AppRouteMode.BYPASS_VPN -> "напрямую (вне VPN)"
                AppRouteMode.BY_RULES -> "удалено из списка"
            }
            onShowToast("Приложение: $label")
        },
        onLoadApps = {
            scope.launch { repo.loadInstalledApps() }
        },
        onRefreshApps = {
            scope.launch {
                repo.loadInstalledApps()
                onShowToast("Список приложений обновлён")
            }
        },
        onSelectProfile = { profile ->
            repo.updateSettings { it.copy(awgProfile = profile) }
            onReloadTunnelIfActive()
            onShowToast("Профиль: ${profile.title.substringBefore(" (")}")
        },
        onResetWarpKey = {
            repo.clearWarpAccount()
            onShowToast("Ключ WARP сброшен — создастся при следующем подключении")
            if (runtime.status == TunnelStatus.CONNECTED) {
                onRotateTunnel()
            }
        },
        onExportJson = onExportJson,
        onImportJson = onImportJson,
        onCopyGithubUrl = {
            onShowToast("Ссылка скопирована в буфер")
        },
        onAutoUpdateToggle = { enabled ->
            repo.updateSettings { it.copy(autoUpdateCheck = enabled) }
        },
        onCheckUpdates = onCheckUpdates,
        onDownloadAndInstallUpdate = onDownloadAndInstallUpdate,
        onOpenUrl = onOpenUrl,
        onSelectAiDnsProvider = { provider ->
            repo.updateSettings { s ->
                s.copy(
                    aiDnsProvider = provider,
                    aiDnsOnlyMode = if (provider == AiDnsProvider.OFF) false else s.aiDnsOnlyMode,
                )
            }
            onReloadTunnelIfActive()
            val label = if (provider == AiDnsProvider.OFF) "AI DNS выключен" else "AI DNS: ${provider.title}"
            onShowToast(label)
        },
        onToggleAiDnsOnlyMode = { onlyMode ->
            repo.updateSettings { s ->
                val prov = if (onlyMode && s.aiDnsProvider == AiDnsProvider.OFF) AiDnsProvider.AUTO else s.aiDnsProvider
                s.copy(aiDnsOnlyMode = onlyMode, aiDnsProvider = prov)
            }
            onReloadTunnelIfActive()
            onShowToast(if (onlyMode) "Режим: только AI DNS (без WARP)" else "Режим: WARP + AI DNS")
        },
        onSaveAiDnsCustomUrl = { rawUrl ->
            val trimmed = rawUrl.trim()
            repo.updateSettings { s ->
                s.copy(
                    aiDnsCustomUrl = trimmed,
                    aiDnsProvider = if (trimmed.isNotBlank()) AiDnsProvider.CUSTOM else s.aiDnsProvider,
                )
            }
            onReloadTunnelIfActive()
            onShowToast(if (trimmed.isNotBlank()) "Свой DNS сохранён" else "Свой DNS очищен")
        },
        onToggleAiDnsService = { svcId ->
            repo.toggleAiDnsService(svcId)
            onReloadTunnelIfActive()
        },
        onProbeAiDns = {
            if (!probingAiDns) {
                probingAiDns = true
                scope.launch {
                    val raw = withContext(Dispatchers.IO) {
                        runCatching {
                            prywarpcore.Prywarpcore.probeAiDnsJson(settings.aiDnsCustomUrl, 6_500L)
                        }.getOrDefault("")
                    }
                    val items = PryWarpVpnService.parseAiDnsProbeResults(raw)
                    if (items.isNotEmpty()) {
                        repo.setAiDnsProbeResults(items)
                        val best = items.firstOrNull { it.okCount > 0 }
                        if (best != null) {
                            repo.saveCachedAutoAiDns(best.name, best.url)
                            onShowToast("Лучший: ${best.name} (${best.latencyMs} мс)")
                        } else {
                            onShowToast("Рабочий AI DNS сейчас не ответил")
                        }
                    } else {
                        onShowToast("Не удалось проверить AI DNS")
                    }
                    probingAiDns = false
                }
            }
        },
    )
}

@Composable
internal fun PryWarpScreenContent(
    settings: PryWarpSettings,
    runtime: TunnelRuntimeState,
    installedApps: List<InstalledAppInfo>,
    updateState: UpdateCheckState = UpdateCheckState(),
    aiDnsProbes: List<AiDnsProbeItem> = emptyList(),
    probingAiDns: Boolean = false,
    isBatteryUnrestricted: Boolean = true,
    batteryBannerSnoozed: Boolean = false,
    onRequestBatteryUnrestricted: () -> Unit = {},
    onOpenAppBatterySettings: () -> Unit = {},
    onDismissBatteryBanner: () -> Unit = {},
    scanningDomain: String? = null,
    toastMessage: String = "",
    initialTab: MainTab = MainTab.SITES,
    initialPickerOpen: Boolean = false,
    onToggleTunnel: () -> Unit = {},
    onRotateTunnel: () -> Unit = {},
    onToggleRouteAll: () -> Unit = {},
    onAddDomain: (String) -> String? = { null },
    onToggleDiscord: () -> Unit = {},
    onToggleYoutube: () -> Unit = {},
    onToggleSpotify: () -> Unit = {},
    onToggleTelegram: () -> Unit = {},
    onToggleCustom: (String) -> Unit = {},
    onRemoveCustom: (String) -> Unit = {},
    onScanCdn: (RuleItem) -> Unit = {},
    onAppModeChange: (String, AppRouteMode) -> Unit = { _, _ -> },
    onLoadApps: () -> Unit = {},
    onRefreshApps: () -> Unit = {},
    onSelectProfile: (AwgProfile) -> Unit = {},
    onResetWarpKey: () -> Unit = {},
    onExportJson: () -> Unit = {},
    onImportJson: () -> Unit = {},
    onCopyGithubUrl: () -> Unit = {},
    onAutoUpdateToggle: (Boolean) -> Unit = {},
    onCheckUpdates: () -> Unit = {},
    onDownloadAndInstallUpdate: () -> Unit = {},
    onOpenUrl: (String) -> Unit = {},
    onSelectAiDnsProvider: (AiDnsProvider) -> Unit = {},
    onToggleAiDnsOnlyMode: (Boolean) -> Unit = {},
    onSaveAiDnsCustomUrl: (String) -> Unit = {},
    onToggleAiDnsService: (String) -> Unit = {},
    onProbeAiDns: () -> Unit = {},
) {
    var activeTab by remember { mutableStateOf(initialTab) }
    var domainInput by remember { mutableStateOf("") }
    var domainError by remember { mutableStateOf("") }

    var appSearch by remember { mutableStateOf("") }
    var appFilter by remember { mutableStateOf(AppFilter.ALL) }
    var showAppPicker by remember { mutableStateOf(initialPickerOpen) }
    var batteryBannerDismissed by remember { mutableStateOf(false) }

    LaunchedEffect(activeTab, showAppPicker) {
        if ((activeTab == MainTab.APPS || showAppPicker) && installedApps.isEmpty()) {
            onLoadApps()
        }
    }

    val activeRules = remember(settings.customRules) {
        settings.customRules.filter { it.enabled }
    }
    val activePresetsCount = activeRules.size

    val configuredAppsCount = settings.appModes.size

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(PryColors.Canvas)
            .statusBarsPadding()
            .navigationBarsPadding()
            .imePadding()
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        // 1. Header
        PryHeader(isConnected = runtime.status == TunnelStatus.CONNECTED)

        // 2. Tunnel Status Card
        TunnelStatusCard(
            runtime = runtime,
            onToggle = onToggleTunnel,
            onRotate = onRotateTunnel,
        )

        // 2b. Startup Battery Restriction Check Banner (snoozable in SharedPreferences for 7-14 days)
        if (!isBatteryUnrestricted && !batteryBannerSnoozed && !batteryBannerDismissed) {
            BatteryRestrictionBanner(
                onFix = onRequestBatteryUnrestricted,
                onDismiss = {
                    batteryBannerDismissed = true
                    onDismissBatteryBanner()
                },
            )
        }

        // 3. Prominent Route Mode Switcher (Selected <-> All sites)
        RouteModeCard(
            routeAll = settings.routeAllSites,
            activeDomains = activeRules.map { it.domain },
            onToggleMode = onToggleRouteAll,
        )

        // 4. 4-Tab Strip (Сайты | Прилож. | AI DNS | Настр.)
        TabStrip(
            activeTab = activeTab,
            sitesBadge = if (settings.routeAllSites) "(Все)" else if (activePresetsCount > 0) "($activePresetsCount)" else "",
            appsBadge = if (configuredAppsCount > 0) "($configuredAppsCount)" else "",
            aiDnsActive = settings.aiDnsProvider != AiDnsProvider.OFF,
            hasUpdateAvailable = updateState.status == UpdateStatus.AVAILABLE,
            onSelect = { activeTab = it },
        )

        // 5. Active Tab Content
        Box(modifier = Modifier.weight(1f).fillMaxWidth()) {
            when (activeTab) {
                MainTab.SITES -> SitesTab(
                    settings = settings,
                    domainInput = domainInput,
                    domainError = domainError,
                    scanningDomain = scanningDomain,
                    onDomainInputChange = {
                        domainInput = it
                        if (domainError.isNotEmpty()) domainError = ""
                    },
                    onAddDomain = { raw ->
                        val err = onAddDomain(raw)
                        if (err == null) {
                            domainInput = ""
                            domainError = ""
                        } else {
                            domainError = err
                        }
                    },
                    onToggleCustom = onToggleCustom,
                    onRemoveCustom = onRemoveCustom,
                    onScanCdn = onScanCdn,
                )

                MainTab.APPS -> AppsTab(
                    apps = installedApps,
                    filter = appFilter,
                    onFilterChange = { appFilter = it },
                    onOpenPicker = {
                        appSearch = ""
                        showAppPicker = true
                    },
                    onModeChange = onAppModeChange,
                )

                MainTab.AI_DNS -> AiDnsTab(
                    settings = settings,
                    runtime = runtime,
                    probes = aiDnsProbes,
                    probing = probingAiDns,
                    onSelectProvider = onSelectAiDnsProvider,
                    onToggleOnlyMode = onToggleAiDnsOnlyMode,
                    onSaveCustomUrl = onSaveAiDnsCustomUrl,
                    onToggleService = onToggleAiDnsService,
                    onProbe = onProbeAiDns,
                )

                MainTab.SETTINGS -> SettingsTab(
                    settings = settings,
                    runtime = runtime,
                    updateState = updateState,
                    isBatteryUnrestricted = isBatteryUnrestricted,
                    onRequestBatteryUnrestricted = onRequestBatteryUnrestricted,
                    onOpenAppBatterySettings = onOpenAppBatterySettings,
                    onSelectProfile = onSelectProfile,
                    onResetWarpKey = onResetWarpKey,
                    onExportJson = onExportJson,
                    onImportJson = onImportJson,
                    onCopyGithubUrl = onCopyGithubUrl,
                    onAutoUpdateToggle = onAutoUpdateToggle,
                    onCheckUpdates = onCheckUpdates,
                    onDownloadAndInstallUpdate = onDownloadAndInstallUpdate,
                    onOpenUrl = onOpenUrl,
                )
            }
        }

        // 6. Quiet Footer + Live Toast
        HorizontalDivider(thickness = 1.dp, color = PryColors.Border)
        Row(
            modifier = Modifier.fillMaxWidth().padding(top = 2.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = "PryWarp — Android · v${BuildConfig.VERSION_NAME}",
                color = PryColors.TextMuted,
                fontSize = 12.sp,
                maxLines = 1,
            )
            if (toastMessage.isNotEmpty()) {
                Text(
                    text = toastMessage,
                    color = PryColors.Ok,
                    fontSize = 12.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.padding(start = 12.dp),
                )
            }
        }
    }

    if (showAppPicker) {
        AppPickerDialog(
            apps = installedApps,
            search = appSearch,
            onSearchChange = { appSearch = it },
            onRefresh = onRefreshApps,
            onPickMode = { pkg, mode ->
                onAppModeChange(pkg, mode)
                showAppPicker = false
            },
            onDismiss = { showAppPicker = false },
        )
    }
}

@Composable
private fun PryHeader(isConnected: Boolean) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Image(
                painter = painterResource(
                    id = if (isConnected) R.drawable.ic_prywarp_on else R.drawable.ic_prywarp_off
                ),
                contentDescription = "PryWarp",
                modifier = Modifier.size(28.dp).clip(RoundedCornerShape(6.dp)),
            )
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(5.dp),
            ) {
                Text(
                    text = "PryWarp",
                    color = PryColors.TextPrimary,
                    fontSize = 17.5.sp,
                    fontWeight = FontWeight.SemiBold,
                    letterSpacing = (-0.2).sp,
                    maxLines = 1,
                )
                Text(
                    text = "— WARP для Android",
                    color = PryColors.TextMuted,
                    fontSize = 17.5.sp,
                    fontWeight = FontWeight.Medium,
                    letterSpacing = (-0.2).sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }
        Text(
            text = "v${BuildConfig.VERSION_NAME}",
            color = PryColors.TextMuted,
            fontSize = 12.sp,
            fontFamily = FontFamily.Monospace,
        )
    }
}

@Composable
private fun TunnelStatusCard(
    runtime: TunnelRuntimeState,
    onToggle: () -> Unit,
    onRotate: () -> Unit,
) {
    val isDnsOnly = runtime.activeProfile == "ai_dns"
    val dotColor = when (runtime.status) {
        TunnelStatus.CONNECTED -> PryColors.Ok
        TunnelStatus.CONNECTING -> PryColors.Warn
        TunnelStatus.ERROR -> PryColors.Err
        TunnelStatus.STOPPED -> PryColors.TextMuted
    }
    val titleText = when (runtime.status) {
        TunnelStatus.CONNECTED -> if (isDnsOnly) "AI DNS работает" else "WARP работает"
        TunnelStatus.CONNECTING -> if (runtime.reconnecting) "Ожидание сети..." else "Подключение..."
        TunnelStatus.ERROR -> "Ошибка туннеля WARP"
        TunnelStatus.STOPPED -> "WARP выключен"
    }
    val metaText = when (runtime.status) {
        TunnelStatus.CONNECTED -> if (isDnsOnly) {
            "SmartDNS: ${runtime.activeAiDnsName.ifBlank { "AI DNS" }} · без туннеля WARP"
        } else {
            buildList {
                if (runtime.warpColo.isNotBlank()) add(runtime.warpColo)
                val profLabel = when (runtime.activeProfile) {
                    "masque_h3" -> "MASQUE HTTP/3"
                    "masque_h2" -> "MASQUE HTTP/2"
                    else -> "AWG ${runtime.activeProfile.ifBlank { "turbo" }}"
                }
                add(profLabel)
                runtime.latencyMs?.let { add("$it мс") }
                runtime.speedMbps?.takeIf { it >= 1.0 }?.let { add("${it.toInt()} Мбит/с") }
                if (runtime.activeAiDnsName.isNotBlank()) add("AI DNS")
                if (runtime.activeEndpoint.isNotBlank()) add(runtime.activeEndpoint)
            }.joinToString(" · ")
        }

        TunnelStatus.CONNECTING -> runtime.statusDetail.ifBlank { "Поднимаем AmneziaWG и выбираем быстрый узел" }
        TunnelStatus.ERROR -> runtime.errorMessage.ifBlank { "Не удалось поднять туннель" }
        TunnelStatus.STOPPED -> "Весь телефон идёт напрямую без WARP"
    }

    val isRunning = runtime.status == TunnelStatus.CONNECTED || runtime.status == TunnelStatus.CONNECTING

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .background(PryColors.Surface)
            .border(1.dp, PryColors.Border, RoundedCornerShape(12.dp))
            .padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        if (!isRunning) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f).padding(end = 10.dp)) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Box(
                            modifier = Modifier
                                .size(8.dp)
                                .clip(CircleShape)
                                .background(dotColor)
                        )
                        Text(
                            text = titleText,
                            color = PryColors.TextPrimary,
                            fontSize = 16.sp,
                            fontWeight = FontWeight.SemiBold,
                        )
                    }
                    Spacer(modifier = Modifier.height(3.dp))
                    Text(
                        text = metaText,
                        color = if (runtime.status == TunnelStatus.ERROR) PryColors.Err else PryColors.TextMuted,
                        fontSize = 12.5.sp,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                    )
                }

                Button(
                    onClick = onToggle,
                    shape = RoundedCornerShape(8.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = PryColors.SuccessBg,
                        contentColor = Color.White,
                    ),
                    border = BorderStroke(1.dp, PryColors.SuccessBorder),
                    contentPadding = PaddingValues(horizontal = 16.dp, vertical = 0.dp),
                    modifier = Modifier.height(40.dp),
                ) {
                    Text(
                        text = "Включить",
                        fontSize = 13.5.sp,
                        fontWeight = FontWeight.SemiBold,
                    )
                }
            }
        } else {
            Column(modifier = Modifier.fillMaxWidth()) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Box(
                        modifier = Modifier
                            .size(8.dp)
                            .clip(CircleShape)
                            .background(dotColor)
                    )
                    Text(
                        text = titleText,
                        color = PryColors.TextPrimary,
                        fontSize = 16.sp,
                        fontWeight = FontWeight.SemiBold,
                    )
                }
                Spacer(modifier = Modifier.height(3.dp))
                Text(
                    text = metaText,
                    color = PryColors.TextMuted,
                    fontSize = 12.5.sp,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Button(
                    onClick = onToggle,
                    shape = RoundedCornerShape(8.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = PryColors.DangerSolidBg,
                        contentColor = Color.White,
                    ),
                    border = BorderStroke(1.dp, PryColors.DangerSolidBorder),
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 0.dp),
                    modifier = Modifier.weight(1f).height(38.dp),
                ) {
                    Text(
                        text = if (runtime.status == TunnelStatus.CONNECTING) "Отменить" else "Выключить",
                        fontSize = 13.5.sp,
                        fontWeight = FontWeight.SemiBold,
                    )
                }
                if (!isDnsOnly) {
                    OutlinedButton(
                        onClick = onRotate,
                        shape = RoundedCornerShape(8.dp),
                        colors = ButtonDefaults.outlinedButtonColors(
                            containerColor = PryColors.Surface,
                            contentColor = PryColors.TextPrimary,
                        ),
                        border = BorderStroke(1.dp, PryColors.ControlBorder),
                        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 0.dp),
                        modifier = Modifier.height(38.dp),
                    ) {
                        Text(
                            text = "Сброс узла",
                            fontSize = 13.sp,
                            fontWeight = FontWeight.SemiBold,
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun RouteModeCard(
    routeAll: Boolean,
    activeDomains: List<String>,
    onToggleMode: () -> Unit,
) {
    val bg = if (routeAll) PryColors.AllModeBg else PryColors.Surface
    val border = if (routeAll) PryColors.AllModeBorder else PryColors.Border

    val selectedSubtitle = remember(activeDomains) {
        when {
            activeDomains.isEmpty() -> "Добавьте нужные сервисы ниже или переключитесь на все сайты"
            activeDomains.size <= 3 -> "Через WARP: ${activeDomains.joinToString(", ")}"
            else -> "Через WARP: ${activeDomains.take(3).joinToString(", ")} и ещё ${activeDomains.size - 3}"
        }
    }

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .background(bg)
            .border(1.dp, border, RoundedCornerShape(12.dp))
            .padding(12.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(modifier = Modifier.weight(1f).padding(end = 10.dp)) {
            Text(
                text = if (routeAll) "Все сайты через WARP" else "Только избранные сайты",
                color = if (routeAll) PryColors.Ok else PryColors.TextPrimary,
                fontSize = 15.sp,
                fontWeight = FontWeight.SemiBold,
            )
            Spacer(modifier = Modifier.height(2.dp))
            Text(
                text = if (routeAll) {
                    "Весь трафик телефона через WARP, кроме локальных и исключённых"
                } else {
                    selectedSubtitle
                },
                color = PryColors.TextMuted,
                fontSize = 12.sp,
                lineHeight = 16.sp,
            )
        }

        Button(
            onClick = onToggleMode,
            shape = RoundedCornerShape(8.dp),
            colors = ButtonDefaults.buttonColors(
                containerColor = if (routeAll) PryColors.SuccessBg else PryColors.Blue,
                contentColor = Color.White,
            ),
            border = BorderStroke(
                1.dp,
                if (routeAll) PryColors.SuccessBorder else PryColors.BlueBorder,
            ),
            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 0.dp),
            modifier = Modifier.height(36.dp),
        ) {
            Text(
                text = if (routeAll) "К избранным" else "Ко всем сайтам",
                fontSize = 12.5.sp,
                fontWeight = FontWeight.SemiBold,
                maxLines = 1,
            )
        }
    }
}

@Composable
private fun TabStrip(
    activeTab: MainTab,
    sitesBadge: String,
    appsBadge: String,
    aiDnsActive: Boolean,
    hasUpdateAvailable: Boolean,
    onSelect: (MainTab) -> Unit,
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(5.dp),
    ) {
        TabPill(
            label = "Сайты $sitesBadge".trim(),
            selected = activeTab == MainTab.SITES,
            showAlertDot = false,
            onClick = { onSelect(MainTab.SITES) },
            modifier = Modifier.weight(1f),
        )
        TabPill(
            label = "Прилож. $appsBadge".trim(),
            selected = activeTab == MainTab.APPS,
            showAlertDot = false,
            onClick = { onSelect(MainTab.APPS) },
            modifier = Modifier.weight(1f),
        )
        TabPill(
            label = "AI DNS",
            selected = activeTab == MainTab.AI_DNS,
            showAlertDot = aiDnsActive,
            onClick = { onSelect(MainTab.AI_DNS) },
            modifier = Modifier.weight(0.85f),
        )
        TabPill(
            label = "Настр.",
            selected = activeTab == MainTab.SETTINGS,
            showAlertDot = hasUpdateAvailable,
            onClick = { onSelect(MainTab.SETTINGS) },
            modifier = Modifier.weight(0.85f),
        )
    }
}

@Composable
private fun TabPill(
    label: String,
    selected: Boolean,
    showAlertDot: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val bg = if (selected) PryColors.TabActiveBg else PryColors.Surface
    val border = if (selected) PryColors.TabActiveBorder else PryColors.ControlBorder
    val textColor = if (selected) PryColors.TabActiveText else PryColors.TextMuted

    Box(
        modifier = modifier
            .height(38.dp)
            .clip(RoundedCornerShape(8.dp))
            .background(bg)
            .border(1.dp, border, RoundedCornerShape(8.dp))
            .clickable(onClick = onClick),
        contentAlignment = Alignment.Center,
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Text(
                text = label,
                color = textColor,
                fontSize = 13.sp,
                fontWeight = FontWeight.SemiBold,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            if (showAlertDot) {
                Box(
                    modifier = Modifier
                        .size(7.dp)
                        .clip(CircleShape)
                        .background(PryColors.Ok)
                )
            }
        }
    }
}

@Composable
private fun SitesTab(
    settings: PryWarpSettings,
    domainInput: String,
    domainError: String,
    scanningDomain: String?,
    onDomainInputChange: (String) -> Unit,
    onAddDomain: (String) -> Unit,
    onToggleCustom: (String) -> Unit,
    onRemoveCustom: (String) -> Unit,
    onScanCdn: (RuleItem) -> Unit,
) {
    val existingDomains = remember(settings.customRules) {
        settings.customRules.map { it.domain.lowercase() }.toSet()
    }
    val remainingRecommended = remember(existingDomains) {
        DomainDatabase.RECOMMENDED_SERVICES.filterNot { it.domain in existingDomains }
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        verticalArrangement = Arrangement.spacedBy(10.dp),
        contentPadding = PaddingValues(bottom = 12.dp),
    ) {
        item(key = "add_domain") {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    PryTextField(
                        value = domainInput,
                        onValueChange = onDomainInputChange,
                        placeholder = "Домен, например spotify.com",
                        onDone = { onAddDomain(domainInput) },
                        modifier = Modifier.weight(1f),
                    )
                    OutlinedButton(
                        onClick = { onAddDomain(domainInput) },
                        shape = RoundedCornerShape(8.dp),
                        colors = ButtonDefaults.outlinedButtonColors(
                            containerColor = PryColors.Surface,
                            contentColor = PryColors.TextPrimary,
                        ),
                        border = BorderStroke(1.dp, PryColors.ControlBorder),
                        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 0.dp),
                        modifier = Modifier.height(40.dp),
                    ) {
                        Text("Добавить", fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                    }
                }
                Text(
                    text = domainError.ifBlank {
                        "Достаточно основного домена — поддомены и CDN из базы (274 сервиса) подключатся сами"
                    },
                    color = if (domainError.isNotBlank()) PryColors.Err else PryColors.TextMuted,
                    fontSize = 12.sp,
                    lineHeight = 16.sp,
                )
            }
        }

        if (remainingRecommended.isNotEmpty()) {
            item(key = "recommended_chips") {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = "Рекомендованные",
                            color = PryColors.TextPrimary,
                            fontSize = 13.sp,
                            fontWeight = FontWeight.SemiBold,
                        )
                        Text(
                            text = "Листайте вправо →",
                            color = PryColors.TextDim,
                            fontSize = 11.5.sp,
                        )
                    }
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        for (service in remainingRecommended) {
                            Box(
                                modifier = Modifier
                                    .clip(RoundedCornerShape(7.dp))
                                    .background(PryColors.Surface)
                                    .border(1.dp, PryColors.ControlBorder, RoundedCornerShape(7.dp))
                                    .clickable { onAddDomain(service.domain) }
                                    .padding(horizontal = 9.dp, vertical = 7.dp),
                            ) {
                                Text(
                                    text = "+ ${service.label}",
                                    color = PryColors.TextPrimary,
                                    fontSize = 12.5.sp,
                                    fontWeight = FontWeight.Medium,
                                    maxLines = 1,
                                )
                            }
                        }
                    }
                }
            }
        }

        items(items = settings.customRules, key = { it.domain }) { rule ->
            CustomRuleCard(
                rule = rule,
                isScanning = scanningDomain == rule.domain,
                onScanCdn = { onScanCdn(rule) },
                onToggle = { onToggleCustom(rule.domain) },
                onDelete = { onRemoveCustom(rule.domain) },
            )
        }

        if (settings.customRules.isEmpty()) {
            item(key = "empty_custom") {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(10.dp))
                        .background(PryColors.Surface)
                        .border(1.dp, PryColors.Border, RoundedCornerShape(10.dp))
                        .padding(14.dp),
                ) {
                    Text(
                        text = "Список пуст. Нажмите на нужный сервис в «Рекомендованных» выше или введите любой домен вручную — поддомены и приложение подхватятся автоматически.",
                        color = PryColors.TextMuted,
                        fontSize = 12.5.sp,
                        lineHeight = 18.sp,
                    )
                }
            }
        }
    }
}

@Composable
private fun PresetRuleCard(
    title: String,
    subtitle: String,
    enabled: Boolean,
    onToggle: () -> Unit,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .background(if (enabled) PryColors.Surface else PryColors.SurfaceMuted)
            .border(1.dp, PryColors.Border, RoundedCornerShape(12.dp))
            .padding(12.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(modifier = Modifier.weight(1f).padding(end = 10.dp)) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Text(
                    text = title,
                    color = if (enabled) PryColors.TextPrimary else PryColors.TextMuted,
                    fontSize = 15.sp,
                    fontWeight = FontWeight.SemiBold,
                )
                Text(
                    text = if (enabled) "Включён" else "Отключён",
                    color = if (enabled) PryColors.Ok else PryColors.TextMuted,
                    fontSize = 12.5.sp,
                    fontWeight = FontWeight.Medium,
                )
            }
            Spacer(modifier = Modifier.height(2.dp))
            Text(
                text = subtitle,
                color = PryColors.TextMuted,
                fontSize = 12.sp,
                lineHeight = 16.sp,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
            )
        }
        CompactOutlineButton(
            text = if (enabled) "Выкл" else "Вкл",
            onClick = onToggle,
        )
    }
}

@Composable
private fun CustomRuleCard(
    rule: RuleItem,
    isScanning: Boolean,
    onScanCdn: () -> Unit,
    onToggle: () -> Unit,
    onDelete: () -> Unit,
) {
    val subText = remember(rule.relatedDomains, rule.includeSubdomains) {
        if (rule.relatedDomains.isEmpty()) {
            if (rule.includeSubdomains) "Основной домен + все поддомены" else "Только точный домен"
        } else {
            val clean = rule.relatedDomains.map { it.removePrefix("=") }
            if (clean.size <= 3) clean.joinToString(" · ")
            else "${clean.take(3).joinToString(" · ")} (+${clean.size - 3})"
        }
    }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .background(if (rule.enabled) PryColors.Surface else PryColors.SurfaceMuted)
            .border(1.dp, PryColors.Border, RoundedCornerShape(12.dp))
            .padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Column {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Text(
                    text = rule.domain,
                    color = if (rule.enabled) PryColors.TextPrimary else PryColors.TextMuted,
                    fontSize = 15.sp,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    text = if (rule.enabled) "Включён" else "Пауза",
                    color = if (rule.enabled) PryColors.Ok else PryColors.TextMuted,
                    fontSize = 12.5.sp,
                    fontWeight = FontWeight.Medium,
                )
            }
            Spacer(modifier = Modifier.height(2.dp))
            Text(
                text = subText,
                color = PryColors.TextMuted,
                fontSize = 12.sp,
                lineHeight = 16.sp,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
            )
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            CompactOutlineButton(
                text = if (isScanning) "Поиск..." else "CDN",
                enabled = !isScanning,
                onClick = onScanCdn,
            )
            CompactOutlineButton(
                text = if (rule.enabled) "Выкл" else "Вкл",
                onClick = onToggle,
            )
            Spacer(modifier = Modifier.weight(1f))
            OutlinedButton(
                onClick = onDelete,
                shape = RoundedCornerShape(8.dp),
                colors = ButtonDefaults.outlinedButtonColors(
                    containerColor = PryColors.Surface,
                    contentColor = PryColors.Err,
                ),
                border = BorderStroke(1.dp, PryColors.DangerOutlineBorder),
                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 0.dp),
                modifier = Modifier.height(34.dp),
            ) {
                Text("Удалить", fontSize = 12.5.sp, fontWeight = FontWeight.SemiBold)
            }
        }
    }
}

@Composable
private fun AppsTab(
    apps: List<InstalledAppInfo>,
    filter: AppFilter,
    onFilterChange: (AppFilter) -> Unit,
    onOpenPicker: () -> Unit,
    onModeChange: (String, AppRouteMode) -> Unit,
) {
    val configuredApps = remember(apps, filter) {
        apps.filter { app ->
            if (app.routeMode == AppRouteMode.BY_RULES) return@filter false
            when (filter) {
                AppFilter.ALL -> true
                AppFilter.WARP -> app.routeMode == AppRouteMode.FORCE_WARP
                AppFilter.BYPASS -> app.routeMode == AppRouteMode.BYPASS_VPN
            }
        }
    }

    Column(
        modifier = Modifier.fillMaxSize(),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Button(
            onClick = onOpenPicker,
            shape = RoundedCornerShape(8.dp),
            colors = ButtonDefaults.buttonColors(
                containerColor = PryColors.Blue,
                contentColor = Color.White,
            ),
            border = BorderStroke(1.dp, PryColors.BlueBorder),
            contentPadding = PaddingValues(horizontal = 14.dp, vertical = 0.dp),
            modifier = Modifier.fillMaxWidth().height(40.dp),
        ) {
            Text(
                text = "+ Добавить приложение с телефона",
                fontSize = 13.5.sp,
                fontWeight = FontWeight.SemiBold,
            )
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            FilterChipBtn("Все", filter == AppFilter.ALL) { onFilterChange(AppFilter.ALL) }
            FilterChipBtn("Через WARP", filter == AppFilter.WARP) { onFilterChange(AppFilter.WARP) }
            FilterChipBtn("Напрямую", filter == AppFilter.BYPASS) { onFilterChange(AppFilter.BYPASS) }
        }

        Text(
            text = "Добавь приложение (например, Gemini или ChatGPT) — включатся и само приложение, и его адреса. Банки и игры можно добавить в «Напрямую»",
            color = PryColors.TextMuted,
            fontSize = 11.5.sp,
            lineHeight = 15.5.sp,
        )

        LazyColumn(
            modifier = Modifier.weight(1f).fillMaxWidth(),
            verticalArrangement = Arrangement.spacedBy(8.dp),
            contentPadding = PaddingValues(bottom = 12.dp),
        ) {
            items(items = configuredApps, key = { it.packageName }) { app ->
                ConfiguredAppCard(
                    app = app,
                    onToggleMode = {
                        val next = if (app.routeMode == AppRouteMode.FORCE_WARP) {
                            AppRouteMode.BYPASS_VPN
                        } else {
                            AppRouteMode.FORCE_WARP
                        }
                        onModeChange(app.packageName, next)
                    },
                    onRemove = { onModeChange(app.packageName, AppRouteMode.BY_RULES) },
                )
            }
            if (configuredApps.isEmpty()) {
                item(key = "apps_empty") {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(8.dp))
                            .border(1.dp, PryColors.ControlBorder, RoundedCornerShape(8.dp))
                            .padding(12.dp),
                    ) {
                        Text(
                            text = "Своих приложений пока нет. Нажми «+ Добавить приложение с телефона» выше, чтобы выбрать Gemini, ChatGPT или любое другое приложение",
                            color = PryColors.TextMuted,
                            fontSize = 12.5.sp,
                            lineHeight = 17.sp,
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun ConfiguredAppCard(
    app: InstalledAppInfo,
    onToggleMode: () -> Unit,
    onRemove: () -> Unit,
) {
    val isWarp = app.routeMode == AppRouteMode.FORCE_WARP
    val companions = remember(app.packageName, isWarp) {
        if (!isWarp) emptyList() else DomainDatabase.APP_COMPANION_DOMAINS[app.packageName].orEmpty()
    }
    val companionText = remember(companions) {
        if (companions.isEmpty()) ""
        else {
            val clean = companions.map { it.removePrefix("=") }
            if (clean.size <= 2) clean.joinToString(" · ")
            else "${clean.take(2).joinToString(" · ")} (+${clean.size - 2} доменов)"
        }
    }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .background(PryColors.Surface)
            .border(1.dp, if (isWarp) PryColors.AllModeBorder else PryColors.Border, RoundedCornerShape(12.dp))
            .padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Column {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Text(
                    text = app.label,
                    color = PryColors.TextPrimary,
                    fontSize = 15.sp,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    text = if (isWarp) "Через WARP" else "Напрямую",
                    color = if (isWarp) PryColors.Ok else PryColors.Err,
                    fontSize = 12.5.sp,
                    fontWeight = FontWeight.Medium,
                )
            }
            Spacer(modifier = Modifier.height(2.dp))
            Text(
                text = if (companionText.isNotEmpty()) companionText else app.packageName,
                color = PryColors.TextMuted,
                fontSize = 12.sp,
                lineHeight = 16.sp,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
            )
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            CompactOutlineButton(
                text = if (isWarp) "Сделать напрямую" else "Пустить через WARP",
                onClick = onToggleMode,
            )
            Spacer(modifier = Modifier.weight(1f))
            OutlinedButton(
                onClick = onRemove,
                shape = RoundedCornerShape(8.dp),
                colors = ButtonDefaults.outlinedButtonColors(
                    containerColor = PryColors.Surface,
                    contentColor = PryColors.Err,
                ),
                border = BorderStroke(1.dp, PryColors.DangerOutlineBorder),
                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 0.dp),
                modifier = Modifier.height(34.dp),
            ) {
                Text("Удалить", fontSize = 12.5.sp, fontWeight = FontWeight.SemiBold)
            }
        }
    }
}

@Composable
private fun AppPickerDialog(
    apps: List<InstalledAppInfo>,
    search: String,
    onSearchChange: (String) -> Unit,
    onRefresh: () -> Unit,
    onPickMode: (String, AppRouteMode) -> Unit,
    onDismiss: () -> Unit,
) {
    val filtered = remember(apps, search) {
        val q = search.trim().lowercase()
        apps.filter { app ->
            q.isEmpty() ||
                app.label.lowercase().contains(q) ||
                app.packageName.lowercase().contains(q)
        }
    }

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 28.dp)
                .clip(RoundedCornerShape(14.dp))
                .background(PryColors.Canvas)
                .border(1.dp, PryColors.ControlBorder, RoundedCornerShape(14.dp))
                .padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = "Выбрать приложение",
                    color = PryColors.TextPrimary,
                    fontSize = 16.sp,
                    fontWeight = FontWeight.SemiBold,
                )
                CompactOutlineButton(text = "Закрыть", onClick = onDismiss)
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                PryTextField(
                    value = search,
                    onValueChange = onSearchChange,
                    placeholder = "Поиск, например Gemini",
                    onDone = {},
                    modifier = Modifier.weight(1f),
                )
                OutlinedButton(
                    onClick = onRefresh,
                    shape = RoundedCornerShape(8.dp),
                    colors = ButtonDefaults.outlinedButtonColors(
                        containerColor = PryColors.Surface,
                        contentColor = PryColors.TextPrimary,
                    ),
                    border = BorderStroke(1.dp, PryColors.ControlBorder),
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 0.dp),
                    modifier = Modifier.height(40.dp),
                ) {
                    Text("Обновить", fontSize = 12.5.sp, fontWeight = FontWeight.SemiBold)
                }
            }

            LazyColumn(
                modifier = Modifier.fillMaxWidth().weight(1f, fill = false),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                items(items = filtered, key = { it.packageName }) { app ->
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(10.dp))
                            .background(PryColors.Surface)
                            .border(1.dp, PryColors.Border, RoundedCornerShape(10.dp))
                            .padding(10.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                            Text(
                                text = app.label,
                                color = PryColors.TextPrimary,
                                fontSize = 14.sp,
                                fontWeight = FontWeight.SemiBold,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                            Text(
                                text = app.packageName,
                                color = PryColors.TextDim,
                                fontSize = 11.sp,
                                fontFamily = FontFamily.Monospace,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            Button(
                                onClick = { onPickMode(app.packageName, AppRouteMode.FORCE_WARP) },
                                shape = RoundedCornerShape(7.dp),
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = PryColors.SuccessBg,
                                    contentColor = Color.White,
                                ),
                                border = BorderStroke(1.dp, PryColors.SuccessBorder),
                                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 0.dp),
                                modifier = Modifier.height(32.dp),
                            ) {
                                Text("В WARP", fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                            }
                            OutlinedButton(
                                onClick = { onPickMode(app.packageName, AppRouteMode.BYPASS_VPN) },
                                shape = RoundedCornerShape(7.dp),
                                colors = ButtonDefaults.outlinedButtonColors(
                                    containerColor = PryColors.InputBg,
                                    contentColor = PryColors.TextMuted,
                                ),
                                border = BorderStroke(1.dp, PryColors.ControlBorder),
                                contentPadding = PaddingValues(horizontal = 8.dp, vertical = 0.dp),
                                modifier = Modifier.height(32.dp),
                            ) {
                                Text("Мимо", fontSize = 12.sp, fontWeight = FontWeight.Medium)
                            }
                        }
                    }
                }
                if (filtered.isEmpty()) {
                    item(key = "picker_empty") {
                        Text(
                            text = if (apps.isEmpty()) "Загрузка установленных приложений..." else "Приложение не найдено",
                            color = PryColors.TextMuted,
                            fontSize = 13.sp,
                            modifier = Modifier.padding(vertical = 12.dp),
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun FilterChipBtn(label: String, active: Boolean, onClick: () -> Unit) {
    Box(
        modifier = Modifier
            .height(32.dp)
            .clip(RoundedCornerShape(6.dp))
            .background(if (active) PryColors.TabActiveBg else PryColors.Surface)
            .border(1.dp, if (active) PryColors.TabActiveBorder else PryColors.ControlBorder, RoundedCornerShape(6.dp))
            .clickable(onClick = onClick)
            .padding(horizontal = 12.dp),
        contentAlignment = Alignment.Center,
    ) {
        Text(
            text = label,
            color = if (active) PryColors.TabActiveText else PryColors.TextMuted,
            fontSize = 12.5.sp,
            fontWeight = FontWeight.Medium,
        )
    }
}

@Composable
private fun CopyGlyphIcon(
    tint: Color,
    modifier: Modifier = Modifier.size(16.dp),
) {
    Canvas(modifier = modifier) {
        val stroke = Stroke(width = 1.6.dp.toPx())
        val radius = CornerRadius(2.dp.toPx(), 2.dp.toPx())
        // Back sheet
        drawRoundRect(
            color = tint,
            topLeft = Offset(size.width * 0.30f, size.height * 0.10f),
            size = Size(size.width * 0.58f, size.height * 0.64f),
            cornerRadius = radius,
            style = stroke,
        )
        // Front sheet
        drawRoundRect(
            color = PryColors.Surface,
            topLeft = Offset(size.width * 0.12f, size.height * 0.28f),
            size = Size(size.width * 0.58f, size.height * 0.64f),
            cornerRadius = radius,
        )
        drawRoundRect(
            color = tint,
            topLeft = Offset(size.width * 0.12f, size.height * 0.28f),
            size = Size(size.width * 0.58f, size.height * 0.64f),
            cornerRadius = radius,
            style = stroke,
        )
    }
}

@Composable
private fun BatteryRestrictionBanner(
    onFix: () -> Unit,
    onDismiss: () -> Unit,
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .background(PryColors.Surface)
            .border(1.dp, PryColors.Warn.copy(alpha = 0.45f), RoundedCornerShape(12.dp))
            .padding(horizontal = 12.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Box(
                modifier = Modifier
                    .size(8.dp)
                    .clip(CircleShape)
                    .background(PryColors.Warn)
            )
            Text(
                text = "Ограничение батареи активно",
                color = PryColors.Warn,
                fontSize = 13.5.sp,
                fontWeight = FontWeight.SemiBold,
            )
        }
        Text(
            text = "Во сне Android может отключить WARP. Выберите «Нет ограничений» — в простое приложение почти не тратит заряд.",
            color = PryColors.TextMuted,
            fontSize = 12.sp,
            lineHeight = 16.sp,
        )
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Button(
                onClick = onFix,
                shape = RoundedCornerShape(8.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = PryColors.Blue,
                    contentColor = Color.White,
                ),
                border = BorderStroke(1.dp, PryColors.BlueBorder),
                contentPadding = PaddingValues(horizontal = 14.dp, vertical = 0.dp),
                modifier = Modifier.height(34.dp),
            ) {
                Text("Снять ограничение", fontSize = 12.5.sp, fontWeight = FontWeight.SemiBold)
            }
            CompactOutlineButton(
                text = "Позже",
                onClick = onDismiss,
            )
        }
    }
}

@Composable
private fun SettingsTab(
    settings: PryWarpSettings,
    runtime: TunnelRuntimeState,
    updateState: UpdateCheckState,
    isBatteryUnrestricted: Boolean,
    onRequestBatteryUnrestricted: () -> Unit,
    onOpenAppBatterySettings: () -> Unit,
    onSelectProfile: (AwgProfile) -> Unit,
    onResetWarpKey: () -> Unit,
    onExportJson: () -> Unit,
    onImportJson: () -> Unit,
    onCopyGithubUrl: () -> Unit,
    onAutoUpdateToggle: (Boolean) -> Unit,
    onCheckUpdates: () -> Unit,
    onDownloadAndInstallUpdate: () -> Unit,
    onOpenUrl: (String) -> Unit,
) {
    val clipboard = LocalClipboardManager.current

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        verticalArrangement = Arrangement.spacedBy(10.dp),
        contentPadding = PaddingValues(bottom = 12.dp),
    ) {
        item(key = "update_card") {
            SettingsCard(title = "Обновление приложения (GitHub)") {
                val statusColor = when (updateState.status) {
                    UpdateStatus.AVAILABLE, UpdateStatus.READY_TO_INSTALL -> PryColors.Ok
                    UpdateStatus.DOWNLOADING -> PryColors.Warn
                    UpdateStatus.ERROR -> PryColors.Err
                    else -> PryColors.TextMuted
                }
                val whenSuffix = if (updateState.checkedAt.isNotBlank() && updateState.status != UpdateStatus.DOWNLOADING) {
                    " · ${updateState.checkedAt}"
                } else ""
                Text(
                    text = "${updateState.message}$whenSuffix",
                    color = statusColor,
                    fontSize = 12.5.sp,
                    lineHeight = 16.sp,
                )

                if (updateState.status == UpdateStatus.DOWNLOADING) {
                    val progress = updateState.downloadProgress ?: 0f
                    LinearProgressIndicator(
                        progress = { progress.coerceIn(0f, 1f) },
                        color = PryColors.Ok,
                        trackColor = PryColors.InputBg,
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(6.dp)
                            .clip(RoundedCornerShape(3.dp)),
                    )
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    OutlinedButton(
                        onClick = onCheckUpdates,
                        enabled = updateState.status != UpdateStatus.CHECKING && updateState.status != UpdateStatus.DOWNLOADING,
                        shape = RoundedCornerShape(8.dp),
                        colors = ButtonDefaults.outlinedButtonColors(
                            containerColor = PryColors.Surface,
                            contentColor = PryColors.TextPrimary,
                        ),
                        border = BorderStroke(1.dp, PryColors.ControlBorder),
                        modifier = Modifier.weight(1f).height(38.dp),
                    ) {
                        Text(
                            text = if (updateState.status == UpdateStatus.CHECKING) "Проверка..." else "Проверить",
                            fontSize = 13.sp,
                            fontWeight = FontWeight.SemiBold,
                        )
                    }

                    val canInstallInApp = updateState.status == UpdateStatus.AVAILABLE ||
                        updateState.status == UpdateStatus.DOWNLOADING ||
                        updateState.status == UpdateStatus.READY_TO_INSTALL
                    if (canInstallInApp && updateState.downloadUrl.isNotBlank()) {
                        val btnText = when (updateState.status) {
                            UpdateStatus.DOWNLOADING -> {
                                val pct = ((updateState.downloadProgress ?: 0f) * 100f).toInt().coerceIn(0, 99)
                                "Загрузка $pct%"
                            }
                            UpdateStatus.READY_TO_INSTALL -> "Установить"
                            else -> "Обновить"
                        }
                        Button(
                            onClick = onDownloadAndInstallUpdate,
                            enabled = updateState.status != UpdateStatus.DOWNLOADING,
                            shape = RoundedCornerShape(8.dp),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = PryColors.SuccessBg,
                                contentColor = Color.White,
                            ),
                            border = BorderStroke(1.dp, PryColors.SuccessBorder),
                            modifier = Modifier.weight(1f).height(38.dp),
                        ) {
                            Text(btnText, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                        }
                    } else {
                        OutlinedButton(
                            onClick = { onOpenUrl(settings.githubUrl) },
                            shape = RoundedCornerShape(8.dp),
                            colors = ButtonDefaults.outlinedButtonColors(
                                containerColor = PryColors.Surface,
                                contentColor = PryColors.TextPrimary,
                            ),
                            border = BorderStroke(1.dp, PryColors.ControlBorder),
                            modifier = Modifier.weight(1f).height(38.dp),
                        ) {
                            Text("Открыть GitHub", fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                        }
                    }
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Автопроверка при запуске", color = PryColors.TextPrimary, fontSize = 13.5.sp)
                        Text("Раз в 12 часов проверяет GitHub Releases", color = PryColors.TextMuted, fontSize = 11.5.sp, lineHeight = 15.sp)
                    }
                    Switch(
                        checked = settings.autoUpdateCheck,
                        onCheckedChange = onAutoUpdateToggle,
                        colors = SwitchDefaults.colors(
                            checkedThumbColor = Color.White,
                            checkedTrackColor = PryColors.SuccessBg,
                            uncheckedThumbColor = PryColors.TextMuted,
                            uncheckedTrackColor = PryColors.InputBg,
                        ),
                    )
                }

                // Clean read-only GitHub link bar with 1-tap Copy icon button
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(40.dp)
                        .clip(RoundedCornerShape(8.dp))
                        .background(PryColors.InputBg)
                        .border(1.dp, PryColors.Border, RoundedCornerShape(8.dp))
                        .clickable {
                            clipboard.setText(AnnotatedString(settings.githubUrl))
                            onCopyGithubUrl()
                        }
                        .padding(start = 10.dp, end = 4.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = settings.githubUrl.removePrefix("https://"),
                        color = PryColors.TextMuted,
                        fontSize = 12.sp,
                        fontFamily = FontFamily.Monospace,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f).padding(end = 8.dp),
                    )
                    Box(
                        modifier = Modifier
                            .size(32.dp)
                            .clip(RoundedCornerShape(6.dp))
                            .background(PryColors.Surface)
                            .border(1.dp, PryColors.ControlBorder, RoundedCornerShape(6.dp))
                            .clickable {
                                clipboard.setText(AnnotatedString(settings.githubUrl))
                                onCopyGithubUrl()
                            },
                        contentAlignment = Alignment.Center,
                    ) {
                        CopyGlyphIcon(tint = PryColors.TextPrimary)
                    }
                }
            }
        }

        item(key = "awg_card") {
            SettingsCard(title = "Туннель Cloudflare WARP (AmneziaWG 1.5)") {
                Text(
                    text = "mipstack + BBR, 24 узла, keepalive 25с (анти-обрыв CGNAT), резервный HTTP/3 и HTTP/2",
                    color = PryColors.TextMuted,
                    fontSize = 12.sp,
                    lineHeight = 16.sp,
                )
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    for (profile in AwgProfile.entries) {
                        val selected = settings.awgProfile == profile
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(8.dp))
                                .background(if (selected) PryColors.TabActiveBg else PryColors.InputBg)
                                .border(
                                    1.dp,
                                    if (selected) PryColors.TabActiveBorder else PryColors.Border,
                                    RoundedCornerShape(8.dp),
                                )
                                .clickable { onSelectProfile(profile) }
                                .padding(horizontal = 12.dp, vertical = 10.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(
                                text = profile.title,
                                color = if (selected) PryColors.TabActiveText else PryColors.TextPrimary,
                                fontSize = 13.sp,
                                fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal,
                            )
                            if (selected) {
                                Text("Выбран", color = PryColors.Ok, fontSize = 12.sp, fontWeight = FontWeight.Medium)
                            }
                        }
                    }
                }

                Spacer(modifier = Modifier.height(2.dp))
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(8.dp))
                        .background(PryColors.InputBg)
                        .border(1.dp, PryColors.Border, RoundedCornerShape(8.dp))
                        .padding(horizontal = 10.dp, vertical = 8.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                        Text(
                            text = if (isBatteryUnrestricted) "Фоновая работа 24/7: активна" else "Фоновая работа 24/7",
                            color = if (isBatteryUnrestricted) PryColors.Ok else PryColors.TextPrimary,
                            fontSize = 13.sp,
                            fontWeight = FontWeight.Medium,
                        )
                        Text(
                            text = if (isBatteryUnrestricted) {
                                "Ограничение Doze снято · в простое без экрана ядро спит и не расходует заряд"
                            } else {
                                "Включите «Нет ограничений» в контроле активности, чтобы Android не останавливал туннель во сне"
                            },
                            color = PryColors.TextMuted,
                            fontSize = 11.5.sp,
                            lineHeight = 15.sp,
                        )
                    }
                    CompactOutlineButton(
                        text = if (isBatteryUnrestricted) "Проверить" else "Настроить",
                        onClick = {
                            if (isBatteryUnrestricted) onOpenAppBatterySettings() else onRequestBatteryUnrestricted()
                        },
                    )
                }

                OutlinedButton(
                    onClick = onResetWarpKey,
                    shape = RoundedCornerShape(8.dp),
                    colors = ButtonDefaults.outlinedButtonColors(
                        containerColor = PryColors.Surface,
                        contentColor = PryColors.TextPrimary,
                    ),
                    border = BorderStroke(1.dp, PryColors.ControlBorder),
                    modifier = Modifier.fillMaxWidth().height(38.dp),
                ) {
                    Text("Перерегистрировать анонимный ключ WARP", fontSize = 13.sp, fontWeight = FontWeight.Medium)
                }
            }
        }

        item(key = "sync_card") {
            SettingsCard(title = "Перенос списка сайтов") {
                Text(
                    text = "Совместимо с ПК-версией PryWarp: сохрани JSON или импортируй готовый список сайтов",
                    color = PryColors.TextMuted,
                    fontSize = 12.sp,
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    OutlinedButton(
                        onClick = onExportJson,
                        shape = RoundedCornerShape(8.dp),
                        colors = ButtonDefaults.outlinedButtonColors(
                            containerColor = PryColors.Surface,
                            contentColor = PryColors.TextPrimary,
                        ),
                        border = BorderStroke(1.dp, PryColors.ControlBorder),
                        modifier = Modifier.weight(1f).height(38.dp),
                    ) {
                        Text("Экспорт JSON", fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                    }
                    Button(
                        onClick = onImportJson,
                        shape = RoundedCornerShape(8.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = PryColors.Blue,
                            contentColor = Color.White,
                        ),
                        border = BorderStroke(1.dp, PryColors.BlueBorder),
                        modifier = Modifier.weight(1f).height(38.dp),
                    ) {
                        Text("Импорт JSON", fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                    }
                }
            }
        }

        item(key = "diag_card") {
            SettingsCard(title = "Диагностика и журнал") {
                val infoLine = buildList {
                    if (runtime.warpColo.isNotBlank()) add("Узел CF: ${runtime.warpColo}")
                    if (runtime.warpIp.isNotBlank()) add("IP: ${runtime.warpIp}")
                    if (runtime.activeEndpoint.isNotBlank()) add("Эндпоинт: ${runtime.activeEndpoint}")
                }.joinToString(" · ").ifBlank { "Туннель не активен" }

                Text(
                    text = infoLine,
                    color = PryColors.TextMuted,
                    fontSize = 12.sp,
                    fontFamily = FontFamily.Monospace,
                )

                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(8.dp))
                        .background(PryColors.InputBg)
                        .border(1.dp, PryColors.Border, RoundedCornerShape(8.dp))
                        .padding(10.dp),
                ) {
                    val logText = if (runtime.logs.isEmpty()) {
                        "Журнал пуст — запусти туннель WARP"
                    } else {
                        runtime.logs.takeLast(12).joinToString("\n")
                    }
                    Text(
                        text = logText,
                        color = PryColors.TextMuted,
                        fontSize = 11.sp,
                        lineHeight = 15.sp,
                        fontFamily = FontFamily.Monospace,
                    )
                }
            }
        }
    }
}

@Composable
private fun AiDnsTab(
    settings: PryWarpSettings,
    runtime: TunnelRuntimeState,
    probes: List<AiDnsProbeItem>,
    probing: Boolean,
    onSelectProvider: (AiDnsProvider) -> Unit,
    onToggleOnlyMode: (Boolean) -> Unit,
    onSaveCustomUrl: (String) -> Unit,
    onToggleService: (String) -> Unit,
    onProbe: () -> Unit,
) {
    val isEnabled = settings.aiDnsProvider != AiDnsProvider.OFF
    var customDraft by remember(settings.aiDnsCustomUrl) { mutableStateOf(settings.aiDnsCustomUrl) }
    val probeMap = remember(probes) { probes.associateBy { it.id } }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        verticalArrangement = Arrangement.spacedBy(10.dp),
        contentPadding = PaddingValues(bottom = 12.dp),
    ) {
        item(key = "ai_dns_header") {
            SettingsCard(title = "AI DNS-свитчер") {
                Text(
                    text = "Точечно подменяет DNS только для выбранных AI-сервисов напрямую (без лишнего туннеля) — ВК, банки и локальные сайты остаются на обычном DNS.",
                    color = PryColors.TextMuted,
                    fontSize = 12.sp,
                    lineHeight = 16.sp,
                )

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f).padding(end = 10.dp)) {
                        Text(
                            text = if (isEnabled) "AI DNS включён" else "AI DNS выключен",
                            color = if (isEnabled) PryColors.Ok else PryColors.TextPrimary,
                            fontSize = 14.sp,
                            fontWeight = FontWeight.SemiBold,
                        )
                        val sub = when {
                            !isEnabled -> "Нажмите, чтобы включить автоподбор SmartDNS"
                            runtime.activeAiDnsName.isNotBlank() -> "Активен: ${runtime.activeAiDnsName}"
                            else -> "Провайдер: ${settings.aiDnsProvider.title}"
                        }
                        Text(
                            text = sub,
                            color = PryColors.TextMuted,
                            fontSize = 12.sp,
                        )
                    }
                    Switch(
                        checked = isEnabled,
                        onCheckedChange = { checked ->
                            onSelectProvider(if (checked) AiDnsProvider.AUTO else AiDnsProvider.OFF)
                        },
                        colors = SwitchDefaults.colors(
                            checkedThumbColor = Color.White,
                            checkedTrackColor = PryColors.SuccessBg,
                            uncheckedThumbColor = PryColors.TextMuted,
                            uncheckedTrackColor = PryColors.InputBg,
                        ),
                    )
                }

                if (isEnabled) {
                    HorizontalDivider(thickness = 1.dp, color = PryColors.Border)
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f).padding(end = 10.dp)) {
                            Text(
                                text = "Только AI DNS (без WARP)",
                                color = PryColors.TextPrimary,
                                fontSize = 13.5.sp,
                                fontWeight = FontWeight.Medium,
                            )
                            Text(
                                text = "Не поднимает WARP-туннель · почти нулевой расход батареи",
                                color = PryColors.TextMuted,
                                fontSize = 11.5.sp,
                                lineHeight = 15.sp,
                            )
                        }
                        Switch(
                            checked = settings.aiDnsOnlyMode,
                            onCheckedChange = onToggleOnlyMode,
                            colors = SwitchDefaults.colors(
                                checkedThumbColor = Color.White,
                                checkedTrackColor = PryColors.Blue,
                                uncheckedThumbColor = PryColors.TextMuted,
                                uncheckedTrackColor = PryColors.InputBg,
                            ),
                        )
                    }
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    OutlinedButton(
                        onClick = onProbe,
                        enabled = !probing,
                        shape = RoundedCornerShape(8.dp),
                        colors = ButtonDefaults.outlinedButtonColors(
                            containerColor = PryColors.Surface,
                            contentColor = PryColors.TextPrimary,
                        ),
                        border = BorderStroke(1.dp, PryColors.ControlBorder),
                        modifier = Modifier.fillMaxWidth().height(38.dp),
                    ) {
                        Text(
                            text = if (probing) "Проверка DoH + TLS..." else "Проверить все AI DNS",
                            fontSize = 13.sp,
                            fontWeight = FontWeight.SemiBold,
                        )
                    }
                }
            }
        }

        item(key = "ai_dns_providers") {
            SettingsCard(title = "Провайдер SmartDNS") {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    val selectable = remember { AiDnsProvider.entries.filter { it != AiDnsProvider.OFF } }
                    for (prov in selectable) {
                        val selected = settings.aiDnsProvider == prov
                        val probe = probeMap[prov.key]
                        val badgeText = when {
                            probe != null -> probe.detail
                            selected -> "Выбран"
                            else -> ""
                        }
                        val badgeColor = when (probe?.status) {
                            "OK" -> PryColors.Ok
                            "PARTIAL" -> PryColors.Warn
                            "DEAD" -> PryColors.Err
                            else -> if (selected) PryColors.Ok else PryColors.TextMuted
                        }

                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(8.dp))
                                .background(if (selected) PryColors.TabActiveBg else PryColors.InputBg)
                                .border(
                                    1.dp,
                                    if (selected) PryColors.TabActiveBorder else PryColors.Border,
                                    RoundedCornerShape(8.dp),
                                )
                                .clickable { onSelectProvider(prov) }
                                .padding(horizontal = 12.dp, vertical = 9.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                                Text(
                                    text = prov.title,
                                    color = if (selected) PryColors.TabActiveText else PryColors.TextPrimary,
                                    fontSize = 13.sp,
                                    fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
                                )
                                Text(
                                    text = prov.subtitle,
                                    color = PryColors.TextMuted,
                                    fontSize = 11.5.sp,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                            if (badgeText.isNotBlank()) {
                                Text(
                                    text = badgeText,
                                    color = badgeColor,
                                    fontSize = 11.5.sp,
                                    fontWeight = FontWeight.Medium,
                                    maxLines = 1,
                                )
                            }
                        }
                    }
                }

                if (settings.aiDnsProvider == AiDnsProvider.CUSTOM) {
                    Spacer(modifier = Modifier.height(2.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        PryTextField(
                            value = customDraft,
                            onValueChange = { customDraft = it },
                            placeholder = "https://..., tls://..., IP или sni://IP",
                            onDone = { onSaveCustomUrl(customDraft) },
                            modifier = Modifier.weight(1f),
                        )
                        OutlinedButton(
                            onClick = { onSaveCustomUrl(customDraft) },
                            shape = RoundedCornerShape(8.dp),
                            colors = ButtonDefaults.outlinedButtonColors(
                                containerColor = PryColors.Surface,
                                contentColor = PryColors.TextPrimary,
                            ),
                            border = BorderStroke(1.dp, PryColors.ControlBorder),
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 0.dp),
                            modifier = Modifier.height(40.dp),
                        ) {
                            Text("OK", fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                        }
                    }
                }
            }
        }

        item(key = "ai_dns_services") {
            SettingsCard(title = "Сервисы через AI DNS") {
                Text(
                    text = "Если домен уже добавлен в список WARP на вкладке «Сайты», приоритет останется за WARP.",
                    color = PryColors.TextMuted,
                    fontSize = 11.5.sp,
                    lineHeight = 15.sp,
                )
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    for (svc in AiDnsCatalog.SERVICES) {
                        val checked = svc.id in settings.aiDnsEnabledServices
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(8.dp))
                                .background(PryColors.InputBg)
                                .border(1.dp, PryColors.Border, RoundedCornerShape(8.dp))
                                .clickable { onToggleService(svc.id) }
                                .padding(horizontal = 10.dp, vertical = 7.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                                Text(
                                    text = svc.name,
                                    color = PryColors.TextPrimary,
                                    fontSize = 13.sp,
                                    fontWeight = FontWeight.Medium,
                                )
                                Text(
                                    text = svc.summary,
                                    color = PryColors.TextMuted,
                                    fontSize = 11.sp,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                            Switch(
                                checked = checked,
                                onCheckedChange = { onToggleService(svc.id) },
                                colors = SwitchDefaults.colors(
                                    checkedThumbColor = Color.White,
                                    checkedTrackColor = PryColors.SuccessBg,
                                    uncheckedThumbColor = PryColors.TextMuted,
                                    uncheckedTrackColor = PryColors.Surface,
                                ),
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun SettingsCard(
    title: String,
    content: @Composable () -> Unit,
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .background(PryColors.Surface)
            .border(1.dp, PryColors.Border, RoundedCornerShape(12.dp))
            .padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Text(
            text = title,
            color = PryColors.TextPrimary,
            fontSize = 15.5.sp,
            fontWeight = FontWeight.SemiBold,
        )
        content()
    }
}

@Composable
private fun CompactOutlineButton(
    text: String,
    enabled: Boolean = true,
    onClick: () -> Unit,
) {
    OutlinedButton(
        onClick = onClick,
        enabled = enabled,
        shape = RoundedCornerShape(8.dp),
        colors = ButtonDefaults.outlinedButtonColors(
            containerColor = PryColors.Surface,
            contentColor = PryColors.TextPrimary,
            disabledContentColor = PryColors.TextDim,
        ),
        border = BorderStroke(1.dp, if (enabled) PryColors.ControlBorder else PryColors.Border),
        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 0.dp),
        modifier = Modifier.height(34.dp),
    ) {
        Text(text = text, fontSize = 12.5.sp, fontWeight = FontWeight.SemiBold)
    }
}

@Composable
private fun PryTextField(
    value: String,
    onValueChange: (String) -> Unit,
    placeholder: String,
    onDone: () -> Unit,
    modifier: Modifier = Modifier,
) {
    Box(
        modifier = modifier
            .height(40.dp)
            .clip(RoundedCornerShape(8.dp))
            .background(PryColors.InputBg)
            .border(1.dp, PryColors.ControlBorder, RoundedCornerShape(8.dp))
            .padding(horizontal = 12.dp),
        contentAlignment = Alignment.CenterStart,
    ) {
        if (value.isEmpty()) {
            Text(
                text = placeholder,
                color = PryColors.TextDim,
                fontSize = 13.5.sp,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
        BasicTextField(
            value = value,
            onValueChange = onValueChange,
            singleLine = true,
            textStyle = TextStyle(
                color = PryColors.TextPrimary,
                fontSize = 13.5.sp,
                fontFamily = FontFamily.SansSerif,
            ),
            cursorBrush = SolidColor(PryColors.Ok),
            keyboardOptions = KeyboardOptions(imeAction = ImeAction.Done),
            keyboardActions = KeyboardActions(onDone = { onDone() }),
            modifier = Modifier.fillMaxWidth(),
        )
    }
}
