package com.prywarp.android

import android.Manifest
import android.annotation.SuppressLint
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.PowerManager
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import androidx.lifecycle.lifecycleScope
import com.prywarp.android.data.AiDnsProvider
import com.prywarp.android.data.TunnelStatus
import com.prywarp.android.data.UpdateCheckState
import com.prywarp.android.data.UpdateChecker
import com.prywarp.android.data.UpdateStatus
import com.prywarp.android.data.WarpRegistrar
import com.prywarp.android.ui.PryWarpScreen
import com.prywarp.android.ui.theme.PryWarpTheme
import com.prywarp.android.vpn.PryWarpVpnService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File

class MainActivity : ComponentActivity() {

    private val repo by lazy { PryWarpApp.instance.repository }
    private var toastText by mutableStateOf("")
    private var isBatteryUnrestricted by mutableStateOf(true)
    private var batteryBannerSnoozed by mutableStateOf(false)
    private var openedBatterySettings: Boolean = false
    private var lastPausedAtMs: Long = 0L
    private var toastJob: Job? = null
    private var regJob: Job? = null
    private var updateDownloadJob: Job? = null
    private var pendingInstallApk: File? = null

    private val vpnConsentLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == RESULT_OK) {
            PryWarpVpnService.sendAction(this, PryWarpVpnService.ACTION_START)
        } else {
            showToast("Нужно разрешение VPN для запуска туннеля")
        }
    }

    private val notifPermLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { _ ->
        requestVpnAndStart()
    }

    private val exportJsonLauncher = registerForActivityResult(
        ActivityResultContracts.CreateDocument("application/json")
    ) { uri ->
        if (uri == null) return@registerForActivityResult
        runCatching {
            contentResolver.openOutputStream(uri)?.use { out ->
                out.write(repo.exportRulesJson().toByteArray(Charsets.UTF_8))
            }
            showToast("Список сайтов сохранён в JSON")
        }.onFailure {
            showToast("Ошибка сохранения файла")
        }
    }

    private val importJsonLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri == null) return@registerForActivityResult
        runCatching {
            val text = contentResolver.openInputStream(uri)?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }
                ?: throw IllegalStateException("Пустой файл")
            val count = repo.importRulesJson(text).getOrThrow()
            reloadIfRunning()
            showToast("Импортировано сайтов: $count")
        }.onFailure {
            showToast("Неверный формат JSON")
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        isBatteryUnrestricted = checkBatteryUnrestricted()
        batteryBannerSnoozed = repo.isBatteryBannerSnoozed()

        if (repo.shouldAutoCheckUpdates()) {
            runUpdateCheck(silent = true)
        }

        setContent {
            PryWarpTheme {
                PryWarpScreen(
                    repo = repo,
                    isBatteryUnrestricted = isBatteryUnrestricted,
                    batteryBannerSnoozed = batteryBannerSnoozed,
                    onRequestBatteryUnrestricted = { requestBatteryUnrestricted(openSettingsDirectly = false) },
                    onOpenAppBatterySettings = { requestBatteryUnrestricted(openSettingsDirectly = true) },
                    onDismissBatteryBanner = {
                        repo.snoozeBatteryBanner(7)
                        batteryBannerSnoozed = true
                        showToast("Напоминание скрыто на 7 дней (настройка всегда доступна в «Настр.»)")
                    },
                    onToggleTunnel = { handleToggleTunnel() },
                    onRotateTunnel = { handleRotateTunnel() },
                    onReloadTunnelIfActive = { reloadIfRunning() },
                    onExportJson = { exportJsonLauncher.launch("prywarp-rules.json") },
                    onImportJson = { importJsonLauncher.launch(arrayOf("application/json", "text/plain", "*/*")) },
                    onCheckUpdates = { runUpdateCheck(silent = false) },
                    onDownloadAndInstallUpdate = { startInAppUpdateDownload() },
                    onOpenUrl = { url -> openExternalUrl(url) },
                    toastMessage = toastText,
                    onShowToast = { showToast(it) },
                )
            }
        }
    }

    private fun checkBatteryUnrestricted(): Boolean {
        return runCatching {
            val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager
            pm?.isIgnoringBatteryOptimizations(packageName) ?: true
        }.getOrDefault(true)
    }

    @SuppressLint("BatteryLife")
    private fun requestBatteryUnrestricted(openSettingsDirectly: Boolean) {
        openedBatterySettings = true
        if (!openSettingsDirectly && !checkBatteryUnrestricted()) {
            val directPrompt = Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS).apply {
                data = Uri.parse("package:$packageName")
            }
            val started = runCatching {
                startActivity(directPrompt)
                true
            }.getOrDefault(false)
            if (started) {
                showToast("Разрешите работу без ограничений — во сне расход минимальный")
                return
            }
        }
        // 1. Try direct MIUI / HyperOS per-app Battery Saver ("Контроль активности") screen
        val miuiBatteryIntent = Intent().apply {
            component = ComponentName(
                "com.miui.powerkeeper",
                "com.miui.powerkeeper.ui.HiddenAppsConfigActivity",
            )
            putExtra("package_name", packageName)
            putExtra("package_label", "PryWarp")
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        if (runCatching { startActivity(miuiBatteryIntent); true }.getOrDefault(false)) {
            showToast("Выберите «Нет ограничений» в контроле активности")
            return
        }
        // 2. Try standard Android Battery Optimization settings screen
        val batteryOptIntent = Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        if (runCatching { startActivity(batteryOptIntent); true }.getOrDefault(false)) {
            showToast("Найдите PryWarp и выберите «Не экономить / Без ограничений»")
            return
        }
        // 3. Final fallback: App Info screen
        val appDetails = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
            data = Uri.fromParts("package", packageName, null)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        runCatching {
            startActivity(appDetails)
            showToast("В «Батарея / Контроль активности» выберите «Нет ограничений»")
        }.onFailure {
            showToast("Откройте настройки батареи для PryWarp вручную")
        }
    }

    private fun runUpdateCheck(silent: Boolean) {
        lifecycleScope.launch {
            repo.setUpdateState(
                repo.updateState.value.copy(
                    status = UpdateStatus.CHECKING,
                    message = "Проверка обновлений на GitHub...",
                )
            )
            val result = UpdateChecker.checkLatestRelease(
                repoUrl = repo.settings.value.githubUrl,
                currentVersion = BuildConfig.VERSION_NAME,
                useLocalSocksFallback = repo.runtime.value.status == TunnelStatus.CONNECTED,
            )
            repo.setUpdateState(result)
            repo.markUpdateCheckedNow()
            if (!silent) {
                showToast(
                    when (result.status) {
                        UpdateStatus.AVAILABLE -> "Доступна v${result.latestVersion}"
                        UpdateStatus.UP_TO_DATE -> "Актуальная версия"
                        UpdateStatus.NO_RELEASES -> "Релизов на GitHub пока нет"
                        else -> "Не удалось проверить обновления"
                    }
                )
            } else if (result.status == UpdateStatus.AVAILABLE) {
                showToast("Доступно обновление v${result.latestVersion}")
            }
        }
    }

    private fun startInAppUpdateDownload() {
        val cur = repo.updateState.value
        if (cur.status == UpdateStatus.DOWNLOADING) return

        // If already downloaded & verified on disk, launch installer right away
        if (cur.downloadedApkPath.isNotBlank()) {
            val existing = File(cur.downloadedApkPath)
            if (existing.exists() && UpdateChecker.verifyDownloadedApk(existing, cur.expectedSize, cur.expectedSha256).isSuccess) {
                launchApkInstaller(existing)
                return
            }
        }

        if (cur.downloadUrl.isBlank() || !cur.downloadUrl.lowercase().endsWith(".apk")) {
            openExternalUrl(cur.releaseUrl.ifBlank { repo.settings.value.githubUrl })
            return
        }

        updateDownloadJob?.cancel()
        updateDownloadJob = lifecycleScope.launch {
            repo.setUpdateState(
                cur.copy(
                    status = UpdateStatus.DOWNLOADING,
                    downloadProgress = 0f,
                    message = "Подготовка безопасной загрузки v${cur.latestVersion}...",
                )
            )
            val useSocks = repo.runtime.value.status == TunnelStatus.CONNECTED &&
                repo.runtime.value.activeProfile != "ai_dns"
            val res = UpdateChecker.downloadAndVerifyApk(
                context = this@MainActivity,
                state = cur,
                useLocalSocks = useSocks,
                onProgress = { pct, msg ->
                    lifecycleScope.launch(Dispatchers.Main) {
                        val latest = repo.updateState.value
                        if (latest.status == UpdateStatus.DOWNLOADING) {
                            repo.setUpdateState(
                                latest.copy(
                                    downloadProgress = pct,
                                    message = msg,
                                )
                            )
                        }
                    }
                },
            )
            res.onSuccess { apkFile ->
                repo.setUpdateState(
                    cur.copy(
                        status = UpdateStatus.READY_TO_INSTALL,
                        downloadProgress = 1f,
                        downloadedApkPath = apkFile.absolutePath,
                        message = "v${cur.latestVersion} проверен (SHA-256 OK) — готов к установке",
                    )
                )
                showToast("Файл проверен (SHA-256 OK), открываем установщик")
                launchApkInstaller(apkFile)
            }.onFailure { err ->
                repo.setUpdateState(
                    cur.copy(
                        status = UpdateStatus.AVAILABLE,
                        downloadProgress = null,
                        message = "Ошибка загрузки: ${err.message ?: "попробуйте снова"}",
                    )
                )
                showToast("Не удалось скачать: ${err.message ?: "сбой сети"}")
            }
        }
    }

    private fun launchApkInstaller(apkFile: File) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && !packageManager.canRequestPackageInstalls()) {
            pendingInstallApk = apkFile
            showToast("Разрешите установку из PryWarp — затем вернитесь назад")
            val permIntent = Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES).apply {
                data = Uri.parse("package:$packageName")
            }
            runCatching { startActivity(permIntent) }.onFailure {
                showToast("Включите установку неизвестных приложений для PryWarp в настройках")
            }
            return
        }
        pendingInstallApk = null
        runCatching {
            val uri = FileProvider.getUriForFile(this, "$packageName.fileprovider", apkFile)
            val installIntent = Intent(Intent.ACTION_VIEW).apply {
                setDataAndType(uri, "application/vnd.android.package-archive")
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            startActivity(installIntent)
        }.onFailure { err ->
            showToast("Не удалось открыть установщик: ${err.message ?: "ошибка"}")
        }
    }

    private fun openExternalUrl(url: String) {
        val trimmed = url.trim()
        if (!trimmed.startsWith("https://", ignoreCase = true)) {
            showToast("Разрешены только безопасные HTTPS-ссылки")
            return
        }
        runCatching {
            val intent = Intent(Intent.ACTION_VIEW, Uri.parse(trimmed))
            startActivity(intent)
        }.onFailure {
            showToast("Не удалось открыть ссылку")
        }
    }

    override fun onPause() {
        super.onPause()
        lastPausedAtMs = System.currentTimeMillis()
    }

    override fun onResume() {
        super.onResume()
        // 1. Always re-check battery restriction right upon entering/returning to the app
        isBatteryUnrestricted = checkBatteryUnrestricted()
        if (openedBatterySettings) {
            openedBatterySettings = false
            // On MIUI/HyperOS, setting "No restrictions" in HiddenAppsConfigActivity may not flip
            // PowerManager.isIgnoringBatteryOptimizations immediately — snooze banner for 14 days
            // so user isn't nagged right after configuring it.
            if (!isBatteryUnrestricted) {
                repo.snoozeBatteryBanner(14)
            }
        }
        batteryBannerSnoozed = repo.isBatteryBannerSnoozed()

        // 1b. If user just granted "Install unknown apps" permission, resume verified APK install automatically!
        val queuedApk = pendingInstallApk
        if (queuedApk != null && queuedApk.exists() &&
            (Build.VERSION.SDK_INT < Build.VERSION_CODES.O || packageManager.canRequestPackageInstalls())
        ) {
            launchApkInstaller(queuedApk)
        }

        // 2. Reconcile tunnel state after long sleep/Doze:
        // - If core is alive after >20s away, trigger quick socket flush & health check
        // - If OS killed the process overnight while user wanted WARP ON, auto-restart cleanly if VPN consent is granted
        // - Otherwise never leave the UI button stuck on "Подключение..."
        val st = repo.runtime.value.status
        val coreAlive = runCatching { prywarpcore.Prywarpcore.isRunning() }.getOrDefault(false)
        val regActive = regJob?.isActive == true
        val svcTransitioning = PryWarpVpnService.isTransitioning()
        val pausedMs = if (lastPausedAtMs > 0L) System.currentTimeMillis() - lastPausedAtMs else 0L

        if (coreAlive) {
            if (pausedMs >= 20_000L && !svcTransitioning) {
                PryWarpVpnService.sendAction(this, PryWarpVpnService.ACTION_WAKE_CHECK)
            }
        } else if (!regActive && !svcTransitioning) {
            if (repo.isWantConnected() && VpnService.prepare(this) == null) {
                repo.appendLog("Восстановление WARP после сна...")
                PryWarpVpnService.sendAction(this, PryWarpVpnService.ACTION_START)
                showToast("Восстанавливаем WARP после сна...")
            } else if (st == TunnelStatus.CONNECTED || st == TunnelStatus.CONNECTING) {
                repo.updateRuntime {
                    it.copy(status = TunnelStatus.STOPPED, statusDetail = "", latencyMs = null, speedMbps = null, errorMessage = "")
                }
            }
        }
    }

    private fun handleToggleTunnel() {
        val status = repo.runtime.value.status
        if (status == TunnelStatus.CONNECTED || status == TunnelStatus.CONNECTING) {
            repo.setWantConnected(false)
            regJob?.cancel()
            regJob = null
            runCatching { prywarpcore.Prywarpcore.cancelProbe() }
            if (status == TunnelStatus.CONNECTING) {
                repo.updateRuntime {
                    it.copy(status = TunnelStatus.STOPPED, statusDetail = "", latencyMs = null, speedMbps = null, errorMessage = "")
                }
            }
            PryWarpVpnService.sendAction(this, PryWarpVpnService.ACTION_STOP)
            showToast(if (status == TunnelStatus.CONNECTING) "Подключение отменено" else "Остановка WARP...")
        } else {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
            ) {
                notifPermLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            } else {
                requestVpnAndStart()
            }
        }
    }

    private fun requestVpnAndStart() {
        val s = repo.settings.value
        val needsAwgUpfront = !(s.aiDnsOnlyMode && s.aiDnsProvider != AiDnsProvider.OFF) && !s.awgProfile.isMasque
        if (needsAwgUpfront && repo.loadWarpAccount() == null) {
            regJob?.cancel()
            regJob = lifecycleScope.launch {
                repo.updateRuntime {
                    it.copy(
                        status = TunnelStatus.CONNECTING,
                        statusDetail = "Шаг 1/3: Получаем бесплатный ключ WARP...",
                        errorMessage = "",
                    )
                }
                repo.appendLog("Регистрация ключа WARP (официальный API Cloudflare)...")
                val reg = withContext(Dispatchers.IO) { WarpRegistrar.registerAccount() }
                reg.onSuccess { acc ->
                    repo.saveWarpAccount(acc)
                    repo.appendLog("Ключ WARP получен (${acc.ip4})")
                    proceedToStartVpn()
                }.onFailure { err ->
                    val msg = "Не удалось получить ключ WARP: ${err.message ?: "нет ответа"}"
                    repo.appendLog(msg)
                    repo.updateRuntime { it.copy(status = TunnelStatus.ERROR, statusDetail = "", errorMessage = msg) }
                    showToast("Ошибка получения ключа WARP")
                }
            }
        } else {
            proceedToStartVpn()
        }
    }

    private fun proceedToStartVpn() {
        val prepareIntent: Intent? = VpnService.prepare(this)
        if (prepareIntent != null) {
            vpnConsentLauncher.launch(prepareIntent)
        } else {
            PryWarpVpnService.sendAction(this, PryWarpVpnService.ACTION_START)
        }
    }

    private fun handleRotateTunnel() {
        PryWarpVpnService.sendAction(this, PryWarpVpnService.ACTION_ROTATE)
        showToast("Переподключение к новому узлу WARP...")
    }

    private fun reloadIfRunning() {
        val status = repo.runtime.value.status
        if (status == TunnelStatus.CONNECTED || status == TunnelStatus.CONNECTING) {
            PryWarpVpnService.sendAction(this, PryWarpVpnService.ACTION_RELOAD)
        }
    }

    private fun showToast(message: String) {
        toastText = message
        toastJob?.cancel()
        toastJob = lifecycleScope.launch {
            delay(2800)
            toastText = ""
        }
    }
}
