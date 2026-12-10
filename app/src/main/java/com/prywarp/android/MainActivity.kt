package com.prywarp.android

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.core.content.ContextCompat
import androidx.lifecycle.lifecycleScope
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

class MainActivity : ComponentActivity() {

    private val repo by lazy { PryWarpApp.instance.repository }
    private var toastText by mutableStateOf("")
    private var toastJob: Job? = null
    private var regJob: Job? = null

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

        if (repo.shouldAutoCheckUpdates()) {
            runUpdateCheck(silent = true)
        }

        setContent {
            PryWarpTheme {
                PryWarpScreen(
                    repo = repo,
                    onToggleTunnel = { handleToggleTunnel() },
                    onRotateTunnel = { handleRotateTunnel() },
                    onReloadTunnelIfActive = { reloadIfRunning() },
                    onExportJson = { exportJsonLauncher.launch("prywarp-rules.json") },
                    onImportJson = { importJsonLauncher.launch(arrayOf("application/json", "text/plain", "*/*")) },
                    onCheckUpdates = { runUpdateCheck(silent = false) },
                    onOpenUrl = { url -> openExternalUrl(url) },
                    toastMessage = toastText,
                    onShowToast = { showToast(it) },
                )
            }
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

    override fun onResume() {
        super.onResume()
        // Reconcile UI state after long idle / Doze so button can NEVER stay stuck on "Подключение..."
        val st = repo.runtime.value.status
        val coreAlive = runCatching { prywarpcore.Prywarpcore.isRunning() }.getOrDefault(false)
        val regActive = regJob?.isActive == true
        val svcTransitioning = PryWarpVpnService.isTransitioning()
        if ((st == TunnelStatus.CONNECTED || st == TunnelStatus.CONNECTING) && !coreAlive && !regActive && !svcTransitioning) {
            repo.updateRuntime {
                it.copy(status = TunnelStatus.STOPPED, statusDetail = "", latencyMs = null, errorMessage = "")
            }
        }
    }

    private fun handleToggleTunnel() {
        val status = repo.runtime.value.status
        if (status == TunnelStatus.CONNECTED || status == TunnelStatus.CONNECTING) {
            regJob?.cancel()
            regJob = null
            runCatching { prywarpcore.Prywarpcore.cancelProbe() }
            if (status == TunnelStatus.CONNECTING) {
                repo.updateRuntime {
                    it.copy(status = TunnelStatus.STOPPED, statusDetail = "", latencyMs = null, errorMessage = "")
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
        if (repo.loadWarpAccount() == null) {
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
