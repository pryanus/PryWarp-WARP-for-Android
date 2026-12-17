package com.prywarp.android.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.graphics.BitmapFactory
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.service.quicksettings.TileService
import androidx.core.app.NotificationCompat
import com.prywarp.android.MainActivity
import com.prywarp.android.PryWarpApp
import com.prywarp.android.R
import com.prywarp.android.data.AiDnsProbeItem
import com.prywarp.android.data.AiDnsProvider
import com.prywarp.android.data.AppRouteMode
import com.prywarp.android.data.AwgProfile
import com.prywarp.android.data.MasqueAccount
import com.prywarp.android.data.MihomoConfigBuilder
import com.prywarp.android.data.PryWarpSettings
import com.prywarp.android.data.TunnelStatus
import com.prywarp.android.data.WarpAccount
import com.prywarp.android.data.WarpRegistrar
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.json.JSONObject
import prywarpcore.PlatformBridge
import prywarpcore.Prywarpcore
import java.io.File
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

class PryWarpVpnService : VpnService() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val tunnelMutex = Mutex()
    private val sessionSeq = AtomicLong(0L)
    private val lastStartId = AtomicInteger(-1)

    private var startJob: Job? = null
    private var monitorJob: Job? = null
    private var wakeRecoveryJob: Job? = null
    private var netRecoveryJob: Job? = null
    private var retryJob: Job? = null

    private var currentPfd: ParcelFileDescriptor? = null

    private val profileIndex = AtomicInteger(0)
    private val endpointOffset = AtomicInteger(0)
    private val uidPackageCache = LinkedHashMap<Int, String>(64, 0.75f, true)
    private val quarantinedEndpoints = ConcurrentHashMap<String, Long>()
    private val physicalNetworks = ConcurrentHashMap<Long, PhysicalNetInfo>()

    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    private var powerReceiver: BroadcastReceiver? = null

    @Volatile
    private var activePhysicalHandle: Long = -1L
    @Volatile
    private var activePhysicalDns: List<String> = emptyList()
    @Volatile
    private var stopRequested: Boolean = false
    @Volatile
    private var waitingForNetwork: Boolean = false
    @Volatile
    private var masqueFallbackSinceMs: Long = 0L
    @Volatile
    private var lastMasqueBgCheckMs: Long = 0L
    @Volatile
    private var screenOffSinceMs: Long = 0L
    @Volatile
    private var lastWakeCheckMs: Long = 0L
    @Volatile
    private var activeDnsOnlySession: Boolean = false

    private data class PhysicalNetInfo(
        val handle: Long,
        val isWifiOrEthernet: Boolean,
        val isValidated: Boolean,
        val ipv4Dns: List<String>,
    )

    private val repo by lazy { PryWarpApp.instance.repository }
    private val connectivityManager by lazy {
        getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
    }
    private val powerManager by lazy {
        getSystemService(Context.POWER_SERVICE) as PowerManager
    }
    private val largeIconOn by lazy {
        runCatching { BitmapFactory.decodeResource(resources, R.drawable.ic_prywarp_on) }.getOrNull()
    }
    private val largeIconOff by lazy {
        runCatching { BitmapFactory.decodeResource(resources, R.drawable.ic_prywarp_off) }.getOrNull()
    }

    override fun onCreate() {
        super.onCreate()
        ensureNotificationChannel()
        registerPowerReceiver()
        registerNetworkWatcher()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        lastStartId.set(startId)
        val action = intent?.action

        // START_STICKY redelivery with null intent: only revive if user still wanted tunnel ON
        if (intent == null) {
            if (repo.isWantConnected()) {
                launchStartTunnel(rotateProfile = false, debounceMs = 0L, silentBackground = false)
                return START_STICKY
            }
            stopSelfResult(startId)
            return START_NOT_STICKY
        }

        when (action) {
            ACTION_STOP -> {
                repo.setWantConnected(false)
                stopTunnel(userRequested = true, stopStartId = startId)
                return START_NOT_STICKY
            }
            ACTION_RELOAD -> {
                val st = repo.runtime.value.status
                if (st == TunnelStatus.CONNECTED || st == TunnelStatus.CONNECTING) {
                    launchStartTunnel(rotateProfile = false, debounceMs = 300L, silentBackground = false)
                }
                return START_STICKY
            }
            ACTION_ROTATE -> {
                repo.setWantConnected(true)
                quarantineCurrentEndpoint("ручной сброс узла")
                profileIndex.incrementAndGet()
                endpointOffset.addAndGet(1)
                launchStartTunnel(rotateProfile = true, silentBackground = false)
                return START_STICKY
            }
            ACTION_TOGGLE_MODE -> {
                repo.updateSettings { it.copy(routeAllSites = !it.routeAllSites) }
                if (repo.runtime.value.status == TunnelStatus.CONNECTED) {
                    launchStartTunnel(rotateProfile = false, silentBackground = false)
                }
                return START_STICKY
            }
            ACTION_WAKE_CHECK -> {
                if (Prywarpcore.isRunning() && !stopRequested && !transitioning.get()) {
                    triggerWakeRecovery("возврат в приложение", forceCheck = true)
                } else if (repo.isWantConnected() && !transitioning.get() && !stopRequested) {
                    launchStartTunnel(rotateProfile = false, silentBackground = false)
                }
                return START_STICKY
            }
            else -> {
                repo.setWantConnected(true)
                launchStartTunnel(rotateProfile = false, silentBackground = false)
                return START_STICKY
            }
        }
    }

    override fun onRevoke() {
        repo.setWantConnected(false)
        repo.appendLog("VPN отозван системой")
        stopTunnel(userRequested = false, stopStartId = lastStartId.get(), callStopSelf = false)
        super.onRevoke()
    }

    override fun onDestroy() {
        sessionSeq.incrementAndGet()
        stopRequested = true
        waitingForNetwork = false
        transitioning.set(false)
        runCatching { Prywarpcore.cancelProbe() }
        unregisterPowerReceiver()
        unregisterNetworkWatcher()
        cancelBackgroundJobs()
        runCatching { stopTunnelInternal() }
        scope.cancel()
        super.onDestroy()
    }

    private fun cancelBackgroundJobs() {
        wakeRecoveryJob?.cancel()
        wakeRecoveryJob = null
        netRecoveryJob?.cancel()
        netRecoveryJob = null
        retryJob?.cancel()
        retryJob = null
        startJob?.cancel()
        startJob = null
        monitorJob?.cancel()
        monitorJob = null
    }

    private fun isScreenInteractive(): Boolean =
        runCatching { powerManager.isInteractive }.getOrDefault(true)

    private fun registerPowerReceiver() {
        if (powerReceiver != null) return
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_SCREEN_OFF)
            addAction(Intent.ACTION_SCREEN_ON)
            addAction(Intent.ACTION_USER_PRESENT)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                addAction(PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED)
            }
        }
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context?, intent: Intent?) {
                when (intent?.action) {
                    Intent.ACTION_SCREEN_OFF -> {
                        screenOffSinceMs = System.currentTimeMillis()
                    }
                    Intent.ACTION_SCREEN_ON, Intent.ACTION_USER_PRESENT -> {
                        val sleptMs = if (screenOffSinceMs > 0L) System.currentTimeMillis() - screenOffSinceMs else 0L
                        screenOffSinceMs = 0L
                        if (waitingForNetwork && repo.isWantConnected() && !stopRequested) {
                            launchStartTunnel(rotateProfile = false, silentBackground = true)
                        } else if (sleptMs >= 20_000L) {
                            triggerWakeRecovery("пробуждение экрана (${sleptMs / 1000}с)", forceCheck = false)
                        }
                    }
                    PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED -> {
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M && !powerManager.isDeviceIdleMode) {
                            if (waitingForNetwork && repo.isWantConnected() && !stopRequested) {
                                launchStartTunnel(rotateProfile = false, silentBackground = true)
                            } else {
                                triggerWakeRecovery("выход из Doze-сна", forceCheck = true)
                            }
                        }
                    }
                }
            }
        }
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED)
            } else {
                @Suppress("DEPRECATION")
                registerReceiver(receiver, filter)
            }
            powerReceiver = receiver
        }
    }

    private fun unregisterPowerReceiver() {
        wakeRecoveryJob?.cancel()
        wakeRecoveryJob = null
        powerReceiver?.let { r -> runCatching { unregisterReceiver(r) } }
        powerReceiver = null
    }

    private fun triggerWakeRecovery(reason: String, forceCheck: Boolean) {
        if (stopRequested || transitioning.get() || !Prywarpcore.isRunning() || activeDnsOnlySession) return
        val mySession = sessionSeq.get()
        val now = System.currentTimeMillis()
        if (!forceCheck && (now - lastWakeCheckMs) < 12_000L) return
        lastWakeCheckMs = now

        wakeRecoveryJob?.cancel()
        wakeRecoveryJob = scope.launch {
            if (stopRequested || transitioning.get() || sessionSeq.get() != mySession || !Prywarpcore.isRunning()) {
                return@launch
            }
            // Flush stale OS sockets & DNS after Doze sleep
            runCatching { Prywarpcore.onNetworkChanged() }
            delay(400L)
            if (stopRequested || transitioning.get() || sessionSeq.get() != mySession || !Prywarpcore.isRunning()) {
                return@launch
            }

            val trace = probeWarpQuality(timeoutMs = 5_000L, speedBytes = 0)
            if (stopRequested || transitioning.get() || sessionSeq.get() != mySession) return@launch

            val curProfileKey = repo.runtime.value.activeProfile
            val curNode = trace?.node?.ifBlank { repo.runtime.value.activeEndpoint } ?: repo.runtime.value.activeEndpoint

            if (trace == null || !trace.transportOk) {
                // Retry once quickly after 1.5s to let cellular radio finish waking up before rotating
                delay(1_500L)
                if (stopRequested || transitioning.get() || sessionSeq.get() != mySession) return@launch
                val retryTrace = probeWarpQuality(timeoutMs = 4_500L, speedBytes = 0)
                if (stopRequested || transitioning.get() || sessionSeq.get() != mySession) return@launch
                if (retryTrace == null || !retryTrace.transportOk) {
                    repo.appendLog("После сна ($reason) узел не ответил — переподключаем WARP...")
                    quarantineEndpoint(curNode, "обрыв после сна")
                    endpointOffset.addAndGet(1)
                    launchStartTunnel(rotateProfile = false, silentBackground = true)
                    return@launch
                }
                publishHealthyTrace(retryTrace, curProfileKey)
            } else {
                publishHealthyTrace(trace, curProfileKey)
            }
        }
    }

    private fun publishHealthyTrace(trace: TraceResult, profileKey: String) {
        val curNode = trace.node.ifBlank { repo.runtime.value.activeEndpoint }
        repo.updateRuntime {
            it.copy(
                status = TunnelStatus.CONNECTED,
                statusDetail = "",
                reconnecting = false,
                latencyMs = trace.latencyMs,
                speedMbps = trace.speedMbps ?: it.speedMbps,
                warpColo = trace.colo.ifBlank { it.warpColo },
                warpIp = trace.ip.ifBlank { it.warpIp },
                activeEndpoint = curNode.ifBlank { it.activeEndpoint },
                errorMessage = "",
            )
        }
        val subtitle = buildStatusSubtitle(
            colo = trace.colo.ifBlank { repo.runtime.value.warpColo },
            profile = profileKey.ifBlank { "turbo" },
            latencyMs = trace.latencyMs,
            speedMbps = trace.speedMbps ?: repo.runtime.value.speedMbps,
            routeAll = repo.settings.value.routeAllSites,
            aiDnsName = repo.runtime.value.activeAiDnsName,
            dnsOnly = activeDnsOnlySession,
        )
        updateNotification(subtitle, true)
    }

    private fun pruneAndGetQuarantine(): Set<String> {
        val now = System.currentTimeMillis()
        quarantinedEndpoints.entries.removeIf { it.value <= now }
        if (MihomoConfigBuilder.AWG_ENDPOINTS.size - quarantinedEndpoints.size < 6 && quarantinedEndpoints.isNotEmpty()) {
            val newest = quarantinedEndpoints.maxByOrNull { it.value }
            quarantinedEndpoints.clear()
            if (newest != null) quarantinedEndpoints[newest.key] = newest.value
        }
        return quarantinedEndpoints.keys.toSet()
    }

    private fun quarantineEndpoint(endpoint: String, reason: String) {
        val clean = endpoint
            .removePrefix("WARP-H3-")
            .removePrefix("WARP-H2-")
            .removePrefix("WARP-")
            .trim()
        if (clean.isBlank() || !clean.contains(":")) return
        quarantinedEndpoints[clean] = System.currentTimeMillis() + QUARANTINE_MS
        pruneAndGetQuarantine()
        repo.appendLog("Узел $clean в карантине на 10 мин ($reason)")
    }

    private fun quarantineCurrentEndpoint(reason: String) {
        val cur = repo.runtime.value.activeEndpoint
        if (cur.isNotBlank()) {
            quarantineEndpoint(cur, reason)
        }
    }

    private fun selectBestPhysicalNetwork(): PhysicalNetInfo? {
        return physicalNetworks.values
            .sortedWith(
                compareByDescending<PhysicalNetInfo> { it.isValidated }
                    .thenByDescending { it.isWifiOrEthernet }
                    .thenByDescending { it.ipv4Dns.isNotEmpty() }
            )
            .firstOrNull()
    }

    private fun refreshActivePhysicalNetwork(triggerReason: String) {
        val best = selectBestPhysicalNetwork()
        val prevHandle = activePhysicalHandle
        val prevDns = activePhysicalDns

        if (best == null) {
            activePhysicalHandle = -1L
            return
        }

        activePhysicalHandle = best.handle
        if (best.ipv4Dns.isNotEmpty()) {
            activePhysicalDns = best.ipv4Dns
            runCatching { Prywarpcore.updatePlatformDns(best.ipv4Dns.joinToString(",")) }
        }

        // If we were waiting for internet to return, immediately resume connection!
        if (waitingForNetwork && repo.isWantConnected() && !stopRequested && !transitioning.get()) {
            repo.appendLog("Сеть появилась ($triggerReason) — восстанавливаем туннель...")
            launchStartTunnel(rotateProfile = false, silentBackground = true)
            return
        }

        if (prevHandle == -1L) return
        val handleChanged = best.handle != prevHandle
        val dnsSetChanged = best.ipv4Dns.isNotEmpty() && best.ipv4Dns.toSet() != prevDns.toSet()
        if (!handleChanged && !dnsSetChanged) return
        if (!Prywarpcore.isRunning() || stopRequested || transitioning.get()) return

        val mySession = sessionSeq.get()
        // Always flush stale OS/DNS sockets without tearing down active TUN
        runCatching { Prywarpcore.onNetworkChanged() }
        if (!handleChanged) {
            // Same physical network interface (e.g. DHCP/LTE DNS order jitter):
            // updatePlatformDns + onNetworkChanged already applied cleanly without disrupting YouTube!
            return
        }

        val hadPrivateLanDns = prevDns.any { ip ->
            ip.startsWith("192.168.") || ip.startsWith("10.") || ip.startsWith("172.")
        }
        repo.appendLog("Смена сети ($triggerReason) — обновляем маршрут...")

        netRecoveryJob?.cancel()
        netRecoveryJob = scope.launch {
            delay(1_000L)
            if (stopRequested || transitioning.get() || sessionSeq.get() != mySession || !Prywarpcore.isRunning()) {
                return@launch
            }
            if (activeDnsOnlySession) {
                if (dnsSetChanged && hadPrivateLanDns) {
                    launchStartTunnel(rotateProfile = false, silentBackground = true)
                }
                return@launch
            }

            val trace = probeWarpQuality(timeoutMs = 5_000L, speedBytes = 0)
            if (stopRequested || transitioning.get() || sessionSeq.get() != mySession) return@launch

            if (trace == null || !trace.transportOk) {
                repo.appendLog("После смены сети узел не ответил — переподключаем WARP...")
                endpointOffset.addAndGet(1)
                launchStartTunnel(rotateProfile = false, silentBackground = true)
            } else if (dnsSetChanged && hadPrivateLanDns) {
                repo.appendLog("Обновляем системный DNS под новую сеть...")
                launchStartTunnel(rotateProfile = false, silentBackground = true)
            } else {
                publishHealthyTrace(trace, repo.runtime.value.activeProfile)
            }
        }
    }

    private fun updatePhysicalEntry(
        network: Network,
        caps: NetworkCapabilities? = null,
        lp: LinkProperties? = null,
    ) {
        val c = caps ?: runCatching { connectivityManager.getNetworkCapabilities(network) }.getOrNull() ?: return
        if (!c.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) ||
            !c.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
        ) {
            return
        }
        val isWifiOrEth = c.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
            c.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)
        val isValidated = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            c.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
        } else true
        val dns = extractIpv4Dns(lp ?: runCatching { connectivityManager.getLinkProperties(network) }.getOrNull())
        val existing = physicalNetworks[network.networkHandle]
        physicalNetworks[network.networkHandle] = PhysicalNetInfo(
            handle = network.networkHandle,
            isWifiOrEthernet = isWifiOrEth,
            isValidated = isValidated,
            ipv4Dns = if (dns.isNotEmpty()) dns else existing?.ipv4Dns.orEmpty(),
        )
    }

    private fun registerNetworkWatcher() {
        if (networkCallback != null) return
        val req = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                updatePhysicalEntry(network)
                refreshActivePhysicalNetwork("новая сеть")
            }

            override fun onLost(network: Network) {
                val removed = physicalNetworks.remove(network.networkHandle)
                if (removed != null) {
                    val label = if (removed.isWifiOrEthernet) "отключён Wi-Fi" else "потеря мобильной сети"
                    refreshActivePhysicalNetwork(label)
                }
            }

            override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
                updatePhysicalEntry(network, caps = networkCapabilities)
                refreshActivePhysicalNetwork("обновление канала")
            }

            override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
                updatePhysicalEntry(network, lp = linkProperties)
                refreshActivePhysicalNetwork("обновление DNS/маршрута")
            }
        }
        runCatching {
            connectivityManager.registerNetworkCallback(req, cb)
            networkCallback = cb
        }
    }

    private fun unregisterNetworkWatcher() {
        netRecoveryJob?.cancel()
        netRecoveryJob = null
        networkCallback?.let { cb ->
            runCatching { connectivityManager.unregisterNetworkCallback(cb) }
        }
        networkCallback = null
        physicalNetworks.clear()
        activePhysicalHandle = -1L
    }

    private fun extractIpv4Dns(lp: LinkProperties?): List<String> {
        if (lp == null) return emptyList()
        return runCatching {
            lp.dnsServers
                .filterIsInstance<Inet4Address>()
                .mapNotNull { it.hostAddress }
                .filter { ip -> !ip.startsWith("127.") && !ip.startsWith("198.18.") && !ip.startsWith("0.") }
                .distinct()
        }.getOrDefault(emptyList())
    }

    private fun discoverActiveNetworkDnsServers(): List<String> {
        val best = selectBestPhysicalNetwork()
        if (best != null && best.ipv4Dns.isNotEmpty()) {
            return best.ipv4Dns.take(2)
        }
        if (activePhysicalDns.isNotEmpty()) {
            return activePhysicalDns.take(2)
        }
        val fallback = LinkedHashSet<String>()
        runCatching {
            @Suppress("DEPRECATION")
            val networks = connectivityManager.allNetworks
            for (net in networks) {
                val caps = connectivityManager.getNetworkCapabilities(net) ?: continue
                if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                    caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                ) {
                    val lp = connectivityManager.getLinkProperties(net)
                    fallback.addAll(extractIpv4Dns(lp))
                    if (fallback.isNotEmpty()) break
                }
            }
        }
        return fallback.take(2)
    }

    /**
     * Resolves active SmartDNS server URL for AI DNS Switcher (with live 3-stage DoH+TLS probe in AUTO mode).
     */
    private fun resolveAiDns(settings: PryWarpSettings): Pair<String, String> {
        return when (settings.aiDnsProvider) {
            AiDnsProvider.OFF -> "" to ""
            AiDnsProvider.CUSTOM -> {
                val custom = settings.aiDnsCustomUrl.trim()
                if (custom.isNotBlank()) "Свой DNS" to custom else "" to ""
            }
            AiDnsProvider.AUTO -> {
                val raw = runCatching { Prywarpcore.probeAiDnsJson(settings.aiDnsCustomUrl, 6_500L) }.getOrNull()
                if (!raw.isNullOrBlank()) {
                    val parsed = parseAiDnsProbeResults(raw)
                    if (parsed.isNotEmpty()) {
                        repo.setAiDnsProbeResults(parsed)
                    }
                    val j = runCatching { JSONObject(raw) }.getOrNull()
                    val bestUrl = j?.optString("bestUrl", "").orEmpty()
                    val bestId = j?.optString("bestId", "").orEmpty()
                    if (bestUrl.isNotBlank()) {
                        val name = AiDnsProvider.fromKey(bestId).takeIf { it != AiDnsProvider.OFF }?.title
                            ?: parsed.firstOrNull { it.id == bestId }?.name
                            ?: "SmartDNS"
                        repo.saveCachedAutoAiDns(name, bestUrl)
                        return name to bestUrl
                    }
                }
                val (cachedName, cachedUrl) = repo.loadCachedAutoAiDns()
                if (cachedUrl.isNotBlank() && !cachedUrl.contains("comss.one", ignoreCase = true)) {
                    cachedName.ifBlank { "SmartDNS" } to cachedUrl
                } else {
                    AiDnsProvider.PEREVAL.title to AiDnsProvider.PEREVAL.url
                }
            }
            else -> {
                val liveUrl = repo.aiDnsProbeResults.value
                    .firstOrNull { it.id == settings.aiDnsProvider.key && it.okCount > 0 && it.url.isNotBlank() }
                    ?.url
                settings.aiDnsProvider.title to (liveUrl ?: settings.aiDnsProvider.url)
            }
        }
    }

    private fun startCoreWithValidatedConfig(
        account: WarpAccount?,
        masqueAccount: MasqueAccount?,
        settings: PryWarpSettings,
        profile: AwgProfile,
        offset: Int,
        resolvedAiDnsUrl: String,
        dnsOnlyMode: Boolean,
    ) {
        synchronized(uidPackageCache) { uidPackageCache.clear() }
        val systemDns = discoverActiveNetworkDnsServers()
        if (systemDns.isNotEmpty()) {
            runCatching { Prywarpcore.updatePlatformDns(systemDns.joinToString(",")) }
        }

        // 1. Validate YAML syntax & proxy definition BEFORE replacing Android TUN (tight FD ownership)
        val probeYaml = MihomoConfigBuilder.buildYaml(
            account = account,
            settings = settings,
            domainDb = repo.domainDb,
            tunFd = 42,
            activeProfile = profile,
            endpointOffset = offset,
            quarantinedEndpoints = pruneAndGetQuarantine(),
            masqueAccount = masqueAccount,
            systemDnsServers = systemDns,
            resolvedAiDnsUrl = resolvedAiDnsUrl,
            dnsOnlyMode = dnsOnlyMode,
        )
        Prywarpcore.validateConfigYaml(probeYaml)

        // 2. Establish Android TUN and transfer FD ownership cleanly into mihomo
        val pfd = establishTun(MihomoConfigBuilder.LOCAL_TUN_MTU, true, settings.appModes)
            ?: throw IllegalStateException("Android не выдал VPN-интерфейс (проверьте разрешение VPN)")

        var rawFd = -1
        try {
            val finalYaml = MihomoConfigBuilder.buildYaml(
                account = account,
                settings = settings,
                domainDb = repo.domainDb,
                tunFd = pfd.fd,
                activeProfile = profile,
                endpointOffset = offset,
                quarantinedEndpoints = pruneAndGetQuarantine(),
                masqueAccount = masqueAccount,
                systemDnsServers = systemDns,
                resolvedAiDnsUrl = resolvedAiDnsUrl,
                dnsOnlyMode = dnsOnlyMode,
            )
            rawFd = pfd.detachFd()
            currentPfd = null
            Prywarpcore.start(
                File(filesDir, "mihomo").apply { mkdirs() }.absolutePath,
                finalYaml,
                createPlatformBridge(),
            )
        } catch (t: Throwable) {
            if (rawFd >= 0) {
                runCatching { ParcelFileDescriptor.adoptFd(rawFd).close() }
            } else {
                runCatching { pfd.close() }
            }
            throw t
        }
    }

    private fun scheduleImmortalRetry(mySession: Long, attemptNum: Int) {
        retryJob?.cancel()
        val backoffMs = when {
            attemptNum <= 1 -> 5_000L
            attemptNum == 2 -> 10_000L
            attemptNum == 3 -> 20_000L
            else -> 30_000L
        }
        waitingForNetwork = true
        val statusMsg = "Ожидание сети — повтор через ${backoffMs / 1000}с..."
        repo.updateRuntime {
            it.copy(
                status = TunnelStatus.CONNECTING,
                statusDetail = statusMsg,
                reconnecting = true,
                errorMessage = "",
            )
        }
        startForegroundCompat(buildNotification("Ожидание сети — автоподключение...", false))
        updateQuickTile()

        retryJob = scope.launch {
            delay(backoffMs)
            if (stopRequested || sessionSeq.get() != mySession || !repo.isWantConnected()) return@launch
            launchStartTunnel(rotateProfile = false, silentBackground = true, retryCount = attemptNum + 1)
        }
    }

    private data class CandidatePlan(
        val profile: AwgProfile,
        val offset: Int,
    )

    private fun launchStartTunnel(
        rotateProfile: Boolean,
        debounceMs: Long = 0L,
        silentBackground: Boolean = false,
        retryCount: Int = 0,
    ) {
        val mySession = sessionSeq.incrementAndGet()
        stopRequested = false
        waitingForNetwork = false
        runCatching { Prywarpcore.cancelProbe() }
        wakeRecoveryJob?.cancel()
        netRecoveryJob?.cancel()
        retryJob?.cancel()
        startJob?.cancel()
        monitorJob?.cancel()
        transitioning.set(true)

        if (!silentBackground) {
            startForegroundCompat(buildNotification("Подбираем быстрый узел...", false))
        }

        startJob = scope.launch {
            try {
                if (debounceMs > 0L) delay(debounceMs)
                if (stopRequested || !isActive || sessionSeq.get() != mySession) return@launch

                tunnelMutex.withLock {
                    if (stopRequested || !isActive || sessionSeq.get() != mySession) return@withLock
                    try {
                        val settings = repo.settings.value
                        val dnsOnly = settings.aiDnsOnlyMode && settings.aiDnsProvider != AiDnsProvider.OFF
                        activeDnsOnlySession = dnsOnly

                        if (!silentBackground) {
                            repo.updateRuntime {
                                it.copy(
                                    status = TunnelStatus.CONNECTING,
                                    statusDetail = if (dnsOnly) "Запускаем AI DNS-свитчер..." else "Подбираем быстрый узел WARP...",
                                    reconnecting = false,
                                    errorMessage = "",
                                )
                            }
                            updateQuickTile()
                        }

                        // Resolve Smart AI DNS provider (if enabled)
                        val (aiDnsName, aiDnsUrl) = if (settings.aiDnsProvider != AiDnsProvider.OFF) {
                            if (!silentBackground && settings.aiDnsProvider == AiDnsProvider.AUTO) {
                                repo.updateRuntime { it.copy(statusDetail = "Проверяем быстрый AI DNS...") }
                            }
                            resolveAiDns(settings)
                        } else {
                            "" to ""
                        }

                        if (stopRequested || !isActive || sessionSeq.get() != mySession) return@withLock

                        // Fast path: Pure Smart AI DNS Switcher mode (zero WARP tunnel, zero registration!)
                        if (dnsOnly) {
                            if (aiDnsUrl.isBlank()) {
                                throw IllegalStateException("Укажите или выберите рабочий AI DNS сервер")
                            }
                            startCoreWithValidatedConfig(
                                account = null,
                                masqueAccount = null,
                                settings = settings,
                                profile = AwgProfile.TURBO,
                                offset = 0,
                                resolvedAiDnsUrl = aiDnsUrl,
                                dnsOnlyMode = true,
                            )
                            repo.appendLog("AI DNS активен ($aiDnsName · только DNS без WARP)")
                            repo.updateRuntime {
                                it.copy(
                                    status = TunnelStatus.CONNECTED,
                                    statusDetail = "",
                                    activeProfile = "ai_dns",
                                    activeEndpoint = "",
                                    latencyMs = null,
                                    speedMbps = null,
                                    warpColo = "",
                                    warpIp = "",
                                    activeAiDnsName = aiDnsName,
                                    activeAiDnsUrl = aiDnsUrl,
                                    reconnecting = false,
                                    errorMessage = "",
                                )
                            }
                            updateQuickTile()
                            val notifText = buildStatusSubtitle(
                                colo = "",
                                profile = "ai_dns",
                                latencyMs = null,
                                speedMbps = null,
                                routeAll = false,
                                aiDnsName = aiDnsName,
                                dnsOnly = true,
                            )
                            startForegroundCompat(buildNotification(notifText, true))
                            startAiDnsOnlyMonitor(mySession)
                            return@withLock
                        }

                        // Build candidate list (AWG + MASQUE H3 + MASQUE H2)
                        val baseOffset = endpointOffset.get()
                        val candidates = if (settings.awgProfile == AwgProfile.AUTO) {
                            val order = AwgProfile.rotationOrder
                            val startIdx = Math.floorMod(profileIndex.get(), order.size)
                            val awgPlans = List(order.size) { i ->
                                CandidatePlan(order[(startIdx + i) % order.size], baseOffset + i)
                            }
                            // Plan B: MASQUE HTTP/3 (both .2 and .1) -> MASQUE HTTP/2 (.2 with apple & ya.ru SNI)
                            val masquePlans = listOf(
                                CandidatePlan(AwgProfile.MASQUE_H3, 0),
                                CandidatePlan(AwgProfile.MASQUE_H3, 1),
                                CandidatePlan(AwgProfile.MASQUE_H2, 0),
                                CandidatePlan(AwgProfile.MASQUE_H2, 1),
                            )
                            awgPlans + masquePlans
                        } else if (settings.awgProfile.isMasque) {
                            listOf(
                                CandidatePlan(settings.awgProfile, baseOffset),
                                CandidatePlan(settings.awgProfile, baseOffset + 1),
                            )
                        } else {
                            listOf(CandidatePlan(settings.awgProfile, baseOffset))
                        }

                        // Register WireGuard account ONLY if at least one AWG candidate is planned
                        val needsAwg = candidates.any { !it.profile.isMasque }
                        var account: WarpAccount? = repo.loadWarpAccount()
                        if (needsAwg && account == null) {
                            repo.appendLog("Регистрация бесплатного ключа Cloudflare WARP...")
                            val regResult = WarpRegistrar.registerAccount()
                            account = regResult.getOrNull()
                            if (account != null) {
                                repo.saveWarpAccount(account)
                                repo.appendLog("Ключ WARP зарегистрирован (${account.ip4})")
                                delay(1_500)
                            } else {
                                repo.appendLog("Не удалось получить ключ WARP: ${regResult.exceptionOrNull()?.message ?: "нет сети"}")
                                if (candidates.none { it.profile.isMasque }) {
                                    scheduleImmortalRetry(mySession, retryCount + 1)
                                    return@withLock
                                }
                            }
                        }

                        if (stopRequested || !isActive || sessionSeq.get() != mySession) return@withLock

                        var cachedMasque: MasqueAccount? = repo.loadMasqueAccount()
                        var bestGradeATrace: TraceResult? = null
                        var bestGradeAPlan: CandidatePlan? = null
                        var bestFallbackTrace: TraceResult? = null
                        var bestFallbackPlan: CandidatePlan? = null

                        // Optimal hybrid probing:
                        // - LIVE tunnel already running -> zero-disruption background ProbeProxyYamlJson (never drops active connections!)
                        // - COLD start (tunnel stopped) -> start & warm the real WireGuard peer directly (0 double handshakes,
                        //   0 Cloudflare roaming penalty, instant warm YouTube BBR session!)
                        val hadLiveTunnel = Prywarpcore.isRunning()
                        var lastStartedPlan: CandidatePlan? = null

                        for ((attempt, plan) in candidates.withIndex()) {
                            if (stopRequested || !isActive || sessionSeq.get() != mySession) return@withLock

                            if (!plan.profile.isMasque && account == null) continue

                            if (plan.profile.isMasque && cachedMasque == null) {
                                if (!silentBackground) {
                                    repo.updateRuntime {
                                        it.copy(statusDetail = "Резерв: Регистрируем ключ MASQUE...")
                                    }
                                }
                                val mqRes = WarpRegistrar.registerMasqueAccount()
                                cachedMasque = mqRes.getOrNull()
                                if (cachedMasque != null) {
                                    repo.saveMasqueAccount(cachedMasque)
                                    delay(1_200)
                                } else {
                                    repo.appendLog("Резерв MASQUE недоступен: ${mqRes.exceptionOrNull()?.message ?: "ошибка"}")
                                    continue
                                }
                            }

                            val shortLabel = plan.profile.title.substringBefore(" (")
                            if (!silentBackground) {
                                repo.updateRuntime {
                                    it.copy(statusDetail = "Проверка: $shortLabel (${attempt + 1}/${candidates.size})...")
                                }
                            }
                            if (attempt > 0) {
                                repo.appendLog("Проверяем: ${plan.profile.key}...")
                            } else if (rotateProfile) {
                                repo.appendLog("Переключение на профиль ${plan.profile.key}...")
                            }

                            val probeTimeout = if (plan.profile.isMasque) 6_000L else 5_500L
                            val trace = if (hadLiveTunnel) {
                                runCatching {
                                    val probeYaml = MihomoConfigBuilder.buildCandidateProbeYaml(
                                        account = account,
                                        masqueAccount = cachedMasque,
                                        profile = plan.profile,
                                        endpointOffset = plan.offset,
                                        quarantinedEndpoints = pruneAndGetQuarantine(),
                                    )
                                    probeCandidateYaml(
                                        candidateYaml = probeYaml,
                                        timeoutMs = probeTimeout,
                                        speedBytes = SPEED_SAMPLE_START_BYTES,
                                    )
                                }.getOrNull()
                            } else {
                                runCatching {
                                    startCoreWithValidatedConfig(
                                        account = account,
                                        masqueAccount = cachedMasque,
                                        settings = settings,
                                        profile = plan.profile,
                                        offset = plan.offset,
                                        resolvedAiDnsUrl = aiDnsUrl,
                                        dnsOnlyMode = false,
                                    )
                                    lastStartedPlan = plan
                                    probeWarpQuality(
                                        timeoutMs = probeTimeout,
                                        speedBytes = SPEED_SAMPLE_START_BYTES,
                                    )
                                }.onFailure { err ->
                                    if (err.message?.contains("разрешение VPN", ignoreCase = true) == true) {
                                        throw err
                                    }
                                }.getOrNull()
                            }

                            if (stopRequested || !isActive || sessionSeq.get() != mySession) return@withLock

                            if (trace != null && trace.grade >= 2) {
                                bestGradeATrace = trace
                                bestGradeAPlan = plan
                                break
                            } else if (trace != null && trace.transportOk) {
                                val spdTxt = trace.speedMbps?.let { String.format(Locale.US, "%.1f Мбит/с", it) } ?: "ok"
                                repo.appendLog("Профиль ${plan.profile.key} работает в резерве (colo=${trace.colo.ifBlank { "?" }} $spdTxt)")
                                val isBetterFallback = bestFallbackTrace == null ||
                                    ((trace.speedMbps ?: 0.0) > (bestFallbackTrace.speedMbps ?: 0.0) + 1.0) ||
                                    ((trace.speedMbps ?: 0.0) == (bestFallbackTrace.speedMbps ?: 0.0) &&
                                        trace.latencyMs < bestFallbackTrace.latencyMs)
                                if (isBetterFallback) {
                                    bestFallbackTrace = trace
                                    bestFallbackPlan = plan
                                }
                                if (candidates.size == 1) break
                            } else {
                                if (!plan.profile.isMasque && trace?.node?.isNotBlank() == true) {
                                    quarantineEndpoint(trace.node, "нет ответа")
                                }
                            }
                        }

                        if (stopRequested || !isActive || sessionSeq.get() != mySession) return@withLock

                        val chosenPlan = bestGradeAPlan ?: bestFallbackPlan
                        val connectedTrace = bestGradeATrace ?: bestFallbackTrace

                        // IMMORTAL AUTO-RECONNECT: if no candidate answered (transient LTE/Wi-Fi drop),
                        // close any failed cold-start TUN so phone keeps normal connectivity, stay in "Ожидание сети..." and auto-retry!
                        if (chosenPlan == null || connectedTrace == null) {
                            if (!hadLiveTunnel && lastStartedPlan != null) {
                                runCatching { Prywarpcore.stop() }
                            }
                            repo.appendLog("Узлы не ответили — ждём восстановления сети и пробуем снова...")
                            scheduleImmortalRetry(mySession, retryCount + 1)
                            return@withLock
                        }

                        // Apply winning config ONLY if not already live & warmed from cold-start probing!
                        if (chosenPlan != lastStartedPlan) {
                            startCoreWithValidatedConfig(
                                account = account,
                                masqueAccount = cachedMasque,
                                settings = settings,
                                profile = chosenPlan.profile,
                                offset = chosenPlan.offset,
                                resolvedAiDnsUrl = aiDnsUrl,
                                dnsOnlyMode = false,
                            )
                        }

                        waitingForNetwork = false
                        val nowMs = System.currentTimeMillis()
                        masqueFallbackSinceMs = if (chosenPlan.profile.isMasque) nowMs else 0L
                        lastMasqueBgCheckMs = if (chosenPlan.profile.isMasque) nowMs else 0L

                        val statusJson = runCatching { JSONObject(Prywarpcore.getWarpStatusJson()) }.getOrNull()
                        val activeNodeFromCore = statusJson?.optString("node", "")
                            ?.removePrefix("WARP-H3-")
                            ?.removePrefix("WARP-H2-")
                            ?.removePrefix("WARP-")
                            .orEmpty()
                        val activeNode = connectedTrace.node.ifBlank { activeNodeFromCore }
                        val finalLatency = connectedTrace.latencyMs
                        val finalSpeed = connectedTrace.speedMbps

                        val gradeTag = if (connectedTrace.grade >= 2) "OK · BBR" else "резерв"
                        val spdLog = finalSpeed?.let { String.format(Locale.US, " · %.1f Мбит/с", it) }.orEmpty()
                        val aiLog = if (aiDnsName.isNotBlank()) " · AI DNS: $aiDnsName" else ""
                        repo.appendLog(
                            "WARP активен [$gradeTag]: ${connectedTrace.colo.ifBlank { "CF" }} · ${chosenPlan.profile.key} · ${finalLatency} мс$spdLog$aiLog"
                        )

                        repo.updateRuntime {
                            it.copy(
                                status = TunnelStatus.CONNECTED,
                                statusDetail = "",
                                activeProfile = chosenPlan.profile.key,
                                activeEndpoint = activeNode,
                                latencyMs = finalLatency,
                                speedMbps = finalSpeed,
                                warpColo = connectedTrace.colo,
                                warpIp = connectedTrace.ip,
                                activeAiDnsName = aiDnsName,
                                activeAiDnsUrl = aiDnsUrl,
                                reconnecting = false,
                                errorMessage = "",
                            )
                        }
                        updateQuickTile()

                        val notifText = buildStatusSubtitle(
                            colo = connectedTrace.colo,
                            profile = chosenPlan.profile.key,
                            latencyMs = finalLatency,
                            speedMbps = finalSpeed,
                            routeAll = settings.routeAllSites,
                            aiDnsName = aiDnsName,
                            dnsOnly = false,
                        )
                        startForegroundCompat(buildNotification(notifText, true))

                        startHealthMonitor(mySession, chosenPlan.profile)
                    } catch (ce: CancellationException) {
                        throw ce
                    } catch (t: Throwable) {
                        if (stopRequested || sessionSeq.get() != mySession) return@withLock
                        val msg = t.message ?: "Ошибка запуска туннеля"
                        repo.appendLog("Ошибка: $msg")
                        if (msg.contains("разрешение VPN", ignoreCase = true)) {
                            stopTunnelInternal()
                            repo.updateRuntime {
                                it.copy(status = TunnelStatus.ERROR, statusDetail = "", reconnecting = false, errorMessage = msg)
                            }
                            updateQuickTile()
                            stopForeground(STOP_FOREGROUND_REMOVE)
                            stopSelfResult(lastStartId.get())
                        } else {
                            scheduleImmortalRetry(mySession, retryCount + 1)
                        }
                    }
                }
            } finally {
                if (sessionSeq.get() == mySession) {
                    transitioning.set(false)
                }
            }
        }
    }

    private fun checkAndAutoSwitchAiDnsIfNeeded(mySession: Long): Boolean {
        val settings = repo.settings.value
        if (settings.aiDnsProvider != AiDnsProvider.AUTO) return false
        val curUrl = repo.runtime.value.activeAiDnsUrl
        val curName = repo.runtime.value.activeAiDnsName.ifBlank { "AI DNS" }

        val raw = runCatching { Prywarpcore.probeAiDnsJson(settings.aiDnsCustomUrl, 6_500L) }.getOrNull()
        if (raw.isNullOrBlank() || stopRequested || sessionSeq.get() != mySession) return false

        val parsed = parseAiDnsProbeResults(raw)
        if (parsed.isEmpty()) return false
        repo.setAiDnsProbeResults(parsed)

        val curItem = parsed.firstOrNull { it.url.equals(curUrl, ignoreCase = true) }
        val best = parsed.firstOrNull { it.okCount > 0 && it.url.isNotBlank() } ?: return false
        val curDead = curItem == null || curItem.okCount == 0
        val muchBetter = curItem != null && curItem.okCount < 2 && best.okCount >= 2

        if ((curDead || muchBetter) && !best.url.equals(curUrl, ignoreCase = true)) {
            val bestName = AiDnsProvider.fromKey(best.id).takeIf { it != AiDnsProvider.OFF }?.title
                ?: best.name.ifBlank { "SmartDNS" }
            repo.appendLog("AI DNS ($curName) просел — автопереключение на $bestName (${best.latencyMs} мс)")
            repo.saveCachedAutoAiDns(bestName, best.url)
            launchStartTunnel(rotateProfile = false, silentBackground = true)
            return true
        }
        return false
    }

    private fun startAiDnsOnlyMonitor(mySession: Long) {
        monitorJob?.cancel()
        monitorJob = scope.launch {
            while (isActive && !stopRequested && sessionSeq.get() == mySession && Prywarpcore.isRunning()) {
                delay(AI_DNS_HEALTH_INTERVAL_MS)
                if (stopRequested || sessionSeq.get() != mySession || !Prywarpcore.isRunning()) return@launch
                if (!isScreenInteractive()) continue
                if (checkAndAutoSwitchAiDnsIfNeeded(mySession)) return@launch
            }
        }
    }

    private fun startHealthMonitor(mySession: Long, activeProfile: AwgProfile) {
        monitorJob?.cancel()
        monitorJob = scope.launch {
            var failStreak = 0
            var degradedStreak = 0
            var lastSleepCheckMs = System.currentTimeMillis()
            var lastAiDnsCheckMs = System.currentTimeMillis()

            while (isActive && !stopRequested && sessionSeq.get() == mySession && Prywarpcore.isRunning()) {
                val interactive = isScreenInteractive()
                if (!interactive) {
                    delay(60_000L)
                    if (stopRequested || sessionSeq.get() != mySession || !Prywarpcore.isRunning()) return@launch
                    val now = System.currentTimeMillis()
                    if (isScreenInteractive() || (now - lastSleepCheckMs) < SLEEP_LIGHT_CHECK_MS) {
                        continue
                    }
                    lastSleepCheckMs = now
                } else {
                    delay(if (failStreak == 0) ACTIVE_HEALTH_INTERVAL_MS else 4_000L)
                    if (stopRequested || sessionSeq.get() != mySession || !Prywarpcore.isRunning()) return@launch
                    if (!isScreenInteractive()) continue
                }

                // SILENT NON-DISRUPTIVE AWG recovery while on MASQUE H3/H2:
                // Every 15 min while awake, probe AWG in the background WITHOUT touching live MASQUE TUN!
                // Only switch back to AWG if AWG actually scores Grade A.
                val nowMs = System.currentTimeMillis()
                // Periodic silent AI DNS auto-failover (every 10 min while awake when AI DNS = AUTO)
                if (isScreenInteractive() &&
                    repo.settings.value.aiDnsProvider == AiDnsProvider.AUTO &&
                    (nowMs - lastAiDnsCheckMs) >= AI_DNS_HEALTH_INTERVAL_MS
                ) {
                    lastAiDnsCheckMs = nowMs
                    if (checkAndAutoSwitchAiDnsIfNeeded(mySession)) return@launch
                }

                if (isScreenInteractive() &&
                    activeProfile.isMasque &&
                    repo.settings.value.awgProfile == AwgProfile.AUTO &&
                    masqueFallbackSinceMs > 0L &&
                    (nowMs - lastMasqueBgCheckMs) >= MASQUE_BG_RECOVERY_INTERVAL_MS
                ) {
                    lastMasqueBgCheckMs = nowMs
                    val wgAccount = repo.loadWarpAccount()
                    if (wgAccount != null) {
                        val bgTrace = runCatching {
                            val candYaml = MihomoConfigBuilder.buildCandidateProbeYaml(
                                account = wgAccount,
                                masqueAccount = null,
                                profile = AwgProfile.TURBO,
                                endpointOffset = endpointOffset.get(),
                                quarantinedEndpoints = emptySet(),
                            )
                            probeCandidateYaml(candYaml, timeoutMs = 5_000L, speedBytes = SPEED_SAMPLE_LIGHT_BYTES)
                        }.getOrNull()
                        if (stopRequested || sessionSeq.get() != mySession) return@launch
                        if (bgTrace != null && bgTrace.grade >= 2) {
                            repo.appendLog("Быстрый AWG снова доступен (${bgTrace.colo}, ${bgTrace.latencyMs} мс) — плавно возвращаемся!")
                            quarantinedEndpoints.clear()
                            profileIndex.set(0)
                            launchStartTunnel(rotateProfile = false, silentBackground = true)
                            return@launch
                        }
                    }
                }

                val trace = probeWarpQuality(timeoutMs = 5_000L, speedBytes = 0)
                if (stopRequested || sessionSeq.get() != mySession) return@launch
                val statusJson = runCatching { JSONObject(Prywarpcore.getWarpStatusJson()) }.getOrNull()
                val node = statusJson?.optString("node", "")
                    ?.removePrefix("WARP-H3-")
                    ?.removePrefix("WARP-H2-")
                    ?.removePrefix("WARP-")
                    .orEmpty()

                if (trace != null && trace.transportOk) {
                    failStreak = 0
                    val isDegraded = trace.grade < 2 || trace.latencyMs > 2_500
                    if (isDegraded) degradedStreak++ else degradedStreak = 0

                    publishHealthyTrace(trace.copy(node = node.ifBlank { trace.node }), activeProfile.key)

                    // Only rotate on media degradation after 3 consecutive checks AND only if a strictly better Grade A exists!
                    if (degradedStreak >= 3 &&
                        repo.settings.value.awgProfile == AwgProfile.AUTO &&
                        !activeProfile.isMasque
                    ) {
                        degradedStreak = 0
                        val wgAccount = repo.loadWarpAccount()
                        val nextOffset = endpointOffset.get() + 1
                        val nextTrace = if (wgAccount != null) {
                            runCatching {
                                val candYaml = MihomoConfigBuilder.buildCandidateProbeYaml(
                                    account = wgAccount,
                                    masqueAccount = null,
                                    profile = AwgProfile.TURBO,
                                    endpointOffset = nextOffset,
                                    quarantinedEndpoints = pruneAndGetQuarantine(),
                                )
                                probeCandidateYaml(candYaml, timeoutMs = 5_000L, speedBytes = SPEED_SAMPLE_LIGHT_BYTES)
                            }.getOrNull()
                        } else null
                        if (stopRequested || sessionSeq.get() != mySession) return@launch
                        if (nextTrace != null && nextTrace.grade >= 2) {
                            repo.appendLog("Найден более быстрый узел (${nextTrace.colo}, ${nextTrace.latencyMs} мс) — переключаемся...")
                            quarantineEndpoint(node.ifBlank { trace.node }, "просадка качества")
                            endpointOffset.set(nextOffset)
                            launchStartTunnel(rotateProfile = true, silentBackground = true)
                            return@launch
                        }
                    }
                } else {
                    failStreak++
                    if (failStreak == 1) {
                        // Gentle flush on first miss; fast re-check in 4s
                        runCatching { Prywarpcore.onNetworkChanged() }
                    } else if (failStreak >= 2) {
                        repo.appendLog("Узел WARP перестал отвечать — быстрый автоподбор рабочего узла...")
                        quarantineEndpoint(node, "обрыв связи")
                        if (repo.settings.value.awgProfile == AwgProfile.AUTO) {
                            profileIndex.incrementAndGet()
                        }
                        endpointOffset.addAndGet(1)
                        launchStartTunnel(rotateProfile = true, silentBackground = true)
                        return@launch
                    }
                }
            }
        }
    }

    private fun establishTun(
        mtu: Int,
        ipv6Enabled: Boolean,
        appModes: Map<String, AppRouteMode>,
    ): ParcelFileDescriptor? {
        val builder = Builder()
            .setSession("PryWarp")
            .setMtu(mtu.coerceIn(1280, 9000))
            .addAddress("198.18.0.1", 30)
            .addRoute("0.0.0.0", 0)
            .addDnsServer("198.18.0.2")

        if (ipv6Enabled) {
            try {
                builder.addAddress("fdfe:dcba:9876::1", 126)
                builder.addRoute("::", 0)
                builder.addDnsServer("fdfe:dcba:9876::2")
            } catch (_: Throwable) {
            }
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }

        runCatching { builder.addDisallowedApplication(packageName) }

        for ((pkg, mode) in appModes) {
            if (mode == AppRouteMode.BYPASS_VPN) {
                runCatching { builder.addDisallowedApplication(pkg) }
            }
        }

        return builder.establish()
    }

    private fun createPlatformBridge(): PlatformBridge = object : PlatformBridge {
        override fun protect(fd: Long): Boolean = this@PryWarpVpnService.protect(fd.toInt())

        override fun findPackageName(
            protocol: Long,
            srcIP: String?,
            srcPort: Long,
            dstIP: String?,
            dstPort: Long,
        ): String {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return ""
            if (srcIP.isNullOrBlank() || dstIP.isNullOrBlank()) return ""
            return try {
                val local = InetSocketAddress(InetAddress.getByName(srcIP), srcPort.toInt())
                val remote = InetSocketAddress(InetAddress.getByName(dstIP), dstPort.toInt())
                val uid = connectivityManager.getConnectionOwnerUid(protocol.toInt(), local, remote)
                if (uid <= 0) return ""
                synchronized(uidPackageCache) {
                    uidPackageCache[uid]?.let { return it }
                }
                val pkgs = packageManager.getPackagesForUid(uid)
                val appModes = repo.settings.value.appModes
                val pkg = pkgs?.firstOrNull { appModes[it] == AppRouteMode.FORCE_WARP }
                    ?: pkgs?.firstOrNull().orEmpty()
                if (pkg.isNotEmpty()) {
                    synchronized(uidPackageCache) {
                        if (uidPackageCache.size > 128) {
                            val firstKey = uidPackageCache.keys.firstOrNull()
                            if (firstKey != null) uidPackageCache.remove(firstKey)
                        }
                        uidPackageCache[uid] = pkg
                    }
                }
                pkg
            } catch (_: Throwable) {
                ""
            }
        }

        override fun onLog(level: String?, message: String?) {
            val lvl = level.orEmpty()
            val msg = message.orEmpty()
            if (msg.isBlank()) return
            if (msg.contains("dial DIRECT", ignoreCase = true) ||
                msg.contains("couldn't find ip", ignoreCase = true)
            ) {
                return
            }
            if (lvl == "error") {
                repo.appendLog("[$lvl] $msg")
            }
        }
    }

    private data class TraceResult(
        val colo: String,
        val ip: String,
        val warp: String,
        val latencyMs: Int,
        val speedMbps: Double?,
        val node: String,
        val grade: Int,
        val transportOk: Boolean,
        val ytOk: Boolean,
        val ytMediaOk: Boolean,
        val tgOk: Boolean,
    )

    private fun parseTraceJson(raw: String, speedBytes: Int): TraceResult? {
        return try {
            val j = JSONObject(raw)
            val transportOk = j.optBoolean("transportOk", j.optBoolean("ok", false))
            val grade = j.optInt("grade", if (transportOk) 1 else 0)
            val node = j.optString("node", "")
                .removePrefix("WARP-H3-")
                .removePrefix("WARP-H2-")
                .removePrefix("WARP-")
            if (!transportOk && grade <= 0) {
                return TraceResult(
                    colo = "",
                    ip = "",
                    warp = "",
                    latencyMs = j.optInt("latency", 0),
                    speedMbps = null,
                    node = node,
                    grade = 0,
                    transportOk = false,
                    ytOk = false,
                    ytMediaOk = false,
                    tgOk = false,
                )
            }
            val rawSpeed = j.optDouble("speedMbps", 0.0)
            TraceResult(
                colo = j.optString("colo", ""),
                ip = j.optString("ip", ""),
                warp = j.optString("warp", ""),
                latencyMs = j.optInt("latency", 0).coerceAtLeast(1),
                speedMbps = if (speedBytes > 0 && rawSpeed > 0.0) rawSpeed else null,
                node = node,
                grade = grade,
                transportOk = transportOk,
                ytOk = j.optBoolean("ytOk", false),
                ytMediaOk = j.optBoolean("ytMediaOk", false),
                tgOk = j.optBoolean("tgOk", false),
            )
        } catch (_: Throwable) {
            null
        }
    }

    private fun probeWarpQuality(timeoutMs: Long = 5_000L, speedBytes: Int = 0): TraceResult? {
        val raw = runCatching { Prywarpcore.probeWarpQualityJson(timeoutMs, speedBytes.toLong()) }.getOrNull()
            ?: return null
        return parseTraceJson(raw, speedBytes)
    }

    private fun probeCandidateYaml(candidateYaml: String, timeoutMs: Long = 5_500L, speedBytes: Int = 0): TraceResult? {
        val raw = runCatching {
            Prywarpcore.probeProxyYamlJson(candidateYaml, timeoutMs, speedBytes.toLong())
        }.getOrNull() ?: return null
        return parseTraceJson(raw, speedBytes)
    }

    private fun stopTunnel(
        userRequested: Boolean,
        stopStartId: Int = -1,
        callStopSelf: Boolean = true,
    ) {
        val stopSession = sessionSeq.incrementAndGet()
        stopRequested = true
        waitingForNetwork = false
        activeDnsOnlySession = false
        transitioning.set(false)
        runCatching { Prywarpcore.cancelProbe() }
        cancelBackgroundJobs()

        if (userRequested) {
            repo.appendLog("Туннель остановлен")
        }
        repo.updateRuntime {
            it.copy(
                status = TunnelStatus.STOPPED,
                statusDetail = "",
                latencyMs = null,
                speedMbps = null,
                activeAiDnsName = "",
                activeAiDnsUrl = "",
                reconnecting = false,
                errorMessage = "",
            )
        }
        updateQuickTile()

        // Serialized teardown inside tunnelMutex so Stop never races with Start
        scope.launch {
            tunnelMutex.withLock {
                if (sessionSeq.get() != stopSession) return@withLock
                runCatching { stopTunnelInternal() }
                runCatching { stopForeground(STOP_FOREGROUND_REMOVE) }
                if (callStopSelf) {
                    if (stopStartId > 0) {
                        runCatching { stopSelfResult(stopStartId) }
                    } else {
                        runCatching { stopSelf() }
                    }
                }
            }
        }
    }

    private fun stopTunnelInternal() {
        runCatching { Prywarpcore.stop() }
        runCatching { currentPfd?.close() }
        currentPfd = null
    }

    private fun buildStatusSubtitle(
        colo: String,
        profile: String,
        latencyMs: Int?,
        speedMbps: Double?,
        routeAll: Boolean,
        aiDnsName: String,
        dnsOnly: Boolean,
    ): String {
        if (dnsOnly) {
            return "AI DNS: ${aiDnsName.ifBlank { "SmartDNS" }} · только DNS"
        }
        val modeLabel = if (routeAll) "Все сайты" else "Избранные"
        val profLabel = when (profile) {
            "masque_h3" -> "HTTP/3"
            "masque_h2" -> "HTTP/2"
            else -> "AWG $profile"
        }
        val parts = buildList {
            if (colo.isNotBlank()) add(colo)
            add(profLabel)
            if (latencyMs != null) add("$latencyMs мс")
            if (speedMbps != null && speedMbps >= 1.0) add("${speedMbps.toInt()} Мбит/с")
            if (aiDnsName.isNotBlank()) add("AI DNS")
            add(modeLabel)
        }
        return parts.joinToString(" · ")
    }

    private fun ensureNotificationChannel() {
        val nm = getSystemService(NotificationManager::class.java)
        val channel = NotificationChannel(
            CHANNEL_ID,
            "Туннель PryWarp",
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            description = "Статус активного локального туннеля и AI DNS PryWarp"
            setShowBadge(false)
        }
        nm.createNotificationChannel(channel)
    }

    private fun buildNotification(text: String, active: Boolean): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            1,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val stopIntent = PendingIntent.getService(
            this,
            2,
            Intent(this, PryWarpVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val toggleModeIntent = PendingIntent.getService(
            this,
            3,
            Intent(this, PryWarpVpnService::class.java).setAction(ACTION_TOGGLE_MODE),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val modeActionTitle = if (repo.settings.value.routeAllSites) "Только избранные" else "Ко всем сайтам"
        val title = when {
            active && activeDnsOnlySession -> "PryWarp AI DNS активен"
            active -> "PryWarp активен"
            else -> "PryWarp подключается"
        }

        val builder = NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_tile_glasses)
            .setColor(if (active) 0xFF3FB950.toInt() else 0xFF8B949E.toInt())
            .setContentTitle(title)
            .setContentText(text)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setSilent(true)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
            .setContentIntent(openIntent)
            .apply {
                if (!activeDnsOnlySession) {
                    addAction(0, modeActionTitle, toggleModeIntent)
                }
            }
            .addAction(0, "Выключить", stopIntent)

        val large = if (active) largeIconOn else largeIconOff
        if (large != null) {
            builder.setLargeIcon(large)
        }
        return builder.build()
    }

    private fun updateNotification(text: String, active: Boolean) {
        val nm = getSystemService(NotificationManager::class.java)
        nm.notify(NOTIF_ID, buildNotification(text, active))
    }

    private fun startForegroundCompat(notification: Notification) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIF_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIF_ID, notification)
        }
    }

    private fun updateQuickTile() {
        runCatching {
            TileService.requestListeningState(
                this,
                ComponentName(this, PryWarpTileService::class.java),
            )
        }
    }

    companion object {
        const val ACTION_START = "com.prywarp.android.ACTION_START"
        const val ACTION_STOP = "com.prywarp.android.ACTION_STOP"
        const val ACTION_RELOAD = "com.prywarp.android.ACTION_RELOAD"
        const val ACTION_ROTATE = "com.prywarp.android.ACTION_ROTATE"
        const val ACTION_TOGGLE_MODE = "com.prywarp.android.ACTION_TOGGLE_MODE"
        const val ACTION_WAKE_CHECK = "com.prywarp.android.ACTION_WAKE_CHECK"
        private const val CHANNEL_ID = "prywarp_vpn_channel"
        private const val NOTIF_ID = 7071
        private const val QUARANTINE_MS = 10L * 60L * 1000L
        private const val ACTIVE_HEALTH_INTERVAL_MS = 25_000L
        private const val SLEEP_LIGHT_CHECK_MS = 15L * 60L * 1000L
        private const val MASQUE_BG_RECOVERY_INTERVAL_MS = 15L * 60L * 1000L
        private const val AI_DNS_HEALTH_INTERVAL_MS = 10L * 60L * 1000L
        private const val SPEED_SAMPLE_START_BYTES = 524_288   // 512 KB on connect/rotate
        private const val SPEED_SAMPLE_LIGHT_BYTES = 262_144   // 256 KB on background probe

        private val transitioning = AtomicBoolean(false)

        fun isTransitioning(): Boolean = transitioning.get()

        fun parseAiDnsProbeResults(rawJson: String): List<AiDnsProbeItem> {
            return runCatching {
                val root = JSONObject(rawJson)
                val arr = root.optJSONArray("providers") ?: return emptyList()
                buildList {
                    for (i in 0 until arr.length()) {
                        val o = arr.optJSONObject(i) ?: continue
                        add(
                            AiDnsProbeItem(
                                id = o.optString("id", ""),
                                name = o.optString("name", ""),
                                url = o.optString("url", ""),
                                status = o.optString("status", "DEAD"),
                                okCount = o.optInt("okCount", 0),
                                total = o.optInt("total", 3),
                                latencyMs = o.optInt("latencyMs", 0),
                                detail = o.optString("detail", ""),
                                chatGptOk = o.optBoolean("chatGptOk", false),
                                geminiOk = o.optBoolean("geminiOk", false),
                                claudeOk = o.optBoolean("claudeOk", false),
                            )
                        )
                    }
                }
            }.getOrDefault(emptyList())
        }

        fun sendAction(context: Context, action: String) {
            val intent = Intent(context, PryWarpVpnService::class.java).setAction(action)
            if (action == ACTION_STOP) {
                runCatching { context.startService(intent) }
            } else {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    context.startForegroundService(intent)
                } else {
                    context.startService(intent)
                }
            }
        }
    }
}
