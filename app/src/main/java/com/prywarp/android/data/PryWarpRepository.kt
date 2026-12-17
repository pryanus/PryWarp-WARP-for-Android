package com.prywarp.android.data

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import com.prywarp.android.BuildConfig
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

class PryWarpRepository(private val context: Context) {

    private val prefs = context.getSharedPreferences("prywarp_prefs_v1", Context.MODE_PRIVATE)
    val domainDb = DomainDatabase(context)

    private val _settings = MutableStateFlow(loadSettings())
    val settings: StateFlow<PryWarpSettings> = _settings.asStateFlow()

    private val _runtime = MutableStateFlow(TunnelRuntimeState())
    val runtime: StateFlow<TunnelRuntimeState> = _runtime.asStateFlow()

    private val _installedApps = MutableStateFlow<List<InstalledAppInfo>>(emptyList())
    val installedApps: StateFlow<List<InstalledAppInfo>> = _installedApps.asStateFlow()

    private val _updateState = MutableStateFlow(UpdateCheckState())
    val updateState: StateFlow<UpdateCheckState> = _updateState.asStateFlow()

    private val _aiDnsProbeResults = MutableStateFlow<List<AiDnsProbeItem>>(emptyList())
    val aiDnsProbeResults: StateFlow<List<AiDnsProbeItem>> = _aiDnsProbeResults.asStateFlow()

    fun setAiDnsProbeResults(items: List<AiDnsProbeItem>) {
        _aiDnsProbeResults.value = items
    }

    fun loadCachedAutoAiDns(): Pair<String, String> {
        val name = prefs.getString(KEY_AUTO_AI_DNS_NAME, "") ?: ""
        val url = prefs.getString(KEY_AUTO_AI_DNS_URL, "") ?: ""
        return name to url
    }

    fun saveCachedAutoAiDns(name: String, url: String) {
        prefs.edit()
            .putString(KEY_AUTO_AI_DNS_NAME, name)
            .putString(KEY_AUTO_AI_DNS_URL, url)
            .apply()
    }

    fun setUpdateState(state: UpdateCheckState) {
        _updateState.value = state
    }

    fun shouldAutoCheckUpdates(): Boolean {
        if (!_settings.value.autoUpdateCheck) return false
        val lastMs = prefs.getLong(KEY_LAST_UPDATE_CHECK_MS, 0L)
        return (System.currentTimeMillis() - lastMs) > 12L * 3600L * 1000L
    }

    fun markUpdateCheckedNow() {
        prefs.edit().putLong(KEY_LAST_UPDATE_CHECK_MS, System.currentTimeMillis()).apply()
    }

    fun isWantConnected(): Boolean = prefs.getBoolean(KEY_WANT_CONNECTED, false)

    fun setWantConnected(want: Boolean) {
        prefs.edit().putBoolean(KEY_WANT_CONNECTED, want).apply()
    }

    fun updateRuntime(transform: (TunnelRuntimeState) -> TunnelRuntimeState) {
        _runtime.update(transform)
    }

    fun appendLog(line: String) {
        val ts = SimpleDateFormat("HH:mm:ss", Locale.US).format(Date())
        val formatted = "[$ts] $line"
        updateRuntime { cur ->
            val next = (cur.logs + formatted).takeLast(80)
            cur.copy(logs = next)
        }
    }

    fun loadWarpAccount(): WarpAccount? {
        val raw = prefs.getString(KEY_WARP_ACCOUNT, null) ?: return null
        return try {
            val j = JSONObject(raw)
            val priv = j.optString("privateKey", "")
            val peer = j.optString("peerPublicKey", "")
            val ip4 = j.optString("ip4", "")
            if (priv.isBlank() || peer.isBlank() || ip4.isBlank()) return null
            val resArr = j.optJSONArray("reserved")
            val reserved = if (resArr != null && resArr.length() >= 3) {
                listOf(resArr.optInt(0), resArr.optInt(1), resArr.optInt(2))
            } else {
                listOf(0, 0, 0)
            }
            WarpAccount(
                deviceId = j.optString("deviceId", ""),
                privateKey = priv,
                publicKey = j.optString("publicKey", ""),
                peerPublicKey = peer,
                ip4 = ip4,
                ip6 = j.optString("ip6", ""),
                reserved = reserved,
                createdAt = j.optString("createdAt", ""),
            )
        } catch (_: Throwable) {
            null
        }
    }

    fun saveWarpAccount(account: WarpAccount) {
        val j = JSONObject().apply {
            put("deviceId", account.deviceId)
            put("privateKey", account.privateKey)
            put("publicKey", account.publicKey)
            put("peerPublicKey", account.peerPublicKey)
            put("ip4", account.ip4)
            put("ip6", account.ip6)
            put("reserved", JSONArray(account.reserved))
            put("createdAt", account.createdAt)
        }
        prefs.edit().putString(KEY_WARP_ACCOUNT, j.toString()).apply()
    }

    fun clearWarpAccount() {
        prefs.edit()
            .remove(KEY_WARP_ACCOUNT)
            .remove(KEY_MASQUE_ACCOUNT)
            .apply()
    }

    fun loadMasqueAccount(): MasqueAccount? {
        val raw = prefs.getString(KEY_MASQUE_ACCOUNT, null) ?: return null
        return try {
            val j = JSONObject(raw)
            val priv = j.optString("privateKey", "")
            val peer = j.optString("peerPublicKey", "")
            val ip4 = j.optString("ip4", "")
            if (priv.isBlank() || peer.isBlank() || ip4.isBlank()) return null
            MasqueAccount(
                privateKey = priv,
                peerPublicKey = peer,
                ip4 = ip4,
                ip6 = j.optString("ip6", ""),
                createdAt = j.optString("createdAt", ""),
            )
        } catch (_: Throwable) {
            null
        }
    }

    fun saveMasqueAccount(account: MasqueAccount) {
        val j = JSONObject().apply {
            put("privateKey", account.privateKey)
            put("peerPublicKey", account.peerPublicKey)
            put("ip4", account.ip4)
            put("ip6", account.ip6)
            put("createdAt", account.createdAt)
        }
        prefs.edit().putString(KEY_MASQUE_ACCOUNT, j.toString()).apply()
    }

    fun updateSettings(transform: (PryWarpSettings) -> PryWarpSettings): PryWarpSettings {
        var updated: PryWarpSettings = _settings.value
        _settings.update { cur ->
            transform(cur).also { updated = it }
        }
        persistSettings(updated)
        refreshAppModesInList(updated)
        return updated
    }

    fun toggleAiDnsService(serviceId: String) {
        updateSettings { s ->
            val next = s.aiDnsEnabledServices.toMutableSet()
            if (serviceId in next) next.remove(serviceId) else next.add(serviceId)
            s.copy(aiDnsEnabledServices = next)
        }
    }

    fun addCustomDomain(rawInput: String): Result<RuleItem> {
        val clean = DomainDatabase.normalizeHostname(rawInput)
            ?: return Result.failure(IllegalArgumentException("Введи корректный домен, например twitch.tv"))
        val extractedRoot = DomainDatabase.extractRootDomain(clean) ?: clean
        // Keep exact subdomain for giant shared roots (e.g. gemini.google.com -> never collapse to google.com)
        val targetDomain = if (clean != extractedRoot && domainDb.isGiantSharedRoot(extractedRoot)) {
            clean
        } else {
            extractedRoot
        }

        val cur = _settings.value
        if (cur.customRules.any { it.domain.equals(targetDomain, ignoreCase = true) }) {
            return Result.failure(IllegalArgumentException("Домен $targetDomain уже есть в списке"))
        }

        val related = domainDb.expandRelatedDomains(targetDomain)
        val item = RuleItem(
            domain = targetDomain,
            enabled = true,
            includeSubdomains = true,
            relatedDomains = related,
        )
        updateSettings { s ->
            s.copy(customRules = listOf(item) + s.customRules)
        }
        return Result.success(item)
    }

    fun toggleCustomDomain(domain: String) {
        updateSettings { s ->
            s.copy(
                customRules = s.customRules.map { item ->
                    if (item.domain == domain) item.copy(enabled = !item.enabled) else item
                }
            )
        }
    }

    fun removeCustomDomain(domain: String) {
        updateSettings { s ->
            s.copy(customRules = s.customRules.filterNot { it.domain == domain })
        }
    }

    fun setAppMode(packageName: String, mode: AppRouteMode) {
        updateSettings { s ->
            val next = s.appModes.toMutableMap()
            if (mode == AppRouteMode.BY_RULES) {
                next.remove(packageName)
            } else {
                next[packageName] = mode
            }
            s.copy(appModes = next)
        }
    }

    suspend fun loadInstalledApps() = withContext(Dispatchers.IO) {
        val pm = context.packageManager
        val selfPkg = context.packageName
        val launcherIntent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        val resolved = pm.queryIntentActivities(launcherIntent, PackageManager.MATCH_ALL)
        val curSettings = _settings.value

        val seen = LinkedHashSet<String>()
        val items = mutableListOf<InstalledAppInfo>()
        for (ri in resolved) {
            val pkg = ri.activityInfo?.packageName ?: continue
            if (pkg == selfPkg || !seen.add(pkg)) continue
            val label = try {
                ri.loadLabel(pm)?.toString()?.trim().takeIf { !it.isNullOrBlank() } ?: pkg
            } catch (_: Throwable) {
                pkg
            }
            val isBuiltIn = pkg in DomainDatabase.DISCORD_PACKAGES ||
                pkg in DomainDatabase.SPOTIFY_PACKAGES ||
                pkg in DomainDatabase.TELEGRAM_PACKAGES ||
                pkg in DomainDatabase.YOUTUBE_PACKAGES
            items.add(
                InstalledAppInfo(
                    packageName = pkg,
                    label = label,
                    routeMode = curSettings.appModes[pkg] ?: AppRouteMode.BY_RULES,
                    isBuiltInPresetApp = isBuiltIn,
                )
            )
        }

        items.sortWith(
            compareBy<InstalledAppInfo>(
                {
                    when (it.routeMode) {
                        AppRouteMode.FORCE_WARP -> 0
                        AppRouteMode.BYPASS_VPN -> 1
                        AppRouteMode.BY_RULES -> if (it.isBuiltInPresetApp) 2 else 3
                    }
                },
                { it.label.lowercase(Locale.getDefault()) }
            )
        )
        _installedApps.value = items
    }

    private fun refreshAppModesInList(s: PryWarpSettings) {
        val current = _installedApps.value
        if (current.isEmpty()) return
        _installedApps.value = current.map { app ->
            app.copy(routeMode = s.appModes[app.packageName] ?: AppRouteMode.BY_RULES)
        }
    }

    fun exportRulesJson(): String {
        val s = _settings.value
        val root = JSONObject().apply {
            put("app", "PryWarp")
            put("version", BuildConfig.VERSION_NAME)
            put("discordEnabled", s.discordEnabled)
            put("youtubeEnabled", s.youtubeEnabled)
            put("spotifyEnabled", s.spotifyEnabled)
            put("telegramEnabled", s.telegramEnabled)
            put("routeAllSites", s.routeAllSites)
            val rulesArr = JSONArray()
            for (r in s.customRules) {
                rulesArr.put(
                    JSONObject().apply {
                        put("domain", r.domain)
                        put("enabled", r.enabled)
                        put("includeSubdomains", r.includeSubdomains)
                        put("relatedDomains", JSONArray(r.relatedDomains))
                    }
                )
            }
            put("customRules", rulesArr)

            val appsObj = JSONObject()
            for ((pkg, mode) in s.appModes) {
                appsObj.put(pkg, mode.key)
            }
            put("appModes", appsObj)
        }
        return root.toString(2)
    }

    fun importRulesJson(jsonText: String): Result<Int> {
        return try {
            val j = JSONObject(jsonText)
            val parsedCustom = mutableListOf<RuleItem>()
            val seen = HashSet<String>()
            val rulesArr = j.optJSONArray("customRules")
            if (rulesArr != null) {
                for (i in 0 until rulesArr.length()) {
                    val obj = rulesArr.optJSONObject(i) ?: continue
                    val rawDom = DomainDatabase.normalizeHostname(obj.optString("domain", "")) ?: continue
                    val extracted = DomainDatabase.extractRootDomain(rawDom) ?: rawDom
                    val dom = if (rawDom != extracted && domainDb.isGiantSharedRoot(extracted)) rawDom else extracted
                    if (!seen.add(dom)) continue
                    val rels = mutableListOf<String>()
                    obj.optJSONArray("relatedDomains")?.let { ra ->
                        for (k in 0 until ra.length()) {
                            val v = ra.optString(k).trim()
                            if (v.isNotEmpty()) rels.add(v)
                        }
                    }
                    val finalRels = if (rels.isNotEmpty()) rels else domainDb.expandRelatedDomains(dom)
                    parsedCustom.add(
                        RuleItem(
                            domain = dom,
                            enabled = obj.optBoolean("enabled", true),
                            includeSubdomains = obj.optBoolean("includeSubdomains", true),
                            relatedDomains = finalRels,
                        )
                    )
                }
            }

            val parsedApps = mutableMapOf<String, AppRouteMode>()
            j.optJSONObject("appModes")?.let { appsObj ->
                val keys = appsObj.keys()
                while (keys.hasNext()) {
                    val pkg = keys.next()
                    val mode = AppRouteMode.fromKey(appsObj.optString(pkg))
                    if (mode != AppRouteMode.BY_RULES) parsedApps[pkg] = mode
                }
            }

            updateSettings { cur ->
                cur.copy(
                    discordEnabled = if (j.has("discordEnabled")) j.optBoolean("discordEnabled", cur.discordEnabled) else cur.discordEnabled,
                    youtubeEnabled = if (j.has("youtubeEnabled")) j.optBoolean("youtubeEnabled", cur.youtubeEnabled) else cur.youtubeEnabled,
                    spotifyEnabled = if (j.has("spotifyEnabled")) j.optBoolean("spotifyEnabled", cur.spotifyEnabled) else cur.spotifyEnabled,
                    telegramEnabled = if (j.has("telegramEnabled")) j.optBoolean("telegramEnabled", cur.telegramEnabled) else cur.telegramEnabled,
                    routeAllSites = if (j.has("routeAllSites")) j.optBoolean("routeAllSites", cur.routeAllSites) else cur.routeAllSites,
                    customRules = parsedCustom,
                    appModes = if (j.has("appModes")) parsedApps else cur.appModes,
                )
            }
            Result.success(parsedCustom.size)
        } catch (t: Throwable) {
            Result.failure(t)
        }
    }

    private fun loadSettings(): PryWarpSettings {
        val raw = prefs.getString(KEY_SETTINGS, null) ?: return PryWarpSettings()
        return try {
            val j = JSONObject(raw)
            val rules = mutableListOf<RuleItem>()
            j.optJSONArray("customRules")?.let { arr ->
                for (i in 0 until arr.length()) {
                    val o = arr.optJSONObject(i) ?: continue
                    val dom = o.optString("domain", "")
                    if (dom.isBlank()) continue
                    val rel = mutableListOf<String>()
                    o.optJSONArray("relatedDomains")?.let { ra ->
                        for (k in 0 until ra.length()) rel.add(ra.optString(k))
                    }
                    rules.add(
                        RuleItem(
                            domain = dom,
                            enabled = o.optBoolean("enabled", true),
                            includeSubdomains = o.optBoolean("includeSubdomains", true),
                            relatedDomains = rel,
                        )
                    )
                }
            }
            val apps = mutableMapOf<String, AppRouteMode>()
            j.optJSONObject("appModes")?.let { ao ->
                val keys = ao.keys()
                while (keys.hasNext()) {
                    val pkg = keys.next()
                    val mode = AppRouteMode.fromKey(ao.optString(pkg))
                    if (mode != AppRouteMode.BY_RULES) apps[pkg] = mode
                }
            }
            val legacyDiscord = j.optBoolean("discordEnabled", false)
            val legacyYoutube = j.optBoolean("youtubeEnabled", false)
            val legacySpotify = j.optBoolean("spotifyEnabled", false)
            val legacyTelegram = j.optBoolean("telegramEnabled", false)

            // Seamlessly migrate any legacy preset toggles into unified customRules without losing user choices
            val existingSet = rules.map { it.domain.lowercase(Locale.US) }.toMutableSet()
            fun migrateLegacy(enabled: Boolean, domain: String) {
                if (enabled && existingSet.add(domain)) {
                    rules.add(
                        RuleItem(
                            domain = domain,
                            enabled = true,
                            includeSubdomains = true,
                            relatedDomains = domainDb.expandRelatedDomains(domain),
                        )
                    )
                }
            }
            migrateLegacy(legacySpotify, "spotify.com")
            migrateLegacy(legacyTelegram, "telegram.org")
            migrateLegacy(legacyYoutube, "youtube.com")
            migrateLegacy(legacyDiscord, "discord.com")

            val aiSvcs = mutableSetOf<String>()
            val aiArr = j.optJSONArray("aiDnsEnabledServices")
            if (aiArr != null) {
                for (i in 0 until aiArr.length()) {
                    val v = aiArr.optString(i).trim()
                    if (v.isNotEmpty()) aiSvcs.add(v)
                }
            } else {
                aiSvcs.addAll(AiDnsCatalog.DEFAULT_ENABLED_IDS)
            }

            PryWarpSettings(
                discordEnabled = false,
                youtubeEnabled = false,
                spotifyEnabled = false,
                telegramEnabled = false,
                routeAllSites = j.optBoolean("routeAllSites", false),
                customRules = rules,
                appModes = apps,
                awgProfile = AwgProfile.fromKey(j.optString("awgProfile", "auto")),
                mtu = j.optInt("mtu", 1280).coerceIn(1280, 1420),
                ipv6Enabled = j.optBoolean("ipv6Enabled", false),
                githubUrl = j.optString("githubUrl", UpdateChecker.DEFAULT_GITHUB_URL).ifBlank { UpdateChecker.DEFAULT_GITHUB_URL },
                autoUpdateCheck = j.optBoolean("autoUpdateCheck", true),
                aiDnsProvider = AiDnsProvider.fromKey(j.optString("aiDnsProvider", "off")),
                aiDnsOnlyMode = j.optBoolean("aiDnsOnlyMode", false),
                aiDnsCustomUrl = j.optString("aiDnsCustomUrl", ""),
                aiDnsEnabledServices = aiSvcs,
            )
        } catch (_: Throwable) {
            PryWarpSettings()
        }
    }

    private fun persistSettings(s: PryWarpSettings) {
        val j = JSONObject().apply {
            put("discordEnabled", s.discordEnabled)
            put("youtubeEnabled", s.youtubeEnabled)
            put("spotifyEnabled", s.spotifyEnabled)
            put("telegramEnabled", s.telegramEnabled)
            put("routeAllSites", s.routeAllSites)
            put("awgProfile", s.awgProfile.key)
            put("mtu", s.mtu)
            put("ipv6Enabled", s.ipv6Enabled)
            put("githubUrl", s.githubUrl)
            put("autoUpdateCheck", s.autoUpdateCheck)
            put("aiDnsProvider", s.aiDnsProvider.key)
            put("aiDnsOnlyMode", s.aiDnsOnlyMode)
            put("aiDnsCustomUrl", s.aiDnsCustomUrl)
            put("aiDnsEnabledServices", JSONArray(s.aiDnsEnabledServices.toList()))

            val rulesArr = JSONArray()
            for (r in s.customRules) {
                rulesArr.put(
                    JSONObject().apply {
                        put("domain", r.domain)
                        put("enabled", r.enabled)
                        put("includeSubdomains", r.includeSubdomains)
                        put("relatedDomains", JSONArray(r.relatedDomains))
                    }
                )
            }
            put("customRules", rulesArr)

            val appsObj = JSONObject()
            for ((pkg, mode) in s.appModes) {
                appsObj.put(pkg, mode.key)
            }
            put("appModes", appsObj)
        }
        prefs.edit().putString(KEY_SETTINGS, j.toString()).apply()
    }

    fun isBatteryBannerSnoozed(): Boolean {
        val until = prefs.getLong(KEY_BATTERY_SNOOZE_UNTIL_MS, 0L)
        return until > System.currentTimeMillis()
    }

    fun snoozeBatteryBanner(days: Int = 7) {
        val until = System.currentTimeMillis() + days.coerceAtLeast(1) * 86_400_000L
        prefs.edit().putLong(KEY_BATTERY_SNOOZE_UNTIL_MS, until).apply()
    }

    companion object {
        private const val KEY_SETTINGS = "settings_json"
        private const val KEY_WARP_ACCOUNT = "warp_account_json"
        private const val KEY_MASQUE_ACCOUNT = "masque_account_json"
        private const val KEY_LAST_UPDATE_CHECK_MS = "last_update_check_ms"
        private const val KEY_WANT_CONNECTED = "want_connected"
        private const val KEY_AUTO_AI_DNS_NAME = "auto_ai_dns_name"
        private const val KEY_AUTO_AI_DNS_URL = "auto_ai_dns_url"
        private const val KEY_BATTERY_SNOOZE_UNTIL_MS = "battery_snooze_until_ms"
    }
}
