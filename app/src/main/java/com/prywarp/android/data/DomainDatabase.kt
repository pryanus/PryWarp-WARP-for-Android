package com.prywarp.android.data

import android.content.Context
import org.json.JSONObject
import java.util.Locale

class DomainDatabase(context: Context) {

    val youtubeDomains: List<String>
    val bundles: List<List<String>>
    private val giantSharedRoots: Set<String>
    private val analyticsRoots: Set<String>
    private val domainToBundle: Map<String, List<String>>

    init {
        val raw = context.assets.open("domain_bundles.json").bufferedReader(Charsets.UTF_8).use { it.readText() }
        val json = JSONObject(raw)

        val ytList = mutableListOf<String>()
        val ytArr = json.optJSONArray("youtubeDomains")
        if (ytArr != null) {
            for (i in 0 until ytArr.length()) {
                ytList.add(ytArr.getString(i))
            }
        }
        youtubeDomains = if (ytList.isNotEmpty()) ytList else DEFAULT_YOUTUBE_DOMAINS

        val giant = mutableSetOf<String>()
        json.optJSONArray("giantSharedRoots")?.let { arr ->
            for (i in 0 until arr.length()) giant.add(arr.getString(i))
        }
        giantSharedRoots = giant

        val analytics = mutableSetOf<String>()
        json.optJSONArray("analyticsRoots")?.let { arr ->
            for (i in 0 until arr.length()) analytics.add(arr.getString(i))
        }
        analyticsRoots = analytics

        val parsedBundles = mutableListOf<List<String>>()
        val lookup = mutableMapOf<String, List<String>>()
        json.optJSONArray("bundles")?.let { arr ->
            for (i in 0 until arr.length()) {
                val sub = arr.optJSONArray(i) ?: continue
                val group = mutableListOf<String>()
                for (j in 0 until sub.length()) {
                    val entry = sub.optString(j).trim().lowercase(Locale.US)
                    if (entry.isNotEmpty()) group.add(entry)
                }
                if (group.isNotEmpty()) {
                    parsedBundles.add(group)
                    for (entry in group) {
                        if (!entry.startsWith("=")) {
                            lookup.putIfAbsent(entry, group)
                        }
                    }
                }
            }
        }
        bundles = parsedBundles
        domainToBundle = lookup
    }

    fun isGiantSharedRoot(domain: String): Boolean = domain.lowercase(Locale.US) in giantSharedRoots

    fun expandRelatedDomains(primaryDomain: String): List<String> {
        val clean = normalizeHostname(primaryDomain) ?: return emptyList()
        val root = extractRootDomain(clean) ?: clean
        // Special full bundles for core services (including subdomain services & native app ecosystems)
        when {
            clean == "gemini.google.com" || clean == "bard.google.com" || clean == "aistudio.google.com" ->
                return GEMINI_DOMAINS.filter { it != clean }
            root == "spotify.com" ->
                return SPOTIFY_DOMAINS.filter { it.removePrefix("=") != root }
            root == "youtube.com" || root == "youtu.be" ->
                return youtubeDomains.filter { it.removePrefix("=") != root }
            root == "telegram.org" || root == "t.me" ->
                return TELEGRAM_DOMAINS.filter { it.removePrefix("=") != root }
            root == "discord.com" || root == "discord.gg" ->
                return DISCORD_DOMAINS.filter { it.removePrefix("=") != root }
        }
        val bundle = domainToBundle[clean] ?: domainToBundle[root] ?: return emptyList()
        return bundle.filter { entry ->
            val raw = entry.removePrefix("=")
            raw != clean && raw != root
        }.distinct()
    }

    fun getDiscordDomains(): List<String> = DISCORD_DOMAINS

    fun getSpotifyDomains(): List<String> = SPOTIFY_DOMAINS

    fun getTelegramDomains(): List<String> = TELEGRAM_DOMAINS

    fun getTelegramCidrs(): List<String> = TELEGRAM_CIDRS

    fun getCompanionDomainsForPackage(packageName: String): List<String> {
        val direct = APP_COMPANION_DOMAINS[packageName].orEmpty()
        if (packageName in TWITCH_PACKAGES) {
            return (direct + expandRelatedDomains("twitch.tv")).distinct()
        }
        if (packageName in YOUTUBE_PACKAGES) {
            return (youtubeDomains + direct).distinct()
        }
        return direct
    }

    companion object {
        val DEFAULT_YOUTUBE_DOMAINS = listOf(
            "youtube.com",
            "googlevideo.com",
            "ytimg.com",
            "ggpht.com",
            "youtu.be",
            "youtubei.googleapis.com",
            "jnn-pa.googleapis.com",
            "youtube-nocookie.com",
            "yt.be",
            "yt3.googleusercontent.com",
            "yt4.googleusercontent.com",
            "gvt1.com",
        )

        val DISCORD_DOMAINS = listOf(
            "discord.com",
            "discord.gg",
            "discordapp.com",
            "discordapp.net",
            "discordapp.io",
            "discord.media",
            "discordcdn.com",
            "discord.co",
            "discord.new",
            "discord.gift",
            "discord.gifts",
            "discord.design",
            "discord.dev",
            "discord.store",
            "discord.tools",
            "dis.gd",
            "discordstatus.com",
            "discord-activities.com",
            "discordactivities.com",
            "discordpartygames.com",
            "discordsays.com",
            "watchanimeattheoffice.com",
        )

        val SPOTIFY_DOMAINS = listOf(
            "spotify.com",
            "scdn.co",
            "pscdn.co",
            "spotifycdn.com",
            "spotifycdn.net",
            "spoti.fi",
            "spotify.link",
            "byspotify.com",
            "tospotify.com",
            "=audio-ak-spotify-com.akamaized.net",
            "=audio4-ak-spotify-com.akamaized.net",
            "=heads-ak-spotify-com.akamaized.net",
            "=heads4-ak-spotify-com.akamaized.net",
            "=spotify.map.fastly.net",
            "=spotify.map.fastlylb.net",
            "=spotify.com.edgesuite.net",
        )

        val TELEGRAM_DOMAINS = listOf(
            "telegram.org",
            "t.me",
            "tx.me",
            "tg.dev",
            "telegra.ph",
            "telesco.pe",
            "tdesktop.com",
            "telegram.me",
            "telegram.dog",
            "telegram.space",
            "cdn-telegram.org",
            "telegram-cdn.org",
            "graph.org",
            "fragment.com",
        )

        // Official Telegram DC subnets (required because Telegram Android connects to DCs directly by IP)
        val TELEGRAM_CIDRS = listOf(
            "91.108.4.0/22",
            "91.108.8.0/22",
            "91.108.12.0/22",
            "91.108.16.0/22",
            "91.108.20.0/22",
            "91.108.56.0/22",
            "149.154.160.0/20",
            "91.105.192.0/23",
            "95.161.64.0/20",
            "185.76.151.0/24",
            "2001:b28:f23d::/48",
            "2001:b28:f23f::/48",
            "2001:67c:4e8::/48",
        )

        val DISCORD_PACKAGES = setOf(
            "com.discord",
            "com.aliucord",
            "com.bunny.android",
            "com.vendetta.android",
        )

        val YOUTUBE_PACKAGES = setOf(
            "com.google.android.youtube",
            "com.google.android.apps.youtube.music",
            "app.revanced.android.youtube",
            "app.rvx.android.youtube",
            "app.revanced.android.apps.youtube.music",
            "org.schabi.newpipe",
            "com.liskovsoft.smarttubetv.beta",
        )

        val SPOTIFY_PACKAGES = setOf(
            "com.spotify.music",
            "com.spotify.lite",
        )

        val TWITCH_PACKAGES = setOf(
            "tv.twitch.android.app",
            "com.bttv.android",
            "com.fgl27.twitch",
        )

        val TELEGRAM_PACKAGES = setOf(
            "org.telegram.messenger",
            "org.telegram.messenger.web",
            "org.thunderdog.challegram",
            "tw.nekomimi.nekogram",
            "nekox.messenger",
            "com.radolyn.ayugram",
            "org.telegram.plus",
            "org.vidogram.messenger",
            "ir.ilmili.telegraph",
        )

        val GEMINI_DOMAINS = listOf(
            "gemini.google.com",
            "bard.google.com",
            "generativelanguage.googleapis.com",
            "aistudio.google.com",
            "alkalimakersuite-pa.clients6.google.com",
            "proactivebackend-pa.googleapis.com",
            "geller-pa.googleapis.com",
            "robin.google.com",
        )

        private val TWITCH_BASE_DOMAINS = listOf(
            "twitch.tv",
            "ttvnw.net",
            "jtvnw.net",
            "twitchcdn.net",
            "twitchsvc.net",
            "live-video.net",
        )

        private val CHATGPT_DOMAINS = listOf(
            "chatgpt.com",
            "openai.com",
            "oaistatic.com",
            "oaiusercontent.com",
            "auth0.openai.com",
            "sora.com",
        )

        // Companion domains auto-enabled when the user adds an app to "Через WARP"
        // (essential for thin-wrapper/WebView apps, Android 8-9, and all popular alternative clients)
        val APP_COMPANION_DOMAINS: Map<String, List<String>> = buildMap {
            put("com.google.android.apps.bard", GEMINI_DOMAINS)
            put("com.openai.chatgpt", CHATGPT_DOMAINS)
            put("com.anthropic.claude", listOf("claude.ai", "anthropic.com"))
            put("com.soundcloud.android", listOf("soundcloud.com", "sndcdn.com", "soundcloud.cloud"))
            put("notion.id", listOf("notion.so", "notion.site", "notion-static.com"))
            put("com.figma.mirror", listOf("figma.com", "figma.site"))
            for (pkg in TWITCH_PACKAGES) put(pkg, TWITCH_BASE_DOMAINS)
            for (pkg in SPOTIFY_PACKAGES) put(pkg, SPOTIFY_DOMAINS)
            for (pkg in DISCORD_PACKAGES) put(pkg, DISCORD_DOMAINS)
            for (pkg in TELEGRAM_PACKAGES) put(pkg, TELEGRAM_DOMAINS)
            for (pkg in YOUTUBE_PACKAGES) put(pkg, DEFAULT_YOUTUBE_DOMAINS)
        }

        data class RecommendedService(val label: String, val domain: String)

        // First 4 visible immediately on the main screen: ChatGPT, Twitch, Spotify, Gemini;
        // followed by 21 more clean popular services with built-in CDN bundles (no restricted sites).
        val RECOMMENDED_SERVICES = listOf(
            RecommendedService("ChatGPT", "chatgpt.com"),
            RecommendedService("Twitch", "twitch.tv"),
            RecommendedService("Spotify", "spotify.com"),
            RecommendedService("Gemini", "gemini.google.com"),
            RecommendedService("Claude", "claude.ai"),
            RecommendedService("SoundCloud", "soundcloud.com"),
            RecommendedService("Pinterest", "pinterest.com"),
            RecommendedService("Reddit", "reddit.com"),
            RecommendedService("Netflix", "netflix.com"),
            RecommendedService("Crunchyroll", "crunchyroll.com"),
            RecommendedService("Kick", "kick.com"),
            RecommendedService("Suno", "suno.com"),
            RecommendedService("Notion", "notion.so"),
            RecommendedService("Figma", "figma.com"),
            RecommendedService("DeepL", "deepl.com"),
            RecommendedService("Canva", "canva.com"),
            RecommendedService("Midjourney", "midjourney.com"),
            RecommendedService("Perplexity", "perplexity.ai"),
            RecommendedService("Steam", "steampowered.com"),
            RecommendedService("Epic Games", "epicgames.com"),
            RecommendedService("GitHub", "github.com"),
            RecommendedService("Behance", "behance.net"),
            RecommendedService("Miro", "miro.com"),
            RecommendedService("Dribbble", "dribbble.com"),
            RecommendedService("Hugging Face", "huggingface.co"),
        )

        val QUICK_SUGGESTIONS = RECOMMENDED_SERVICES.map { it.domain }

        private val MULTI_PART_TLDS = setOf(
            "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk",
            "com.ru", "net.ru", "org.ru", "pp.ru", "spb.ru", "msk.ru",
            "com.ua", "net.ua", "org.ua", "kiev.ua", "in.ua",
            "com.by", "com.kz", "com.tr", "com.br", "com.au", "com.cn",
            "co.jp", "ne.jp", "or.jp", "co.kr", "co.in", "com.mx", "com.sg",
            "co.il", "com.pl", "com.ar", "com.tw", "com.hk",
        )

        private val DOMAIN_RE = Regex("^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]{2,63}$")
        private val IPV4_RE = Regex("^(?:\\d{1,3}\\.){3}\\d{1,3}$")

        fun isLocalOrInternalHost(hostname: String?): Boolean {
            if (hostname.isNullOrBlank()) return true
            val h = hostname.trim().lowercase(Locale.US)
            if (h == "localhost" || h == "127.0.0.1" || h == "::1" ||
                h.endsWith(".local") || h.endsWith(".internal") || h.endsWith(".lan")
            ) {
                return true
            }
            if (IPV4_RE.matches(h)) {
                val parts = h.split(".").mapNotNull { it.toIntOrNull() }
                if (parts.size == 4) {
                    val a = parts[0]
                    val b = parts[1]
                    if (a == 10 || a == 127 || a == 0) return true
                    if (a == 192 && b == 168) return true
                    if (a == 172 && b in 16..31) return true
                    if (a == 169 && b == 254) return true
                }
            }
            return false
        }

        fun normalizeHostname(raw: String?): String? {
            if (raw.isNullOrBlank()) return null
            var value = raw.trim().lowercase(Locale.US)
            value = value.removePrefix("*.").trimStart('.')
            if (value.contains("://")) {
                value = value.substringAfter("://")
            }
            value = value.substringBefore('/').substringBefore('?').substringBefore('#')
            value = value.substringBefore(':')
            value = value.trimEnd('.')
            if (value.isEmpty() || isLocalOrInternalHost(value)) return null
            if (!DOMAIN_RE.matches(value)) return null
            return value
        }

        fun extractRootDomain(raw: String?): String? {
            val host = normalizeHostname(raw) ?: return null
            val clean = if (host.startsWith("www.")) host.removePrefix("www.") else host
            val parts = clean.split(".")
            if (parts.size <= 2) return clean
            val lastTwo = "${parts[parts.size - 2]}.${parts[parts.size - 1]}"
            return if (lastTwo in MULTI_PART_TLDS) {
                if (parts.size >= 3) parts.takeLast(3).joinToString(".") else clean
            } else {
                lastTwo
            }
        }
    }
}
