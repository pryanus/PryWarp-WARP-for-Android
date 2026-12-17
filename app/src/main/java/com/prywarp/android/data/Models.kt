package com.prywarp.android.data

enum class AppRouteMode(val key: String) {
    BY_RULES("rules"),
    FORCE_WARP("warp"),
    BYPASS_VPN("bypass");

    companion object {
        fun fromKey(key: String?): AppRouteMode =
            entries.firstOrNull { it.key == key } ?: BY_RULES
    }
}

enum class AwgProfile(
    val key: String,
    val title: String,
    val jc: Int,
    val jmin: Int,
    val jmax: Int,
    val i1: String?,
    val i2: String?,
    val isMasque: Boolean = false,
    val masqueNetwork: String = "h2",
) {
    AUTO("auto", "Авто (подбор лучшего)", 5, 50, 320, "<r 96>", "<r 48>"),
    TURBO("turbo", "Быстрый случайный (макс. скорость)", 5, 50, 320, "<r 96>", "<r 48>"),
    DNS("dns", "DNS-маскировка (быстрый, 4K)", 5, 60, 420, "<b 0xabcd0100000100000000000003777777056170706c6503636f6d0000010001>", "<r 96>"),
    HYBRID("hybrid", "Гибридный (как в ПК-версии)", 6, 80, 480, "<b 0x000100002112a442><r 12>", "<r 96>"),
    BIGJUNK("bigjunk", "Усиленный (плотный шум)", 7, 80, 520, "<r 128>", ""),
    MASQUE_H3("masque_h3", "Резервный HTTP/3 (QUIC:443)", 0, 0, 0, null, null, isMasque = true, masqueNetwork = "h3"),
    MASQUE_H2("masque_h2", "Резервный HTTP/2 (TCP:443)", 0, 0, 0, null, null, isMasque = true, masqueNetwork = "h2");

    companion object {
        fun fromKey(key: String?): AwgProfile = when (key) {
            "stun" -> TURBO
            "quic" -> DNS
            else -> entries.firstOrNull { it.key == key } ?: AUTO
        }

        // All 4 benchmarked 120-142 Mbps UDP profiles; MASQUE_H3 & MASQUE_H2 are automatic Plan B transports
        val rotationOrder: List<AwgProfile> = listOf(TURBO, DNS, HYBRID, BIGJUNK)
        val masqueFallbackOrder: List<AwgProfile> = listOf(MASQUE_H3, MASQUE_H2)
    }
}

enum class AiDnsProvider(
    val key: String,
    val title: String,
    val url: String,
    val subtitle: String,
) {
    OFF("off", "Выключен", "", "Обычный системный DNS"),
    AUTO("auto", "Авто (лучший живой)", "", "3-этапная проверка DoH + TLS по всем 12 серверам"),
    GEODEMA("geodema", "Geodema DNS", "https://dns.geodema.love/dns-query", "DoH SmartDNS · ChatGPT, Claude, Spotify, Cursor"),
    PEREVAL("pereval", "Перевал DNS", "https://free.pereval.top/dns-query", "DoH SmartDNS · ChatGPT, Gemini, Claude, DeepL"),
    MAGIC("magic", "MagicDNS", "https://dns.magicdns.ru/dns-query", "DoH SmartDNS · ChatGPT, Gemini, Claude"),
    COMSS("comss", "Comss DNS", "https://dns.comss.one/dns-query", "ChatGPT, Gemini, Claude, Perplexity, Spotify"),
    ZAPRET("zapret", "Zapret DNS", "https://dns.zapret.moe/dns-query", "DoH SNI-прокси для AI и зарубежных сервисов"),
    MALW("malw", "MALW DNS", "https://dns.malw.link/dns-query", "HTTP/2 DoH-резолвер для AI-сервисов"),
    WEBSHIFT("webshift", "WebShift DNS", "31.31.207.68", "UDP SmartDNS · ChatGPT, Gemini, Claude, Spotify"),
    XBOX("xbox", "Xbox DNS", "https://xbox-dns.ru/dns-query", "Быстрый SmartDNS для ChatGPT, Spotify, Perplexity"),
    DNS_AI("dns_ai", "DNS-AI", "https://dns.dns-ai.ru/dns-query", "Специализированный DoH для AI-платформ"),
    GEOHIDE_RU("geohide_ru", "GeoHide (RU)", "sni://193.233.112.68", "SNI-прокси (RU) · прямой маршрут через hosts"),
    GEOHIDE_EU("geohide_eu", "GeoHide (EU)", "sni://5.175.161.40", "SNI-прокси (EU) · прямой маршрут через hosts"),
    GEOHIDE_US("geohide_us", "GeoHide (US)", "sni://192.255.159.240", "SNI-прокси (US) · прямой маршрут через hosts"),
    CUSTOM("custom", "Свой DNS", "", "Любой DoH (https://...), DoT (tls://...), IPv4 или sni://IP");

    companion object {
        fun fromKey(key: String?): AiDnsProvider =
            entries.firstOrNull { it.key == key } ?: OFF
    }
}

data class AiDnsServiceDef(
    val id: String,
    val name: String,
    val summary: String,
    val domains: List<String>,
    val defaultEnabled: Boolean = true,
)

data class AiDnsProbeItem(
    val id: String,
    val name: String,
    val url: String,
    val status: String, // "OK" | "PARTIAL" | "DEAD"
    val okCount: Int,
    val total: Int,
    val latencyMs: Int,
    val detail: String,
    val chatGptOk: Boolean = false,
    val geminiOk: Boolean = false,
    val claudeOk: Boolean = false,
)

object AiDnsCatalog {
    val SERVICES: List<AiDnsServiceDef> = listOf(
        AiDnsServiceDef(
            id = "chatgpt",
            name = "ChatGPT (OpenAI)",
            summary = "chatgpt.com · openai.com · chat.com · sora.com",
            domains = listOf(
                "chatgpt.com",
                "openai.com",
                "oaistatic.com",
                "oaiusercontent.com",
                "chat.com",
                "chatgpt.site",
                "sora.com",
            ),
            defaultEnabled = true,
        ),
        AiDnsServiceDef(
            id = "gemini",
            name = "Google Gemini · AI Studio · Flow",
            summary = "gemini.google.com · aistudio · notebooklm · flow",
            domains = listOf(
                "gemini.google.com",
                "gemini.google",
                "aistudio.google.com",
                "generativelanguage.googleapis.com",
                "alkalimakersuite-pa.clients6.google.com",
                "assistant-s3-pa.googleapis.com",
                "geller-pa.googleapis.com",
                "geminiweb-pa.clients.google.com",
                "geminiweb-pa.clients6.google.com",
                "proactivebackend-pa.googleapis.com",
                "robinfrontend-pa.googleapis.com",
                "webchannel-alkalimakersuite-pa.clients6.google.com",
                "makersuite.google.com",
                "bard.google.com",
                "notebooklm.google.com",
                "notebooklm.google",
                "ai.google.dev",
                "jules.google.com",
                "labs.google",
                "labs.google.com",
                "flow.google",
                "flow.google.com",
                "aisandbox-pa.googleapis.com",
                "stitch.withgoogle.com",
            ),
            defaultEnabled = true,
        ),
        AiDnsServiceDef(
            id = "claude",
            name = "Claude (Anthropic)",
            summary = "claude.ai · claude.com · anthropic.com",
            domains = listOf("claude.ai", "claude.com", "claudeusercontent.com", "anthropic.com"),
            defaultEnabled = true,
        ),
        AiDnsServiceDef(
            id = "perplexity",
            name = "Perplexity AI",
            summary = "perplexity.ai",
            domains = listOf("perplexity.ai"),
            defaultEnabled = true,
        ),
        AiDnsServiceDef(
            id = "copilot",
            name = "Microsoft Copilot",
            summary = "copilot.microsoft.com · designer · bing",
            domains = listOf(
                "copilot.microsoft.com",
                "designer.microsoft.com",
                "edgeservices.bing.com",
                "sydney.bing.com",
            ),
            defaultEnabled = true,
        ),
        AiDnsServiceDef(
            id = "cursor",
            name = "Cursor · OpenRouter · Dev AI",
            summary = "cursor · openrouter · groq · manus · trae · antigravity",
            domains = listOf(
                "cursor.com",
                "cursor.sh",
                "openrouter.ai",
                "groq.com",
                "manus.im",
                "trae.ai",
                "githubcopilot.com",
                "cloudcode-pa.googleapis.com",
                "daily-cloudcode-pa.googleapis.com",
                "antigravity.google",
                "antigravity-pa.googleapis.com",
                "antigravity.googleapis.com",
                "antigravity-unleash.goog",
                "build.nvidia.com",
            ),
            defaultEnabled = true,
        ),
        AiDnsServiceDef(
            id = "deepl",
            name = "DeepL",
            summary = "deepl.com",
            domains = listOf("deepl.com"),
            defaultEnabled = false,
        ),
        AiDnsServiceDef(
            id = "spotify",
            name = "Spotify",
            summary = "spotify.com · scdn.co · spotifycdn",
            domains = listOf("spotify.com", "scdn.co", "spotifycdn.com", "spoti.fi", "spotify.dev"),
            defaultEnabled = false,
        ),
        AiDnsServiceDef(
            id = "design_dev",
            name = "Notion · Figma · Adobe · JetBrains",
            summary = "notion · figma · canva · adobe · jetbrains · slack",
            domains = listOf(
                "notion.so",
                "notion.com",
                "figma.com",
                "canva.com",
                "jetbrains.com",
                "jetbrains.ai",
                "adobe.com",
                "adobe.io",
                "framer.com",
                "make.com",
                "atlassian.com",
                "slack.com",
                "slack-edge.com",
                "slack-files.com",
                "slack-imgs.com",
                "capcut.com",
            ),
            defaultEnabled = false,
        ),
    )

    val DEFAULT_ENABLED_IDS: Set<String> = SERVICES.filter { it.defaultEnabled }.map { it.id }.toSet()

    fun domainsForIds(ids: Set<String>): List<String> =
        SERVICES.filter { it.id in ids }.flatMap { it.domains }.distinct()
}

enum class TunnelStatus {
    STOPPED,
    CONNECTING,
    CONNECTED,
    ERROR,
}

data class RuleItem(
    val domain: String,
    val enabled: Boolean = true,
    val includeSubdomains: Boolean = true,
    val relatedDomains: List<String> = emptyList(),
)

data class InstalledAppInfo(
    val packageName: String,
    val label: String,
    val routeMode: AppRouteMode,
    val isBuiltInPresetApp: Boolean = false,
)

data class WarpAccount(
    val deviceId: String,
    val privateKey: String,
    val publicKey: String,
    val peerPublicKey: String,
    val ip4: String,
    val ip6: String,
    val reserved: List<Int>,
    val createdAt: String,
)

data class MasqueAccount(
    val privateKey: String,
    val peerPublicKey: String,
    val ip4: String,
    val ip6: String,
    val createdAt: String,
)

data class PryWarpSettings(
    val discordEnabled: Boolean = false,
    val youtubeEnabled: Boolean = false,
    val telegramEnabled: Boolean = false,
    val spotifyEnabled: Boolean = false,
    val routeAllSites: Boolean = false,
    val customRules: List<RuleItem> = emptyList(),
    val appModes: Map<String, AppRouteMode> = emptyMap(),
    val awgProfile: AwgProfile = AwgProfile.AUTO,
    val mtu: Int = 1280,
    val ipv6Enabled: Boolean = false,
    val githubUrl: String = UpdateChecker.DEFAULT_GITHUB_URL,
    val autoUpdateCheck: Boolean = true,
    val aiDnsProvider: AiDnsProvider = AiDnsProvider.OFF,
    val aiDnsOnlyMode: Boolean = false,
    val aiDnsCustomUrl: String = "",
    val aiDnsEnabledServices: Set<String> = AiDnsCatalog.DEFAULT_ENABLED_IDS,
)

data class TunnelRuntimeState(
    val status: TunnelStatus = TunnelStatus.STOPPED,
    val statusDetail: String = "",
    val activeEndpoint: String = "",
    val activeProfile: String = "",
    val latencyMs: Int? = null,
    val speedMbps: Double? = null,
    val warpColo: String = "",
    val warpIp: String = "",
    val activeAiDnsName: String = "",
    val activeAiDnsUrl: String = "",
    val reconnecting: Boolean = false,
    val errorMessage: String = "",
    val logs: List<String> = emptyList(),
)
