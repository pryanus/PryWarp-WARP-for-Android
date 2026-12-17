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
    AUTO("auto", "Авто (лучший живой)", "", "3-этапная проверка DoH + TLS, автоподбор самого быстрого"),
    COMSS("comss", "Comss DNS", "https://dns.comss.one/dns-query", "ChatGPT, Gemini, Claude, Grok, Perplexity, Spotify"),
    ZAPRET("zapret", "Zapret DNS", "https://dns.zapret.moe/dns-query", "DoH SNI-прокси для AI и зарубежных сервисов"),
    MALW("malw", "MALW DNS", "https://dns.malw.link/dns-query", "HTTP/2 DoH-резолвер для AI-сервисов"),
    XBOX("xbox", "Xbox DNS", "https://xbox-dns.ru/dns-query", "Быстрый SmartDNS для ChatGPT, Spotify, Perplexity"),
    DNS_AI("dns_ai", "DNS-AI", "https://dns.dns-ai.ru/dns-query", "Специализированный DoH для AI-платформ"),
    CUSTOM("custom", "Свой DNS", "", "Любой DoH (https://...), DoT (tls://...) или IPv4");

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
            summary = "chatgpt.com · openai.com · oaistatic",
            domains = listOf("chatgpt.com", "openai.com", "oaistatic.com", "oaiusercontent.com"),
            defaultEnabled = true,
        ),
        AiDnsServiceDef(
            id = "gemini",
            name = "Google Gemini & AI Studio",
            summary = "gemini.google.com · aistudio · generativelanguage",
            domains = listOf(
                "gemini.google.com",
                "aistudio.google.com",
                "generativelanguage.googleapis.com",
                "alkalimakersuite-pa.clients6.google.com",
                "makersuite.google.com",
                "bard.google.com",
            ),
            defaultEnabled = true,
        ),
        AiDnsServiceDef(
            id = "claude",
            name = "Claude (Anthropic)",
            summary = "claude.ai · anthropic.com",
            domains = listOf("claude.ai", "anthropic.com"),
            defaultEnabled = true,
        ),
        AiDnsServiceDef(
            id = "grok",
            name = "Grok (xAI)",
            summary = "grok.com · x.ai",
            domains = listOf("grok.com", "x.ai"),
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
            summary = "copilot.microsoft.com · sydney.bing.com",
            domains = listOf("copilot.microsoft.com", "sydney.bing.com"),
            defaultEnabled = true,
        ),
        AiDnsServiceDef(
            id = "cursor",
            name = "Cursor & OpenRouter",
            summary = "cursor.com · cursor.sh · openrouter.ai",
            domains = listOf("cursor.com", "cursor.sh", "openrouter.ai"),
            defaultEnabled = true,
        ),
        AiDnsServiceDef(
            id = "spotify",
            name = "Spotify",
            summary = "spotify.com · scdn.co · spotifycdn",
            domains = listOf("spotify.com", "scdn.co", "spotifycdn.com", "spoti.fi"),
            defaultEnabled = false,
        ),
        AiDnsServiceDef(
            id = "design_dev",
            name = "Notion · Figma · Canva · JetBrains",
            summary = "notion.so · figma.com · canva.com · jetbrains.com",
            domains = listOf("notion.so", "notion.com", "figma.com", "canva.com", "jetbrains.com"),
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
