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
) {
    AUTO("auto", "Авто (подбор лучшего)", 5, 50, 320, "<r 96>", "<r 48>"),
    TURBO("turbo", "Быстрый случайный (макс. скорость)", 5, 50, 320, "<r 96>", "<r 48>"),
    DNS("dns", "DNS-маскировка (быстрый, 4K)", 5, 60, 420, "<b 0xabcd0100000100000000000003777777056170706c6503636f6d0000010001>", "<r 96>"),
    HYBRID("hybrid", "Гибридный (как в ПК-версии)", 6, 80, 480, "<b 0x000100002112a442><r 12>", "<r 96>"),
    BIGJUNK("bigjunk", "Усиленный (плотный шум)", 7, 80, 520, "<r 128>", ""),
    MASQUE_H2("masque_h2", "Резервный HTTP/2 (TCP:443)", 0, 0, 0, null, null, isMasque = true);

    companion object {
        fun fromKey(key: String?): AwgProfile = when (key) {
            "stun" -> TURBO
            "quic" -> DNS
            else -> entries.firstOrNull { it.key == key } ?: AUTO
        }

        // All 4 benchmarked 120-142 Mbps UDP profiles; MASQUE_H2 is automatic Plan B over TCP:443
        val rotationOrder: List<AwgProfile> = listOf(TURBO, DNS, HYBRID, BIGJUNK)
    }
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
    val errorMessage: String = "",
    val logs: List<String> = emptyList(),
)
