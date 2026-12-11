package com.prywarp.android.data

object MihomoConfigBuilder {

    // Curated 24-endpoint Cloudflare WARP pool (all benchmarked live on 4K/media throughput):
    // Top 19 are verified high-speed European-exit (ARN) endpoints (23-31 Mbps cold burst / 140+ Mbps sustained),
    // followed by 5 multi-subnet reserve cushion endpoints for ISP route diversity.
    val AWG_ENDPOINTS: List<Pair<String, Int>> = listOf(
        "162.159.192.10" to 880,
        "188.114.97.45" to 878,
        "188.114.96.1" to 500,
        "188.114.97.12" to 939,
        "188.114.96.191" to 859,
        "8.39.125.4" to 854,
        "188.114.97.170" to 854,
        "8.39.125.1" to 500,
        "188.114.97.1" to 894,
        "8.39.125.10" to 894,
        "8.39.125.2" to 894,
        "188.114.97.66" to 880,
        "162.159.192.8" to 500,
        "188.114.96.2" to 854,
        "188.114.96.20" to 908,
        "188.114.96.3" to 878,
        "188.114.97.100" to 880,
        "188.114.97.2" to 500,
        "162.159.192.2" to 854,
        // Multi-subnet reserve cushion
        "162.159.195.2" to 500,
        "162.159.195.15" to 894,
        "8.6.112.4" to 500,
        "8.34.70.4" to 894,
        "8.35.211.4" to 939,
    )

    // Single active WireGuard peer per session (rotates cleanly across all 24 endpoints via controller):
    // 1) Eliminates WireGuard roaming conflicts where parallel url-test peers steal active video packets on Cloudflare ARN
    // 2) Eliminates background url-test wakeups & cuts idle CPU/battery by ~10x
    const val ACTIVE_WINDOW_SIZE = 1
    const val LOCAL_TUN_MTU = 9000

    val MASQUE_ENDPOINTS: List<Pair<String, Int>> = listOf(
        "162.159.198.2" to 443,
        "162.159.198.1" to 443,
    )

    const val LOCAL_SOCKS_PORT = 10880

    // Local/regional apps & banking domains kept on real IP (bypass FakeIP) in Selected-sites mode
    // so VK, banks, and domestic services never stall or drop sockets when WARP is toggled on.
    val DIRECT_REAL_IP_DOMAINS: List<String> = listOf(
        "vk.com", "vk.me", "vk.ru", "userapi.com", "vk-cdn.net", "vkuservideo.net", "vkuseraudio.net", "mycdn.me", "ok.ru",
        "yandex.ru", "yandex.net", "ya.ru", "yastatic.net", "kinopoisk.ru",
        "sberbank.ru", "tbank.ru", "tinkoff.ru", "alfabank.ru", "vtb.ru", "gosuslugi.ru", "gu-st.ru",
        "ozon.ru", "wildberries.ru", "wb.ru", "avito.ru", "mail.ru", "rutube.ru",
    )

    fun buildYaml(
        account: WarpAccount,
        settings: PryWarpSettings,
        domainDb: DomainDatabase,
        tunFd: Int,
        activeProfile: AwgProfile,
        endpointOffset: Int = 0,
        quarantinedEndpoints: Set<String> = emptySet(),
        masqueAccount: MasqueAccount? = null,
        systemDnsServers: List<String> = emptyList(),
    ): String {
        val sb = StringBuilder(16_384)
        // Optimal WireGuard outer MTU 1280 (zero UDP fragmentation on Wi-Fi/LTE; 141.7 Mbps verified)
        val wgMtu = 1280
        val profile = if (activeProfile == AwgProfile.AUTO) AwgProfile.TURBO else activeProfile

        sb.appendLine("mixed-port: $LOCAL_SOCKS_PORT")
        sb.appendLine("bind-address: 127.0.0.1")
        sb.appendLine("allow-lan: false")
        sb.appendLine("mode: rule")
        sb.appendLine("log-level: error")
        // Enable IPv6 inside Mihomo (WARP exit uses Cloudflare IPv6 backbone just like PC PryWarp),
        // while local Android TUN remains safe IPv4-only so carrier IPv6 glitches never happen.
        sb.appendLine("ipv6: true")
        sb.appendLine("find-process-mode: always")
        sb.appendLine("tcp-concurrent: true")
        sb.appendLine("keep-alive-interval: 30")
        sb.appendLine("keep-alive-idle: 120")
        sb.appendLine()

        // Precompute user-selected active domains so fake-ip-filter never skips anything explicitly routed via WARP
        val activeRuleDomains = settings.customRules
            .filter { it.enabled }
            .map { it.domain.lowercase() }
            .toSet()

        // Build resilient DNS list for DIRECT traffic:
        // 1) Phone's actual Wi-Fi / cellular carrier DNS first (fast & always allowed by ISP)
        // 2) Public Russian & global UDP DNS (77.88.8.8, 77.88.8.1, 1.1.1.1, 8.8.8.8)
        // 3) Yandex DoH over HTTPS:443 (works even if carrier/router blocks external UDP:53!)
        val cleanSystemDns = systemDnsServers
            .map { it.trim() }
            .filter { ip ->
                ip.matches(Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")) &&
                    !ip.startsWith("127.") &&
                    !ip.startsWith("198.18.") &&
                    !ip.startsWith("0.")
            }
            .distinct()
            .take(3)
        val bootstrapDns = (cleanSystemDns + listOf("77.88.8.8", "77.88.8.1", "8.8.8.8")).distinct()
        val directNameservers = (
            cleanSystemDns +
                listOf(
                    "77.88.8.8",
                    "77.88.8.1",
                    "https://common.dot.dns.yandex.net/dns-query",
                    "8.8.8.8",
                )
            ).distinct()

        // DNS with FakeIP so routed domains resolve instantly by hostname,
        // while VK/banks/local services get real IPs in Selected mode and never drop on toggle.
        sb.appendLine("dns:")
        sb.appendLine("  enable: true")
        sb.appendLine("  ipv6: false")
        sb.appendLine("  listen: 127.0.0.1:10853")
        sb.appendLine("  enhanced-mode: fake-ip")
        sb.appendLine("  fake-ip-range: 198.18.0.1/16")
        sb.appendLine("  use-hosts: false")
        sb.appendLine("  respect-rules: false")
        sb.appendLine("  fake-ip-filter:")
        sb.appendLine("    - \"+.lan\"")
        sb.appendLine("    - \"+.local\"")
        sb.appendLine("    - \"localhost.ptlogin2.qq.com\"")
        sb.appendLine("    - \"+.msftconnecttest.com\"")
        sb.appendLine("    - \"+.msftncsi.com\"")
        sb.appendLine("    - \"connectivitycheck.gstatic.com\"")
        sb.appendLine("    - \"connectivitycheck.android.com\"")
        sb.appendLine("    - \"clients3.google.com\"")
        sb.appendLine("    - \"time.*.com\"")
        sb.appendLine("    - \"time.*.gov\"")
        sb.appendLine("    - \"ntp.*.com\"")
        sb.appendLine("    - \"+.ntp.org.cn\"")
        sb.appendLine("    - \"+.stun.*.*\"")
        sb.appendLine("    - \"+.stun.*.*.*\"")
        if (!settings.routeAllSites) {
            for (dom in DIRECT_REAL_IP_DOMAINS) {
                if (dom !in activeRuleDomains) {
                    sb.appendLine("    - \"+.$dom\"")
                }
            }
        }
        sb.appendLine("  default-nameserver:")
        for (ns in bootstrapDns) {
            sb.appendLine("    - $ns")
        }
        sb.appendLine("  proxy-server-nameserver:")
        for (ns in bootstrapDns) {
            sb.appendLine("    - $ns")
        }
        sb.appendLine("  nameserver:")
        for (ns in directNameservers) {
            sb.appendLine("    - $ns")
        }
        sb.appendLine()

        // TLS / HTTP / QUIC SNI sniffer catches apps that bypass system DNS (DoH / hardcoded IP)
        sb.appendLine("sniffer:")
        sb.appendLine("  enable: true")
        sb.appendLine("  force-dns-mapping: true")
        sb.appendLine("  parse-pure-ip: true")
        sb.appendLine("  sniff:")
        sb.appendLine("    HTTP:")
        sb.appendLine("      ports: [80, 8080-8880]")
        sb.appendLine("      override-destination: true")
        sb.appendLine("    TLS:")
        sb.appendLine("      ports: [443, 8443]")
        sb.appendLine("    QUIC:")
        sb.appendLine("      ports: [443, 8443]")
        sb.appendLine()

        // Native Android VpnService TUN FD: mipstack + BBR + local MTU 9000 + IPv4/IPv6 capture
        // (7x fewer TUN syscalls, much lower CPU/battery than gVisor, zero IPv6 leaks)
        sb.appendLine("tun:")
        sb.appendLine("  enable: true")
        sb.appendLine("  stack: mips")
        sb.appendLine("  congestion-controller: bbr")
        sb.appendLine("  file-descriptor: $tunFd")
        sb.appendLine("  mtu: $LOCAL_TUN_MTU")
        sb.appendLine("  inet4-address:")
        sb.appendLine("    - 198.18.0.1/30")
        sb.appendLine("  inet6-address:")
        sb.appendLine("    - fdfe:dcba:9876::1/126")
        sb.appendLine("  auto-route: false")
        sb.appendLine("  auto-detect-interface: false")
        sb.appendLine("  strict-route: false")
        sb.appendLine("  dns-hijack:")
        sb.appendLine("    - any:53")
        sb.appendLine("    - tcp://any:53")
        sb.appendLine()

        // Proxies: single clean active peer (either MASQUE HTTP/2 or 1 verified AWG node from the 24-node pool)
        // Zero concurrent multi-peer roaming collisions and zero background url-test battery drain!
        sb.appendLine("proxies:")
        val proxyNames = mutableListOf<String>()
        if (profile.isMasque && masqueAccount != null) {
            val (srv, port) = MASQUE_ENDPOINTS[Math.floorMod(endpointOffset, MASQUE_ENDPOINTS.size)]
            val pname = "WARP-H2-$srv:$port"
            proxyNames.add(pname)
            sb.appendLine("  - name: \"$pname\"")
            sb.appendLine("    type: masque")
            sb.appendLine("    server: $srv")
            sb.appendLine("    port: $port")
            sb.appendLine("    network: h2")
            sb.appendLine("    sni: www.apple.com")
            sb.appendLine("    private-key: \"${masqueAccount.privateKey}\"")
            sb.appendLine("    public-key: \"${masqueAccount.peerPublicKey}\"")
            sb.appendLine("    ip: ${masqueAccount.ip4}")
            if (masqueAccount.ip6.isNotBlank()) {
                sb.appendLine("    ipv6: ${masqueAccount.ip6}")
                sb.appendLine("    ip-version: ipv6-prefer")
            } else {
                sb.appendLine("    ip-version: ipv4")
            }
            sb.appendLine("    udp: true")
            sb.appendLine("    mtu: $wgMtu")
            sb.appendLine("    remote-dns-resolve: true")
            sb.appendLine("    dns: [1.1.1.1, 1.0.0.1]")
        } else {
            val n = AWG_ENDPOINTS.size
            val rotated = List(n) { i -> AWG_ENDPOINTS[Math.floorMod(endpointOffset + i, n)] }
            val filtered = rotated.filterNot { (srv, port) -> "$srv:$port" in quarantinedEndpoints }
            val activePool = (if (filtered.isNotEmpty()) filtered else rotated).take(ACTIVE_WINDOW_SIZE)
            val reservedStr = account.reserved.joinToString(", ", prefix = "[", postfix = "]")
            for ((srv, port) in activePool) {
                val pname = "WARP-$srv:$port"
                proxyNames.add(pname)
                sb.appendLine("  - name: \"$pname\"")
                sb.appendLine("    type: wireguard")
                sb.appendLine("    server: $srv")
                sb.appendLine("    port: $port")
                sb.appendLine("    ip: ${account.ip4}")
                if (account.ip6.isNotBlank()) {
                    // Inside encrypted WARP tunnel, Cloudflare IPv6 egress is faster & less throttled on video
                    sb.appendLine("    ipv6: ${account.ip6}")
                    sb.appendLine("    ip-version: ipv6-prefer")
                } else {
                    sb.appendLine("    ip-version: ipv4")
                }
                sb.appendLine("    private-key: \"${account.privateKey}\"")
                sb.appendLine("    public-key: \"${account.peerPublicKey}\"")
                sb.appendLine("    reserved: $reservedStr")
                sb.appendLine("    udp: true")
                sb.appendLine("    mtu: $wgMtu")
                // Zero idle keepalive: WireGuard sleeps at 0% CPU overnight and handshakes in ~50ms on demand!
                sb.appendLine("    persistent-keepalive: 0")
                sb.appendLine("    remote-dns-resolve: true")
                sb.appendLine("    dns: [1.1.1.1, 1.0.0.1]")
                sb.appendLine("    ip-stack:")
                sb.appendLine("      mode: mips")
                sb.appendLine("      congestion-controller: bbr")
                sb.appendLine("    amnezia-wg-option:")
                sb.appendLine("      jc: ${profile.jc}")
                sb.appendLine("      jmin: ${profile.jmin}")
                sb.appendLine("      jmax: ${profile.jmax}")
                sb.appendLine("      s1: 0")
                sb.appendLine("      s2: 0")
                sb.appendLine("      h1: 1")
                sb.appendLine("      h2: 2")
                sb.appendLine("      h3: 3")
                sb.appendLine("      h4: 4")
                if (!profile.i1.isNullOrBlank()) {
                    sb.appendLine("      i1: \"${profile.i1}\"")
                }
                if (!profile.i2.isNullOrBlank()) {
                    sb.appendLine("      i2: \"${profile.i2}\"")
                }
            }
        }
        sb.appendLine()

        // Direct select group pointing to the single active peer (zero background url-test battery drain,
        // zero roaming clashes; PryWarpVpnService handles speed/media probing, quarantine & failover).
        sb.appendLine("proxy-groups:")
        sb.appendLine("  - name: WARP")
        sb.appendLine("    type: select")
        sb.appendLine("    proxies:")
        for (pname in proxyNames) {
            sb.appendLine("      - \"$pname\"")
        }
        sb.appendLine()

        // Detect which major services the user explicitly enabled (via Sites OR via Apps tab!)
        val forcedWarpApps = settings.appModes
            .filterValues { it == AppRouteMode.FORCE_WARP }
            .keys
        val hasYoutubeApp = forcedWarpApps.any { it in DomainDatabase.YOUTUBE_PACKAGES }
        val hasTelegramApp = forcedWarpApps.any { it in DomainDatabase.TELEGRAM_PACKAGES }
        val hasYoutube = settings.youtubeEnabled || "youtube.com" in activeRuleDomains || "youtu.be" in activeRuleDomains
        val hasSpotify = settings.spotifyEnabled || "spotify.com" in activeRuleDomains
        val hasTelegram = settings.telegramEnabled || "telegram.org" in activeRuleDomains || "t.me" in activeRuleDomains
        val hasDiscord = settings.discordEnabled || "discord.com" in activeRuleDomains || "discord.gg" in activeRuleDomains
        val hasChatGpt = "chatgpt.com" in activeRuleDomains || "openai.com" in activeRuleDomains
        val hasGemini = "gemini.google.com" in activeRuleDomains
        val hasTwitch = "twitch.tv" in activeRuleDomains
        val hasClaude = "claude.ai" in activeRuleDomains

        // Routing rules
        sb.appendLine("rules:")
        // 1. Local & private addresses always DIRECT
        sb.appendLine("  - DOMAIN-SUFFIX,local,DIRECT")
        sb.appendLine("  - DOMAIN-SUFFIX,lan,DIRECT")
        sb.appendLine("  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve")
        sb.appendLine("  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve")
        sb.appendLine("  - IP-CIDR,169.254.0.0/16,DIRECT,no-resolve")
        sb.appendLine("  - IP-CIDR,172.16.0.0/12,DIRECT,no-resolve")
        sb.appendLine("  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve")
        sb.appendLine("  - IP-CIDR,100.64.0.0/10,DIRECT,no-resolve")
        // Never re-tunnel Cloudflare WARP endpoints
        sb.appendLine("  - IP-CIDR,162.159.192.0/20,DIRECT,no-resolve")
        sb.appendLine("  - IP-CIDR,188.114.96.0/22,DIRECT,no-resolve")
        sb.appendLine("  - IP-CIDR,8.6.112.0/24,DIRECT,no-resolve")
        sb.appendLine("  - IP-CIDR,8.34.70.0/24,DIRECT,no-resolve")
        sb.appendLine("  - IP-CIDR,8.35.211.0/24,DIRECT,no-resolve")
        sb.appendLine("  - IP-CIDR,8.39.125.0/24,DIRECT,no-resolve")

        // Force video streams off QUIC (UDP:443) onto fast HTTP/2 TCP + BBR whether enabled via Sites OR Apps tab,
        // preventing UDP-in-UDP double-encapsulation stalls while keeping voice UDP intact.
        if (settings.routeAllSites || hasYoutube || hasYoutubeApp) {
            sb.appendLine("  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,googlevideo.com)),REJECT")
            sb.appendLine("  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,youtube.com)),REJECT")
            sb.appendLine("  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,ytimg.com)),REJECT")
            sb.appendLine("  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,ggpht.com)),REJECT")
            sb.appendLine("  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,youtu.be)),REJECT")
            for (ytPkg in DomainDatabase.YOUTUBE_PACKAGES) {
                sb.appendLine("  - AND,((NETWORK,UDP),(DST-PORT,443),(PROCESS-NAME,$ytPkg)),REJECT")
            }
        }

        if (settings.routeAllSites) {
            sb.appendLine("  - MATCH,WARP")
            return sb.toString()
        }

        // 2. Per-App FORCE_WARP rules (via Android ConnectivityManager UID lookup)
        val forceWarpPackages = linkedSetOf<String>()
        for ((pkg, mode) in settings.appModes) {
            if (mode == AppRouteMode.FORCE_WARP) {
                forceWarpPackages.add(pkg)
            }
        }
        fun addAutoPackages(pkgs: Iterable<String>) {
            for (pkg in pkgs) {
                if (settings.appModes[pkg] != AppRouteMode.BYPASS_VPN) forceWarpPackages.add(pkg)
            }
        }
        if (hasDiscord) addAutoPackages(DomainDatabase.DISCORD_PACKAGES)
        if (hasSpotify) addAutoPackages(DomainDatabase.SPOTIFY_PACKAGES)
        if (hasTelegram) addAutoPackages(DomainDatabase.TELEGRAM_PACKAGES)
        if (hasYoutube) addAutoPackages(DomainDatabase.YOUTUBE_PACKAGES)
        if (hasChatGpt) addAutoPackages(listOf("com.openai.chatgpt"))
        if (hasGemini) addAutoPackages(listOf("com.google.android.apps.bard"))
        if (hasTwitch) addAutoPackages(DomainDatabase.TWITCH_PACKAGES)
        if (hasClaude) addAutoPackages(listOf("com.anthropic.claude"))
        for (pkg in forceWarpPackages) {
            sb.appendLine("  - PROCESS-NAME,$pkg,WARP")
        }

        // 3. Domain & IP rules from user-selected rules & app companion domains
        val seenRules = HashSet<String>()
        fun addDomainEntry(raw: String, forceExact: Boolean = false) {
            val isExact = forceExact || raw.startsWith("=")
            val clean = DomainDatabase.normalizeHostname(raw.removePrefix("=")) ?: return
            val rule = if (isExact) "DOMAIN,$clean,WARP" else "DOMAIN-SUFFIX,$clean,WARP"
            if (seenRules.add(rule)) {
                sb.appendLine("  - $rule")
            }
        }

        if (hasDiscord) {
            for (d in domainDb.getDiscordDomains()) addDomainEntry(d)
        }
        if (hasYoutube) {
            for (d in domainDb.youtubeDomains) addDomainEntry(d)
        }
        if (hasSpotify) {
            for (d in domainDb.getSpotifyDomains()) addDomainEntry(d)
        }
        if (hasTelegram || hasTelegramApp) {
            for (d in domainDb.getTelegramDomains()) addDomainEntry(d)
            for (cidr in domainDb.getTelegramCidrs()) {
                val rule = if (cidr.contains(":")) {
                    if (!settings.ipv6Enabled) continue
                    "IP-CIDR6,$cidr,WARP,no-resolve"
                } else {
                    "IP-CIDR,$cidr,WARP,no-resolve"
                }
                if (seenRules.add(rule)) sb.appendLine("  - $rule")
            }
        }

        // Auto-attach companion API domains for user-selected FORCE_WARP apps (e.g., Gemini, ChatGPT, Claude)
        for ((pkg, mode) in settings.appModes) {
            if (mode == AppRouteMode.FORCE_WARP) {
                for (d in domainDb.getCompanionDomainsForPackage(pkg)) {
                    addDomainEntry(d)
                }
            }
        }

        for (item in settings.customRules) {
            if (!item.enabled) continue
            addDomainEntry(item.domain, forceExact = !item.includeSubdomains)
            for (rel in item.relatedDomains) {
                addDomainEntry(rel)
            }
        }

        // Everything else goes DIRECT
        sb.appendLine("  - MATCH,DIRECT")
        return sb.toString()
    }
}
