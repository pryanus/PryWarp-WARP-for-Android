package com.prywarp.android.data

object MihomoConfigBuilder {

    // Curated 24-endpoint Cloudflare WARP pool (all benchmarked live on 4K/media throughput):
    // Proven fastest YouTube/ARN endpoints first (matching v1.0.4 top order), followed by multi-subnet reserve pool.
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

    // Single active WireGuard peer per session (eliminates roaming conflicts & background url-test drain).
    const val ACTIVE_WINDOW_SIZE = 1
    const val LOCAL_TUN_MTU = 9000
    // Keep mobile CGNAT UDP mappings alive across 30-60s carrier timeouts while keeping single-peer sleep ultra-light.
    const val AWG_KEEPALIVE_SECONDS = 25

    // Live-verified MASQUE ingress pools:
    // - H2 (TCP:443): 162.159.198.2:443 verified live (162.159.198.1 returns TLS handshake failure on H2!)
    // - H3 (QUIC UDP:443): both 162.159.198.2 and 162.159.198.1 verified live
    val MASQUE_H2_ENDPOINTS: List<Pair<String, Int>> = listOf(
        "162.159.198.2" to 443,
    )
    val MASQUE_H3_ENDPOINTS: List<Pair<String, Int>> = listOf(
        "162.159.198.2" to 443,
        "162.159.198.1" to 443,
    )
    val MASQUE_SNIS: List<String> = listOf(
        "www.apple.com",
        "ya.ru",
    )

    // Backwards-compatible alias for unit tests
    val MASQUE_ENDPOINTS: List<Pair<String, Int>> = MASQUE_H2_ENDPOINTS

    const val LOCAL_SOCKS_PORT = 10880

    // Local/regional apps & banking domains kept on real IP (bypass FakeIP) in Selected-sites mode
    // so VK, banks, and domestic services never stall or drop sockets when WARP is toggled on.
    val DIRECT_REAL_IP_DOMAINS: List<String> = listOf(
        "vk.com", "vk.me", "vk.ru", "userapi.com", "vk-cdn.net", "vkuservideo.net", "vkuseraudio.net", "mycdn.me", "ok.ru",
        "yandex.ru", "yandex.net", "ya.ru", "yastatic.net", "kinopoisk.ru",
        "sberbank.ru", "tbank.ru", "tinkoff.ru", "alfabank.ru", "vtb.ru", "gosuslugi.ru", "gu-st.ru",
        "ozon.ru", "wildberries.ru", "wb.ru", "avito.ru", "mail.ru", "rutube.ru",
    )

    private fun sanitizeDnsServer(raw: String): String? {
        val s = raw.trim()
        if (s.isBlank()) return null
        if (s.startsWith("sni://", ignoreCase = true)) {
            val ip = s.substring(6).trim()
            if (ip.matches(Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")) &&
                !ip.startsWith("127.") &&
                !ip.startsWith("198.18.") &&
                !ip.startsWith("0.") &&
                !ip.startsWith("10.")
            ) {
                return "sni://$ip"
            }
            return null
        }
        if (s.startsWith("https://", ignoreCase = true) || s.startsWith("tls://", ignoreCase = true)) {
            if (s.contains('\n') || s.contains('\r') || s.contains('"') || s.contains('\'')) return null
            return s
        }
        if (s.matches(Regex("^\\d{1,3}(\\.\\d{1,3}){3}(:\\d{1,5})?$")) &&
            !s.startsWith("127.") &&
            !s.startsWith("198.18.") &&
            !s.startsWith("0.")
        ) {
            return s
        }
        return null
    }

    private fun appendSingleProxySection(
        sb: StringBuilder,
        account: WarpAccount?,
        masqueAccount: MasqueAccount?,
        profile: AwgProfile,
        endpointOffset: Int,
        quarantinedEndpoints: Set<String>,
        wgMtu: Int,
    ): List<String> {
        val proxyNames = mutableListOf<String>()
        if (profile.isMasque) {
            requireNotNull(masqueAccount) { "MASQUE account required for ${profile.key}" }
            val isH3 = profile.masqueNetwork == "h3"
            val pool = if (isH3) MASQUE_H3_ENDPOINTS else MASQUE_H2_ENDPOINTS
            val (srv, port) = pool[Math.floorMod(endpointOffset, pool.size)]
            val sni = MASQUE_SNIS[Math.floorMod(endpointOffset, MASQUE_SNIS.size)]
            val tag = if (isH3) "WARP-H3" else "WARP-H2"
            val pname = "$tag-$srv:$port"
            proxyNames.add(pname)
            sb.appendLine("  - name: \"$pname\"")
            sb.appendLine("    type: masque")
            sb.appendLine("    server: $srv")
            sb.appendLine("    port: $port")
            sb.appendLine("    network: ${profile.masqueNetwork}")
            sb.appendLine("    sni: $sni")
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
            // Keep default gVisor stack on MASQUE (avoids upstream mihomo #3325 long-stream stall on MIPS)
            sb.appendLine("    remote-dns-resolve: true")
            sb.appendLine("    dns: [1.1.1.1, 1.0.0.1]")
        } else {
            requireNotNull(account) { "WARP WireGuard account required for ${profile.key}" }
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
                sb.appendLine("    persistent-keepalive: $AWG_KEEPALIVE_SECONDS")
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
        return proxyNames
    }

    /**
     * Builds a lightweight proxy-only YAML (NO TUN!) for zero-disruption background probing
     * via Prywarpcore.probeProxyYamlJson() so active connections never drop during failover or AWG recovery.
     */
    fun buildCandidateProbeYaml(
        account: WarpAccount?,
        masqueAccount: MasqueAccount?,
        profile: AwgProfile,
        endpointOffset: Int = 0,
        quarantinedEndpoints: Set<String> = emptySet(),
    ): String {
        val sb = StringBuilder(2048)
        val effProfile = if (profile == AwgProfile.AUTO) AwgProfile.TURBO else profile
        sb.appendLine("mixed-port: 0")
        sb.appendLine("allow-lan: false")
        sb.appendLine("mode: rule")
        sb.appendLine("log-level: silent")
        sb.appendLine("ipv6: true")
        sb.appendLine("proxies:")
        val proxyNames = appendSingleProxySection(
            sb = sb,
            account = account,
            masqueAccount = masqueAccount,
            profile = effProfile,
            endpointOffset = endpointOffset,
            quarantinedEndpoints = quarantinedEndpoints,
            wgMtu = 1280,
        )
        sb.appendLine("proxy-groups:")
        sb.appendLine("  - name: WARP")
        sb.appendLine("    type: select")
        sb.appendLine("    proxies:")
        for (pname in proxyNames) {
            sb.appendLine("      - \"$pname\"")
        }
        sb.appendLine("rules:")
        sb.appendLine("  - MATCH,WARP")
        return sb.toString()
    }

    fun buildYaml(
        account: WarpAccount?,
        settings: PryWarpSettings,
        domainDb: DomainDatabase,
        tunFd: Int,
        activeProfile: AwgProfile,
        endpointOffset: Int = 0,
        quarantinedEndpoints: Set<String> = emptySet(),
        masqueAccount: MasqueAccount? = null,
        systemDnsServers: List<String> = emptyList(),
        resolvedAiDnsUrl: String = "",
        dnsOnlyMode: Boolean = false,
    ): String {
        val sb = StringBuilder(16_384)
        val wgMtu = 1280
        val profile = if (activeProfile == AwgProfile.AUTO) AwgProfile.TURBO else activeProfile
        val cleanAiDns = sanitizeDnsServer(resolvedAiDnsUrl)

        sb.appendLine("mixed-port: $LOCAL_SOCKS_PORT")
        sb.appendLine("bind-address: 127.0.0.1")
        sb.appendLine("allow-lan: false")
        sb.appendLine("mode: rule")
        sb.appendLine("log-level: error")
        sb.appendLine("ipv6: true")
        sb.appendLine("find-process-mode: always")
        sb.appendLine("tcp-concurrent: true")
        sb.appendLine("keep-alive-interval: 30")
        sb.appendLine("keep-alive-idle: 120")
        sb.appendLine()

        // Precompute user-selected active domains so fake-ip-filter & AI DNS respect explicit WARP rules
        val activeRuleDomains = settings.customRules
            .filter { it.enabled }
            .map { it.domain.lowercase() }
            .toSet()

        // Active AI DNS domains (only those NOT explicitly forced into WARP when WARP is running)
        val aiDnsDomains: List<String> = if (cleanAiDns != null && settings.aiDnsEnabledServices.isNotEmpty()) {
            val allAi = AiDnsCatalog.domainsForIds(settings.aiDnsEnabledServices)
            if (dnsOnlyMode || !settings.routeAllSites) {
                allAi.filter { dom -> dnsOnlyMode || dom !in activeRuleDomains }
            } else {
                emptyList()
            }
        } else {
            emptyList()
        }

        // Clean active-network DIRECT DNS (prefer active physical network DNS + Yandex DoH fallback,
        // avoiding chaotic cross-interface NXDOMAIN races)
        val cleanSystemDns = systemDnsServers
            .map { it.trim() }
            .filter { ip ->
                ip.matches(Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")) &&
                    !ip.startsWith("127.") &&
                    !ip.startsWith("198.18.") &&
                    !ip.startsWith("0.")
            }
            .distinct()
            .take(2)
        val bootstrapDns = (cleanSystemDns + listOf("77.88.8.8", "8.8.8.8")).distinct()
        val directNameservers = if (cleanSystemDns.isNotEmpty()) {
            (cleanSystemDns + listOf("https://common.dot.dns.yandex.net/dns-query")).distinct()
        } else {
            listOf("77.88.8.8", "https://common.dot.dns.yandex.net/dns-query")
        }

        // Detect GeoHide / SNI-proxy mode ("sni://<ipv4>") vs DoH/DoT/UDP SmartDNS
        val sniProxyIp = if (cleanAiDns != null && cleanAiDns.startsWith("sni://", ignoreCase = true)) {
            cleanAiDns.substring(6)
        } else {
            null
        }
        val useHostsForAi = sniProxyIp != null && aiDnsDomains.isNotEmpty()

        if (useHostsForAi) {
            sb.appendLine("hosts:")
            for (dom in aiDnsDomains) {
                sb.appendLine("  \"+.$dom\": $sniProxyIp")
            }
            sb.appendLine()
        }

        // DNS with FakeIP + targeted AI SmartDNS nameserver-policy (or GeoHide hosts mapping)
        sb.appendLine("dns:")
        sb.appendLine("  enable: true")
        sb.appendLine("  ipv6: false")
        sb.appendLine("  listen: 127.0.0.1:10853")
        sb.appendLine("  enhanced-mode: fake-ip")
        sb.appendLine("  fake-ip-range: 198.18.0.1/16")
        sb.appendLine("  use-hosts: ${if (useHostsForAi) "true" else "false"}")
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
        if (dnsOnlyMode || !settings.routeAllSites) {
            for (dom in DIRECT_REAL_IP_DOMAINS) {
                if (dnsOnlyMode || dom !in activeRuleDomains) {
                    sb.appendLine("    - \"+.$dom\"")
                }
            }
        }
        // AI DNS domains resolve to real SmartDNS IPs directly (bypassing FakeIP)
        for (dom in aiDnsDomains) {
            sb.appendLine("    - \"+.$dom\"")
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
        if (cleanAiDns != null && !useHostsForAi && aiDnsDomains.isNotEmpty()) {
            sb.appendLine("  nameserver-policy:")
            for (dom in aiDnsDomains) {
                sb.appendLine("    \"+.$dom\":")
                sb.appendLine("      - \"$cleanAiDns\"")
            }
        }
        sb.appendLine()

        // TLS / HTTP / QUIC SNI sniffer catches apps that bypass system DNS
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

        if (dnsOnlyMode) {
            // Pure Smart AI DNS Switcher mode: zero WARP overhead, all traffic DIRECT with SmartDNS resolution!
            // Reject QUIC (UDP:443) on SmartDNS AI domains so apps/browsers immediately use TCP:443 SNI-proxy (no QUIC stalls).
            sb.appendLine("rules:")
            for (dom in aiDnsDomains) {
                sb.appendLine("  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,$dom)),REJECT")
            }
            sb.appendLine("  - MATCH,DIRECT")
            return sb.toString()
        }

        // Proxies: single clean active peer (AWG or MASQUE H3/H2)
        sb.appendLine("proxies:")
        val proxyNames = appendSingleProxySection(
            sb = sb,
            account = account,
            masqueAccount = masqueAccount,
            profile = profile,
            endpointOffset = endpointOffset,
            quarantinedEndpoints = quarantinedEndpoints,
            wgMtu = wgMtu,
        )
        sb.appendLine()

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
        sb.appendLine("  - DOMAIN-SUFFIX,local,DIRECT")
        sb.appendLine("  - DOMAIN-SUFFIX,lan,DIRECT")
        sb.appendLine("  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve")
        sb.appendLine("  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve")
        sb.appendLine("  - IP-CIDR,169.254.0.0/16,DIRECT,no-resolve")
        sb.appendLine("  - IP-CIDR,172.16.0.0/12,DIRECT,no-resolve")
        sb.appendLine("  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve")
        sb.appendLine("  - IP-CIDR,100.64.0.0/10,DIRECT,no-resolve")

        // Force video streams off QUIC (UDP:443) onto fast HTTP/2 TCP + BBR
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
        // SmartDNS SNI-proxies work over TCP:443 (TLS/HTTP2) and drop QUIC UDP:443 -> reject UDP:443 for AI DNS domains
        if (!settings.routeAllSites && aiDnsDomains.isNotEmpty()) {
            for (dom in aiDnsDomains) {
                sb.appendLine("  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,$dom)),REJECT")
            }
        }

        if (settings.routeAllSites) {
            sb.appendLine("  - MATCH,WARP")
            return sb.toString()
        }

        // Per-App FORCE_WARP rules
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

        // Domain & IP rules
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

        sb.appendLine("  - MATCH,DIRECT")
        return sb.toString()
    }
}
