package com.prywarp.android.data

object MihomoConfigBuilder {

    // Curated 20-endpoint Cloudflare WARP pool:
    // Top 12 prioritize verified European-exit (ARN/FRA) branches with full media & 4K throughput,
    // followed by 8 multi-subnet reserve cushion nodes for regional ISP diversity.
    val AWG_ENDPOINTS: List<Pair<String, Int>> = listOf(
        "188.114.96.191" to 859,
        "188.114.97.66" to 880,
        "162.159.192.18" to 928,
        "188.114.96.3" to 878,
        "188.114.97.170" to 854,
        "188.114.97.1" to 894,
        "8.39.125.4" to 854,
        "188.114.96.1" to 500,
        "188.114.97.12" to 939,
        "162.159.192.8" to 500,
        "162.159.192.1" to 894,
        "8.39.125.10" to 894,
        // Reserve multi-subnet cushion
        "162.159.195.2" to 500,
        "162.159.195.15" to 894,
        "162.159.193.5" to 4500,
        "188.114.98.224" to 939,
        "188.114.99.224" to 1002,
        "8.6.112.4" to 500,
        "8.34.70.4" to 894,
        "8.35.211.4" to 939,
    )

    val MASQUE_ENDPOINTS: List<Pair<String, Int>> = listOf(
        "162.159.198.2" to 443,
        "162.159.198.1" to 443,
    )

    const val LOCAL_SOCKS_PORT = 10880

    fun buildYaml(
        account: WarpAccount,
        settings: PryWarpSettings,
        domainDb: DomainDatabase,
        tunFd: Int,
        activeProfile: AwgProfile,
        endpointOffset: Int = 0,
        quarantinedEndpoints: Set<String> = emptySet(),
        masqueAccount: MasqueAccount? = null,
    ): String {
        val sb = StringBuilder(16_384)
        // Always use automatic optimal MTU 1280 (zero IPv4/LTE fragmentation, identical to PC PryWarp)
        val mtu = 1280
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
        sb.appendLine("keep-alive-interval: 15")
        sb.appendLine("keep-alive-idle: 60")
        sb.appendLine()

        // DNS with FakeIP so every domain resolves instantly and routes accurately by hostname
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
        sb.appendLine("  default-nameserver:")
        sb.appendLine("    - 77.88.8.8")
        sb.appendLine("    - 1.1.1.1")
        sb.appendLine("    - 8.8.8.8")
        sb.appendLine("  proxy-server-nameserver:")
        sb.appendLine("    - 77.88.8.8")
        sb.appendLine("    - 1.1.1.1")
        sb.appendLine("    - 8.8.8.8")
        sb.appendLine("  nameserver:")
        sb.appendLine("    - 77.88.8.8")
        sb.appendLine("    - 1.1.1.1")
        sb.appendLine("    - 8.8.8.8")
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

        // Native Android VpnService TUN FD (gVisor stack in userspace, zero root)
        sb.appendLine("tun:")
        sb.appendLine("  enable: true")
        sb.appendLine("  stack: gvisor")
        sb.appendLine("  file-descriptor: $tunFd")
        sb.appendLine("  mtu: $mtu")
        sb.appendLine("  auto-route: false")
        sb.appendLine("  auto-detect-interface: false")
        sb.appendLine("  strict-route: false")
        sb.appendLine("  dns-hijack:")
        sb.appendLine("    - any:53")
        sb.appendLine("    - tcp://any:53")
        sb.appendLine()

        // Proxies: either MASQUE HTTP/2 Plan B (TCP:443) or curated AmneziaWG 1.5 UDP pool
        sb.appendLine("proxies:")
        val proxyNames = mutableListOf<String>()
        if (profile.isMasque && masqueAccount != null) {
            for ((srv, port) in MASQUE_ENDPOINTS) {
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
                sb.appendLine("    mtu: $mtu")
                sb.appendLine("    remote-dns-resolve: true")
                sb.appendLine("    dns: [1.1.1.1, 1.0.0.1]")
            }
        } else {
            val n = AWG_ENDPOINTS.size
            val rotated = List(n) { i -> AWG_ENDPOINTS[(endpointOffset + i) % n] }
            val filtered = rotated.filterNot { (srv, port) -> "$srv:$port" in quarantinedEndpoints }
            val activePool = if (filtered.size >= 4) filtered else rotated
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
                    // Inside encrypted WARP tunnel, Cloudflare IPv6 egress is faster & less throttled on video (same as PC PryWarp)
                    sb.appendLine("    ipv6: ${account.ip6}")
                    sb.appendLine("    ip-version: ipv6-prefer")
                } else {
                    sb.appendLine("    ip-version: ipv4")
                }
                sb.appendLine("    private-key: \"${account.privateKey}\"")
                sb.appendLine("    public-key: \"${account.peerPublicKey}\"")
                sb.appendLine("    reserved: $reservedStr")
                sb.appendLine("    udp: true")
                sb.appendLine("    mtu: $mtu")
                sb.appendLine("    persistent-keepalive: 20")
                sb.appendLine("    remote-dns-resolve: true")
                sb.appendLine("    dns: [1.1.1.1, 1.0.0.1]")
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

        // Test REAL end-to-end media reachability (youtube.com/generate_204, identical to PC PryWarp):
        // automatically eliminates dead local-colo (DME) nodes and locks onto the fastest European node!
        sb.appendLine("proxy-groups:")
        sb.appendLine("  - name: WARP")
        sb.appendLine("    type: url-test")
        sb.appendLine("    url: \"https://www.youtube.com/generate_204\"")
        sb.appendLine("    expected-status: 204")
        sb.appendLine("    interval: 90")
        sb.appendLine("    timeout: 3500")
        sb.appendLine("    max-failed-times: 2")
        sb.appendLine("    tolerance: 70")
        sb.appendLine("    lazy: false")
        sb.appendLine("    proxies:")
        for (pname in proxyNames) {
            sb.appendLine("      - \"$pname\"")
        }
        sb.appendLine()

        // Detect which major services the user explicitly enabled (either via customRules or legacy flags)
        val activeRuleDomains = settings.customRules
            .filter { it.enabled }
            .map { it.domain.lowercase() }
            .toSet()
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

        // Force video streams off QUIC (UDP:443) onto fast HTTP/2 TCP when video streaming is routed,
        // preventing UDP-in-UDP double-encapsulation stalls while keeping voice UDP intact.
        if (settings.routeAllSites || hasYoutube) {
            sb.appendLine("  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,googlevideo.com)),REJECT")
            sb.appendLine("  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,youtube.com)),REJECT")
            sb.appendLine("  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,ytimg.com)),REJECT")
            sb.appendLine("  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,ggpht.com)),REJECT")
            sb.appendLine("  - AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX,youtu.be)),REJECT")
            sb.appendLine("  - AND,((NETWORK,UDP),(DST-PORT,443),(PROCESS-NAME,com.google.android.youtube)),REJECT")
            sb.appendLine("  - AND,((NETWORK,UDP),(DST-PORT,443),(PROCESS-NAME,app.revanced.android.youtube)),REJECT")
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
        if (hasTwitch) addAutoPackages(listOf("tv.twitch.android.app"))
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
        if (hasTelegram) {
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
