package com.prywarp.android

import com.prywarp.android.data.AiDnsCatalog
import com.prywarp.android.data.AiDnsProvider
import com.prywarp.android.data.AppRouteMode
import com.prywarp.android.data.AwgProfile
import com.prywarp.android.data.DomainDatabase
import com.prywarp.android.data.MasqueAccount
import com.prywarp.android.data.MihomoConfigBuilder
import com.prywarp.android.data.PryWarpSettings
import com.prywarp.android.data.RuleItem
import com.prywarp.android.data.WarpAccount
import com.prywarp.android.data.WarpRegistrar
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class PryWarpUnitTest {

    private fun hexToBytes(hex: String): ByteArray {
        val clean = hex.replace(" ", "")
        return ByteArray(clean.length / 2) { i ->
            clean.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
    }

    private fun bytesToHex(bytes: ByteArray): String =
        bytes.joinToString("") { "%02x".format(it) }

    @Test
    fun testX25519Rfc7748OfficialTestVector() {
        // Official RFC 7748 Section 6.1 test vector #1
        val scalar = hexToBytes("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4")
        val uCoord = hexToBytes("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")
        val expected = "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"

        val actual = WarpRegistrar.x25519ScalarMult(scalar, uCoord)
        assertEquals(expected, bytesToHex(actual))

        // Official RFC 7748 Section 6.1 Alice basepoint keygen test vector
        val alicePriv = hexToBytes("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
        val basepoint = ByteArray(32).apply { this[0] = 9 }
        val expectedPub = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
        val alicePub = WarpRegistrar.x25519ScalarMult(alicePriv, basepoint)
        assertEquals(expectedPub, bytesToHex(alicePub))
    }

    @Test
    fun testDomainNormalizationAndRootExtraction() {
        assertEquals("twitch.tv", DomainDatabase.extractRootDomain("https://www.twitch.tv/directory/following"))
        assertEquals("youtube.com", DomainDatabase.extractRootDomain("*.music.youtube.com:443/watch"))
        assertEquals("spotify.com", DomainDatabase.extractRootDomain("open.spotify.com"))
        assertEquals("site.co.uk", DomainDatabase.extractRootDomain("sub.site.co.uk"))
        assertNull(DomainDatabase.extractRootDomain("localhost"))
        assertNull(DomainDatabase.extractRootDomain("192.168.1.1"))
        assertNull(DomainDatabase.extractRootDomain("10.0.0.1"))
        assertNull(DomainDatabase.extractRootDomain("not a domain"))
    }

    @Test
    fun testOfflineDomainBundlesAssetIntegrity() {
        val assetFile = File("src/main/assets/domain_bundles.json")
        assertTrue("domain_bundles.json must exist", assetFile.exists())
        val json = JSONObject(assetFile.readText(Charsets.UTF_8))
        val bundles = json.getJSONArray("bundles")
        assertTrue("Expected >= 250 service bundles, got ${bundles.length()}", bundles.length() >= 250)

        val yt = json.getJSONArray("youtubeDomains")
        assertEquals(12, yt.length())

        // Verify Twitch 27 CloudFront VODs + Spotify + Telegram exist in asset
        val rawText = assetFile.readText(Charsets.UTF_8)
        assertTrue(rawText.contains("spotify.com"))
        assertTrue(rawText.contains("scdn.co"))
        assertTrue(rawText.contains("telegram.org"))
        assertTrue(rawText.contains("d2nvs31859zcd8.cloudfront.net"))
    }

    @Test
    fun testCleanDefaultsRecommendedOrderAndExpandedEndpointPool() {
        // Public v1.0.0 starts with ZERO pre-enabled sites and autoUpdateCheck ON
        val defaults = PryWarpSettings()
        assertFalse(defaults.discordEnabled)
        assertFalse(defaults.youtubeEnabled)
        assertFalse(defaults.telegramEnabled)
        assertFalse(defaults.spotifyEnabled)
        assertTrue(defaults.customRules.isEmpty())
        assertTrue(defaults.autoUpdateCheck)
        assertEquals(AwgProfile.AUTO, defaults.awgProfile)

        // Clean recommended list (24 popular clean services — no restricted sites; user can add any domain manually):
        val recs = DomainDatabase.RECOMMENDED_SERVICES.map { it.domain }
        assertEquals(24, recs.size)
        assertEquals("chatgpt.com", recs[0])
        assertEquals("twitch.tv", recs[1])
        assertEquals("spotify.com", recs[2])
        assertEquals("gemini.google.com", recs[3])
        assertEquals("claude.ai", recs[4])
        assertFalse(recs.contains("telegram.org"))
        assertFalse(recs.contains("youtube.com"))
        assertFalse(recs.contains("discord.com"))
        assertFalse(recs.contains("soundcloud.com"))

        assertTrue(DomainDatabase.DISCORD_DOMAINS.contains("discord.com"))
        assertTrue(DomainDatabase.SPOTIFY_DOMAINS.contains("spotify.com"))
        assertTrue(DomainDatabase.SPOTIFY_DOMAINS.contains("=audio-ak-spotify-com.akamaized.net"))
        assertTrue(DomainDatabase.TELEGRAM_CIDRS.contains("149.154.160.0/20"))
        assertTrue(DomainDatabase.TELEGRAM_CIDRS.size >= 10)
        // Verify Gemini & alternative clients (Telegram web/AyuGram, YouTube ReVanced/Music, Spotify Lite) map companion domains
        val geminiDomains = DomainDatabase.APP_COMPANION_DOMAINS["com.google.android.apps.bard"].orEmpty()
        assertTrue(geminiDomains.contains("gemini.google.com"))
        assertTrue(geminiDomains.contains("generativelanguage.googleapis.com"))
        assertTrue(DomainDatabase.APP_COMPANION_DOMAINS["org.telegram.messenger.web"].orEmpty().contains("telegram.org"))
        assertTrue(DomainDatabase.APP_COMPANION_DOMAINS["com.radolyn.ayugram"].orEmpty().contains("t.me"))
        assertTrue(DomainDatabase.APP_COMPANION_DOMAINS["app.revanced.android.youtube"].orEmpty().contains("googlevideo.com"))
        assertTrue(DomainDatabase.APP_COMPANION_DOMAINS["com.spotify.lite"].orEmpty().contains("scdn.co"))
        // Verify quick suggestions contain no restricted social networks
        assertFalse(DomainDatabase.QUICK_SUGGESTIONS.contains("instagram.com"))
        assertFalse(DomainDatabase.QUICK_SUGGESTIONS.contains("x.com"))
        // Curated 24-node WARP pool (1 active peer per session -> zero roaming conflict & minimal battery)
        assertEquals(24, MihomoConfigBuilder.AWG_ENDPOINTS.size)
        assertEquals("162.159.192.10" to 880, MihomoConfigBuilder.AWG_ENDPOINTS[0])
        assertEquals("188.114.97.45" to 878, MihomoConfigBuilder.AWG_ENDPOINTS[1])
        assertEquals("188.114.96.1" to 500, MihomoConfigBuilder.AWG_ENDPOINTS[2])
        assertEquals(1, MihomoConfigBuilder.ACTIVE_WINDOW_SIZE)
        assertEquals(9000, MihomoConfigBuilder.LOCAL_TUN_MTU)
        assertEquals(4, AwgProfile.rotationOrder.size)
        assertEquals(AwgProfile.TURBO, AwgProfile.rotationOrder[0])
        assertEquals(AwgProfile.DNS, AwgProfile.rotationOrder[1])
        assertTrue(AwgProfile.MASQUE_H2.isMasque)
        assertEquals(AwgProfile.DNS, AwgProfile.fromKey("quic"))
        assertTrue(AwgProfile.MASQUE_H3.isMasque)
        assertEquals("h3", AwgProfile.MASQUE_H3.masqueNetwork)
        assertEquals(25, MihomoConfigBuilder.AWG_KEEPALIVE_SECONDS)
        // Dead 162.159.198.1 must NOT be in H2 pool, while both .2 and .1 are in H3 pool
        assertFalse(MihomoConfigBuilder.MASQUE_H2_ENDPOINTS.any { it.first == "162.159.198.1" })
        assertTrue(MihomoConfigBuilder.MASQUE_H2_ENDPOINTS.any { it.first == "162.159.198.2" })
        assertEquals(2, MihomoConfigBuilder.MASQUE_H3_ENDPOINTS.size)
        assertEquals(AiDnsProvider.OFF, defaults.aiDnsProvider)
        assertFalse(defaults.aiDnsOnlyMode)
        assertTrue(AiDnsCatalog.DEFAULT_ENABLED_IDS.contains("chatgpt"))
        assertTrue(AiDnsCatalog.DEFAULT_ENABLED_IDS.contains("gemini"))
        assertTrue(AiDnsCatalog.DEFAULT_ENABLED_IDS.contains("claude"))
        assertFalse(AiDnsCatalog.SERVICES.any { it.id == "grok" })
        assertFalse(AiDnsCatalog.DEFAULT_ENABLED_IDS.contains("grok"))
        // All 11 built-in AI DNS / SNI-proxy providers synced with dns-switcher-ai-plus (Comss removed; legacy "comss" migrates to AUTO)
        val builtinProviders = AiDnsProvider.entries.filter {
            it != AiDnsProvider.OFF && it != AiDnsProvider.AUTO && it != AiDnsProvider.CUSTOM
        }
        assertEquals(11, builtinProviders.size)
        assertEquals(AiDnsProvider.AUTO, AiDnsProvider.fromKey("comss"))
        assertEquals("https://dns.geodema.love/dns-query", AiDnsProvider.GEODEMA.url)
        assertEquals("https://free.pereval.top/dns-query", AiDnsProvider.PEREVAL.url)
        assertEquals("https://dns.magicdns.ru/dns-query", AiDnsProvider.MAGIC.url)
        assertEquals("31.31.207.68", AiDnsProvider.WEBSHIFT.url)
        assertTrue(AiDnsProvider.GEOHIDE_RU.url.startsWith("sni://"))
        assertTrue(AiDnsProvider.GEOHIDE_EU.url.startsWith("sni://"))
        assertTrue(AiDnsProvider.GEOHIDE_US.url.startsWith("sni://"))
    }

    @Test
    fun testCandidateProbeYamlHasNoTunAndSupportsMasqueH3() {
        val wg = WarpAccount("id", "priv", "pub", "peer", "172.16.0.2", "fd01::2", listOf(1, 2, 3), "")
        val mq = MasqueAccount("mpriv", "mpeer", "172.16.0.2", "fd01::2", "")

        val awgProbe = MihomoConfigBuilder.buildCandidateProbeYaml(wg, null, AwgProfile.TURBO, 0)
        assertFalse("Candidate probe YAML must not declare tun:", awgProbe.contains("\ntun:"))
        assertTrue(awgProbe.contains("persistent-keepalive: 25"))
        assertTrue(awgProbe.contains("mode: mips"))

        val h3Probe = MihomoConfigBuilder.buildCandidateProbeYaml(null, mq, AwgProfile.MASQUE_H3, 0)
        assertFalse(h3Probe.contains("\ntun:"))
        assertTrue(h3Probe.contains("type: masque"))
        assertTrue(h3Probe.contains("network: h3"))
        // Must NOT use MIPS on MASQUE (mihomo #3325 long-stream stall safety)
        assertFalse(h3Probe.contains("mode: mips"))
    }

    @Test
    fun testUpdateCheckerParsingAndSemver() {
        val parsed = com.prywarp.android.data.UpdateChecker.parseOwnerRepo("https://github.com/pryanus/PryWarp-WARP-for-Android")
        assertEquals("pryanus" to "PryWarp-WARP-for-Android", parsed)
        assertEquals(1, com.prywarp.android.data.UpdateChecker.compareSemver("v1.0.1", "1.0.0"))
        assertEquals(0, com.prywarp.android.data.UpdateChecker.compareSemver("v1.0.0", "1.0.0"))
        assertEquals(-1, com.prywarp.android.data.UpdateChecker.compareSemver("1.0.0", "1.1.0"))

        assertTrue(com.prywarp.android.data.UpdateChecker.isAllowedDownloadUrl("https://github.com/pryanus/PryWarp-WARP-for-Android/releases/download/v1.0.6/app.apk"))
        assertTrue(com.prywarp.android.data.UpdateChecker.isAllowedDownloadUrl("https://release-assets.githubusercontent.com/github-production-release-asset/123.apk"))
        assertFalse(com.prywarp.android.data.UpdateChecker.isAllowedDownloadUrl("http://github.com/evil.apk"))
        assertFalse(com.prywarp.android.data.UpdateChecker.isAllowedDownloadUrl("https://evil.example.com/app.apk"))

        val sampleBody = """
            ### SHA-256
            - `PryWarp-Android-v1.0.5-arm64.apk`: `d23a8aeb58e7d955f4fc6fe06e72eda8bdfda3f2f2faf140725f2086777dd619`
            - `PryWarp-Android-v1.0.5-universal.apk`: `08f2c64de8300eda7a9d3556fa1f9c13eefa7df31083a14c887a1b41efffcfef`
        """.trimIndent()
        assertEquals(
            "d23a8aeb58e7d955f4fc6fe06e72eda8bdfda3f2f2faf140725f2086777dd619",
            com.prywarp.android.data.UpdateChecker.parseExpectedSha256FromReleaseBody(sampleBody, "PryWarp-Android-v1.0.5-arm64.apk"),
        )

        // Verify APK integrity check passes on valid ZIP+SHA256 and catches zero-hole corruption
        val tmpApk = File.createTempFile("prywarp_test_", ".apk")
        try {
            val rng = java.util.Random(42L)
            java.util.zip.ZipOutputStream(tmpApk.outputStream()).use { zos ->
                zos.putNextEntry(java.util.zip.ZipEntry("AndroidManifest.xml"))
                zos.write(ByteArray(2048).also { rng.nextBytes(it) })
                zos.closeEntry()
                zos.putNextEntry(java.util.zip.ZipEntry("classes.dex"))
                zos.write(ByteArray(2048).also { rng.nextBytes(it) })
                zos.closeEntry()
            }
            val goodSha = com.prywarp.android.data.UpdateChecker.computeSha256(tmpApk)
            assertTrue(
                com.prywarp.android.data.UpdateChecker.verifyDownloadedApk(tmpApk, tmpApk.length(), goodSha).isSuccess
            )
            // Corrupt middle bytes with zeros (simulating 3-thread Chrome download bug) -> MUST FAIL!
            val bytes = tmpApk.readBytes()
            for (i in 200 until 400) bytes[i] = 0
            tmpApk.writeBytes(bytes)
            assertTrue(
                com.prywarp.android.data.UpdateChecker.verifyDownloadedApk(tmpApk, bytes.size.toLong(), goodSha).isFailure
            )
        } finally {
            tmpApk.delete()
        }
    }
}
