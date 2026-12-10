package com.prywarp.android.data

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URL
import java.util.Locale

/**
 * Discovers external media/CDN hostnames referenced by a website's HTML,
 * mirroring PryWarp PC's /api/discover CDN scanner.
 */
object CdnScanner {

    private val URL_HOST_RE = Regex("""https?://([a-zA-Z0-9.-]+\.[a-zA-Z]{2,24})""", RegexOption.IGNORE_CASE)

    private val EXACT_SUBDOMAIN_ONLY_CDNS = setOf(
        "cloudfront.net", "amazonaws.com", "akamaized.net", "akamaihd.net",
        "edgesuite.net", "fastly.net", "fastlylb.net", "azureedge.net",
        "azurefd.net", "windows.net", "b-cdn.net", "bunnycdn.com",
        "imgix.net", "cloudinary.com", "squarespace-cdn.com", "wixstatic.com",
        "awsglobalaccelerator.com", "footprint.net", "hwcdn.net", "llnwi.net",
        "pantheonsite.io",
    )

    private val IGNORED_ROOTS = setOf(
        "google-analytics.com", "googletagmanager.com", "googlesyndication.com",
        "googleadservices.com", "doubleclick.net", "2mdn.net", "facebook.net",
        "criteo.com", "taboola.com", "outbrain.com", "pubmatic.com", "adnxs.com",
        "scorecardresearch.com", "quantserve.com", "amazon-adsystem.com", "adsrvr.org",
        "appsflyer.com", "adjust.com", "sentry.io", "datadoghq.com", "newrelic.com",
        "hotjar.com", "clarity.ms", "cookielaw.org", "onetrust.com", "cookiebot.com",
        "google.com", "googleapis.com", "gstatic.com", "googleusercontent.com",
        "cloudflare.com", "w3.org", "schema.org", "ogp.me", "xmlns.com",
        "yandex.ru", "yandex.net", "vk.com", "mail.ru", "apple.com", "microsoft.com",
    )

    suspend fun discoverForDomain(
        domain: String,
        useLocalSocks: Boolean,
        domainDb: DomainDatabase,
    ): List<String> = withContext(Dispatchers.IO) {
        val root = DomainDatabase.extractRootDomain(domain) ?: return@withContext emptyList()
        val found = LinkedHashSet<String>()

        // Always merge offline bundle first
        found.addAll(domainDb.expandRelatedDomains(root))

        var conn: HttpURLConnection? = null
        try {
            val url = URL("https://$root/")
            val proxy = if (useLocalSocks) {
                Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", MihomoConfigBuilder.LOCAL_SOCKS_PORT))
            } else {
                Proxy.NO_PROXY
            }
            conn = (url.openConnection(proxy) as HttpURLConnection).apply {
                connectTimeout = 7_000
                readTimeout = 7_000
                instanceFollowRedirects = true
                setRequestProperty(
                    "User-Agent",
                    "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Mobile Safari/537.36"
                )
                setRequestProperty("Accept", "text/html,application/xhtml+xml")
            }
            if (conn.responseCode in 200..399) {
                val html = BufferedReader(InputStreamReader(conn.inputStream, Charsets.UTF_8)).use { reader ->
                    val buf = CharArray(128 * 1024)
                    val read = reader.read(buf)
                    if (read > 0) String(buf, 0, read) else ""
                }
                for (match in URL_HOST_RE.findAll(html)) {
                    val rawHost = match.groupValues[1].lowercase(Locale.US)
                    val cleanHost = DomainDatabase.normalizeHostname(rawHost) ?: continue
                    val hostRoot = DomainDatabase.extractRootDomain(cleanHost) ?: continue
                    if (hostRoot == root || hostRoot in IGNORED_ROOTS) continue
                    if (hostRoot in EXACT_SUBDOMAIN_ONLY_CDNS) {
                        if (cleanHost != hostRoot) found.add("=$cleanHost")
                    } else if (
                        cleanHost.contains("cdn") ||
                        cleanHost.contains("static") ||
                        cleanHost.contains("media") ||
                        cleanHost.contains("img") ||
                        cleanHost.contains("video") ||
                        cleanHost.contains("stream") ||
                        cleanHost.contains("assets") ||
                        cleanHost.contains("edge")
                    ) {
                        found.add(hostRoot)
                    }
                }
            }
        } catch (_: Throwable) {
            // Return whatever offline bundle had
        } finally {
            conn?.disconnect()
        }
        found.take(32)
    }
}
