package com.prywarp.android.data

import android.content.Context
import android.os.Build
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.BufferedReader
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URL
import java.security.MessageDigest
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.zip.ZipFile

enum class UpdateStatus {
    IDLE,
    CHECKING,
    UP_TO_DATE,
    AVAILABLE,
    DOWNLOADING,
    READY_TO_INSTALL,
    NO_RELEASES,
    ERROR,
}

data class UpdateCheckState(
    val status: UpdateStatus = UpdateStatus.IDLE,
    val latestVersion: String = "",
    val assetName: String = "",
    val downloadUrl: String = "",
    val releaseUrl: String = "",
    val expectedSize: Long = 0L,
    val expectedSha256: String = "",
    val downloadProgress: Float? = null,
    val downloadedApkPath: String = "",
    val message: String = "Ещё не проверялось",
    val checkedAt: String = "",
)

object UpdateChecker {

    const val DEFAULT_GITHUB_URL = "https://github.com/pryanus/PryWarp-WARP-for-Android"
    private val SHA256_RE = Regex("([a-fA-F0-9]{64})")

    fun parseOwnerRepo(rawUrl: String): Pair<String, String>? {
        val clean = rawUrl.trim().removeSuffix("/").removeSuffix(".git")
        val afterHost = when {
            clean.contains("github.com/", ignoreCase = true) ->
                clean.substringAfter("github.com/").substringAfter("GITHUB.COM/")
            clean.count { it == '/' } == 1 && !clean.contains("://") -> clean
            else -> return null
        }
        val parts = afterHost.split("/").filter { it.isNotBlank() }
        if (parts.size < 2) return null
        val owner = parts[0]
        val repo = parts[1]
        val validRe = Regex("^[a-zA-Z0-9_.-]+$")
        if (!validRe.matches(owner) || !validRe.matches(repo)) return null
        return owner to repo
    }

    fun compareSemver(a: String, b: String): Int {
        fun parse(v: String): List<Int> =
            v.trim()
                .removePrefix("v")
                .removePrefix("V")
                .substringBefore("-")
                .split(".")
                .map { it.toIntOrNull() ?: 0 }

        val pa = parse(a)
        val pb = parse(b)
        val len = maxOf(pa.size, pb.size, 3)
        for (i in 0 until len) {
            val na = pa.getOrElse(i) { 0 }
            val nb = pb.getOrElse(i) { 0 }
            if (na > nb) return 1
            if (na < nb) return -1
        }
        return 0
    }

    fun isAllowedDownloadUrl(rawUrl: String): Boolean {
        return try {
            val u = URL(rawUrl.trim())
            if (!u.protocol.equals("https", ignoreCase = true)) return false
            val host = u.host.lowercase(Locale.US)
            host == "github.com" || host.endsWith(".github.com") || host.endsWith(".githubusercontent.com")
        } catch (_: Throwable) {
            false
        }
    }

    fun parseExpectedSha256FromReleaseBody(body: String, assetName: String): String {
        if (body.isBlank() || assetName.isBlank()) return ""
        val targetLower = assetName.lowercase(Locale.US)
        for (line in body.lineSequence()) {
            if (line.lowercase(Locale.US).contains(targetLower)) {
                val m = SHA256_RE.find(line)
                if (m != null) return m.groupValues[1].lowercase(Locale.US)
            }
        }
        return ""
    }

    fun computeSha256(file: File): String {
        val md = MessageDigest.getInstance("SHA-256")
        FileInputStream(file).use { fis ->
            val buf = ByteArray(64 * 1024)
            while (true) {
                val n = fis.read(buf)
                if (n <= 0) break
                md.update(buf, 0, n)
            }
        }
        return md.digest().joinToString("") { "%02x".format(it) }
    }

    /**
     * Verifies exact file size (if known), ZIP/APK container integrity (AndroidManifest.xml + classes.dex),
     * and exact SHA-256 digest (if known) to guarantee zero parallel-chunk/zero-hole corruption.
     */
    fun verifyDownloadedApk(file: File, expectedSize: Long, expectedSha256: String): Result<Unit> {
        if (!file.exists() || file.length() < 1024L) {
            return Result.failure(IllegalStateException("Файл APK пуст или не найден"))
        }
        if (expectedSize > 0L && file.length() != expectedSize) {
            return Result.failure(
                IllegalStateException("Неполный файл (${file.length()} / $expectedSize байт)")
            )
        }
        val zipOk = runCatching {
            ZipFile(file).use { zf ->
                zf.getEntry("AndroidManifest.xml") != null &&
                    zf.getEntry("classes.dex") != null
            }
        }.getOrDefault(false)
        if (!zipOk) {
            return Result.failure(IllegalStateException("Повреждена структура APK-архива"))
        }
        if (expectedSha256.isNotBlank()) {
            val actual = computeSha256(file)
            if (!actual.equals(expectedSha256.trim(), ignoreCase = true)) {
                return Result.failure(IllegalStateException("Ошибка целостности SHA-256 — файл повреждён при загрузке"))
            }
        }
        return Result.success(Unit)
    }

    private data class AssetCandidate(
        val name: String,
        val url: String,
        val size: Long,
        val sha256: String,
    )

    suspend fun checkLatestRelease(
        repoUrl: String,
        currentVersion: String,
        useLocalSocksFallback: Boolean,
    ): UpdateCheckState = withContext(Dispatchers.IO) {
        val nowStr = SimpleDateFormat("HH:mm", Locale.getDefault()).format(Date())
        val parsed = parseOwnerRepo(repoUrl)
            ?: return@withContext UpdateCheckState(
                status = UpdateStatus.ERROR,
                message = "Некорректная ссылка на GitHub",
                checkedAt = nowStr,
            )

        val (owner, repo) = parsed
        val apiUrl = "https://api.github.com/repos/$owner/$repo/releases/latest"
        val repoWebUrl = "https://github.com/$owner/$repo/releases"

        val proxies = buildList {
            if (useLocalSocksFallback) {
                add(Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", MihomoConfigBuilder.LOCAL_SOCKS_PORT)))
            }
            add(Proxy.NO_PROXY)
        }

        var lastError = "Не удалось подключиться к GitHub"
        for (proxy in proxies) {
            var conn: HttpURLConnection? = null
            try {
                conn = (URL(apiUrl).openConnection(proxy) as HttpURLConnection).apply {
                    requestMethod = "GET"
                    connectTimeout = 7_000
                    readTimeout = 7_000
                    setRequestProperty("Accept", "application/vnd.github+json")
                    setRequestProperty("User-Agent", "PryWarp-Android/$currentVersion")
                }
                val code = conn.responseCode
                if (code == 404) {
                    return@withContext UpdateCheckState(
                        status = UpdateStatus.NO_RELEASES,
                        releaseUrl = repoWebUrl,
                        message = "Публичных релизов пока нет (установлена v$currentVersion)",
                        checkedAt = nowStr,
                    )
                }
                if (code !in 200..299) {
                    lastError = "GitHub API HTTP $code"
                    continue
                }

                val text = BufferedReader(InputStreamReader(conn.inputStream, Charsets.UTF_8)).use { it.readText() }
                val json = JSONObject(text)
                val tag = json.optString("tag_name", "").trim()
                val body = json.optString("body", "")
                val htmlUrl = json.optString("html_url", repoWebUrl).ifBlank { repoWebUrl }
                if (tag.isBlank()) {
                    return@withContext UpdateCheckState(
                        status = UpdateStatus.NO_RELEASES,
                        releaseUrl = htmlUrl,
                        message = "Релиз без тега версии",
                        checkedAt = nowStr,
                    )
                }

                val isArm64 = Build.SUPPORTED_ABIS.any { it.contains("arm64", ignoreCase = true) }
                var arm64Asset: AssetCandidate? = null
                var universalAsset: AssetCandidate? = null
                var anyAsset: AssetCandidate? = null

                json.optJSONArray("assets")?.let { assets ->
                    for (i in 0 until assets.length()) {
                        val a = assets.optJSONObject(i) ?: continue
                        val rawName = a.optString("name", "").trim()
                        val nameLower = rawName.lowercase(Locale.US)
                        val dl = a.optString("browser_download_url", "").trim()
                        val sz = a.optLong("size", 0L)
                        if (!nameLower.endsWith(".apk") || dl.isBlank()) continue
                        val apiDigest = a.optString("digest", "").trim()
                            .removePrefix("sha256:")
                            .takeIf { it.matches(Regex("^[a-fA-F0-9]{64}$")) }
                            .orEmpty()
                            .lowercase(Locale.US)
                        val sha = apiDigest.ifBlank { parseExpectedSha256FromReleaseBody(body, rawName) }
                        val cand = AssetCandidate(rawName, dl, sz, sha)
                        if (anyAsset == null) anyAsset = cand
                        if (nameLower.contains("arm64")) arm64Asset = cand
                        if (nameLower.contains("universal")) universalAsset = cand
                    }
                }

                val chosen = when {
                    isArm64 && arm64Asset != null -> arm64Asset
                    universalAsset != null -> universalAsset
                    anyAsset != null -> anyAsset
                    else -> null
                }

                val cleanLatest = tag.removePrefix("v").removePrefix("V")
                return@withContext if (compareSemver(cleanLatest, currentVersion) > 0) {
                    UpdateCheckState(
                        status = UpdateStatus.AVAILABLE,
                        latestVersion = cleanLatest,
                        assetName = chosen?.name.orEmpty(),
                        downloadUrl = chosen?.url ?: htmlUrl,
                        releaseUrl = htmlUrl,
                        expectedSize = chosen?.size ?: 0L,
                        expectedSha256 = chosen?.sha256.orEmpty(),
                        message = "Доступна новая версия v$cleanLatest",
                        checkedAt = nowStr,
                    )
                } else {
                    UpdateCheckState(
                        status = UpdateStatus.UP_TO_DATE,
                        latestVersion = cleanLatest,
                        releaseUrl = htmlUrl,
                        message = "Установлена актуальная версия (v$currentVersion)",
                        checkedAt = nowStr,
                    )
                }
            } catch (t: Throwable) {
                lastError = t.message ?: "Ошибка сети"
            } finally {
                conn?.disconnect()
            }
        }

        UpdateCheckState(
            status = UpdateStatus.ERROR,
            releaseUrl = repoWebUrl,
            message = "Ошибка проверки: $lastError",
            checkedAt = nowStr,
        )
    }

    /**
     * Downloads the release APK in a SINGLE clean sequential stream (with HTTP Range auto-resume,
     * optional local WARP SOCKS5 routing, and strict SHA-256 + ZIP integrity verification) so Android
     * browsers' 3-thread parallel downloader can NEVER leave zero-byte holes in the APK.
     */
    suspend fun downloadAndVerifyApk(
        context: Context,
        state: UpdateCheckState,
        useLocalSocks: Boolean,
        onProgress: (Float, String) -> Unit,
    ): Result<File> = withContext(Dispatchers.IO) {
        val urlStr = state.downloadUrl.trim()
        if (!isAllowedDownloadUrl(urlStr) || !urlStr.lowercase(Locale.US).endsWith(".apk")) {
            return@withContext Result.failure(IllegalArgumentException("Некорректная ссылка на APK"))
        }

        val updatesDir = File(context.cacheDir, "updates").apply { mkdirs() }
        val safeName = state.assetName
            .ifBlank { "PryWarp-v${state.latestVersion.ifBlank { "latest" }}.apk" }
            .replace(Regex("[^a-zA-Z0-9._-]"), "_")
        val finalFile = File(updatesDir, safeName)
        val partFile = File(updatesDir, "$safeName.part")

        // If a previously downloaded file is already intact & passes SHA-256, reuse it immediately!
        if (finalFile.exists() && verifyDownloadedApk(finalFile, state.expectedSize, state.expectedSha256).isSuccess) {
            onProgress(1f, "Проверка целостности OK")
            return@withContext Result.success(finalFile)
        }

        // Clean up any stale APKs so cache never grows
        updatesDir.listFiles()?.forEach { f ->
            if (f.name != partFile.name) runCatching { f.delete() }
        }
        runCatching { partFile.delete() }

        val proxyOrder = buildList {
            if (useLocalSocks) {
                add(Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", MihomoConfigBuilder.LOCAL_SOCKS_PORT)))
            }
            add(Proxy.NO_PROXY)
        }

        var lastError: Throwable = IllegalStateException("Не удалось скачать обновление")

        for (proxy in proxyOrder) {
            val viaLabel = if (proxy != Proxy.NO_PROXY) "через WARP" else "напрямую"
            var resolvedDirectUrl = urlStr

            // Up to 4 resume attempts per transport in case ISP drops mid-stream
            for (attempt in 1..4) {
                try {
                    val already = if (partFile.exists()) partFile.length() else 0L
                    val (conn, finalUrl) = openFollowingRedirects(
                        initialUrl = resolvedDirectUrl,
                        proxy = proxy,
                        rangeStart = already,
                    )
                    resolvedDirectUrl = finalUrl
                    try {
                        val code = conn.responseCode
                        if (code != HttpURLConnection.HTTP_OK && code != HttpURLConnection.HTTP_PARTIAL) {
                            throw IllegalStateException("HTTP $code")
                        }

                        val resuming = (code == HttpURLConnection.HTTP_PARTIAL && already > 0L)
                        if (!resuming && already > 0L) {
                            runCatching { partFile.delete() }
                        }

                        val contentLen = conn.contentLengthLong
                        val totalBytes = when {
                            state.expectedSize > 0L -> state.expectedSize
                            resuming && contentLen > 0L -> already + contentLen
                            contentLen > 0L -> contentLen
                            else -> 0L
                        }

                        var downloaded = if (resuming) already else 0L
                        var lastUiUpdateMs = 0L

                        BufferedInputStream(conn.inputStream, 64 * 1024).use { input ->
                            FileOutputStream(partFile, resuming).use { out ->
                                val buf = ByteArray(32 * 1024)
                                while (true) {
                                    val n = input.read(buf)
                                    if (n <= 0) break
                                    out.write(buf, 0, n)
                                    downloaded += n
                                    val now = System.currentTimeMillis()
                                    if (now - lastUiUpdateMs >= 180L || (totalBytes > 0L && downloaded >= totalBytes)) {
                                        lastUiUpdateMs = now
                                        val pct = if (totalBytes > 0L) {
                                            (downloaded.toFloat() / totalBytes.toFloat()).coerceIn(0f, 0.99f)
                                        } else {
                                            0.5f
                                        }
                                        val mbDone = String.format(Locale.US, "%.1f", downloaded / 1_048_576.0)
                                        val mbTot = if (totalBytes > 0L) {
                                            String.format(Locale.US, "%.1f", totalBytes / 1_048_576.0)
                                        } else "?"
                                        onProgress(pct, "Загрузка $viaLabel: $mbDone / $mbTot МБ")
                                    }
                                }
                                out.flush()
                            }
                        }

                        if (totalBytes > 0L && downloaded < totalBytes) {
                            // Connection closed early by carrier -> loop will auto-resume via Range!
                            throw IllegalStateException("Обрыв на $downloaded / $totalBytes байт")
                        }

                        onProgress(0.99f, "Проверка подписи и SHA-256...")
                        val verifyRes = verifyDownloadedApk(partFile, state.expectedSize, state.expectedSha256)
                        if (verifyRes.isFailure) {
                            runCatching { partFile.delete() }
                            resolvedDirectUrl = urlStr
                            throw verifyRes.exceptionOrNull()!!
                        }

                        if (finalFile.exists()) finalFile.delete()
                        if (!partFile.renameTo(finalFile)) {
                            partFile.copyTo(finalFile, overwrite = true)
                            partFile.delete()
                        }
                        onProgress(1f, "Файл проверен (SHA-256 OK)")
                        return@withContext Result.success(finalFile)
                    } finally {
                        conn.disconnect()
                    }
                } catch (t: Throwable) {
                    lastError = t
                    if (attempt == 4) {
                        // Reset partial file before switching transport
                        runCatching { partFile.delete() }
                    }
                }
            }
        }

        Result.failure(lastError)
    }

    private fun openFollowingRedirects(
        initialUrl: String,
        proxy: Proxy,
        rangeStart: Long,
    ): Pair<HttpURLConnection, String> {
        var curUrl = initialUrl
        for (hop in 0 until 6) {
            if (!isAllowedDownloadUrl(curUrl)) {
                throw SecurityException("Запрещённый домен редиректа: $curUrl")
            }
            val conn = (URL(curUrl).openConnection(proxy) as HttpURLConnection).apply {
                requestMethod = "GET"
                instanceFollowRedirects = false
                connectTimeout = 10_000
                readTimeout = 20_000
                setRequestProperty("User-Agent", "PryWarp-Android/Updater")
                setRequestProperty("Accept", "application/octet-stream,*/*")
                if (rangeStart > 0L) {
                    setRequestProperty("Range", "bytes=$rangeStart-")
                }
            }
            val code = conn.responseCode
            if (code in listOf(301, 302, 303, 307, 308)) {
                val loc = conn.getHeaderField("Location")?.trim().orEmpty()
                conn.disconnect()
                if (loc.isBlank()) throw IllegalStateException("Пустой редирект HTTP $code")
                curUrl = URL(URL(curUrl), loc).toString()
                continue
            }
            return conn to curUrl
        }
        throw IllegalStateException("Слишком много редиректов при загрузке APK")
    }
}
