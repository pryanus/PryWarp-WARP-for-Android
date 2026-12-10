package com.prywarp.android.data

import android.os.Build
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URL
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

enum class UpdateStatus {
    IDLE,
    CHECKING,
    UP_TO_DATE,
    AVAILABLE,
    NO_RELEASES,
    ERROR,
}

data class UpdateCheckState(
    val status: UpdateStatus = UpdateStatus.IDLE,
    val latestVersion: String = "",
    val downloadUrl: String = "",
    val releaseUrl: String = "",
    val message: String = "Ещё не проверялось",
    val checkedAt: String = "",
)

object UpdateChecker {

    const val DEFAULT_GITHUB_URL = "https://github.com/pryanus/PryWarp-WARP-for-Android"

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
            add(Proxy.NO_PROXY)
            if (useLocalSocksFallback) {
                add(Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", MihomoConfigBuilder.LOCAL_SOCKS_PORT)))
            }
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
                var arm64Apk = ""
                var universalApk = ""
                var anyApk = ""

                json.optJSONArray("assets")?.let { assets ->
                    for (i in 0 until assets.length()) {
                        val a = assets.optJSONObject(i) ?: continue
                        val name = a.optString("name", "").lowercase(Locale.US)
                        val dl = a.optString("browser_download_url", "")
                        if (!name.endsWith(".apk") || dl.isBlank()) continue
                        if (anyApk.isBlank()) anyApk = dl
                        if (name.contains("arm64")) arm64Apk = dl
                        if (name.contains("universal")) universalApk = dl
                    }
                }

                val bestApkUrl = when {
                    isArm64 && arm64Apk.isNotBlank() -> arm64Apk
                    universalApk.isNotBlank() -> universalApk
                    anyApk.isNotBlank() -> anyApk
                    else -> htmlUrl
                }

                val cleanLatest = tag.removePrefix("v").removePrefix("V")
                return@withContext if (compareSemver(cleanLatest, currentVersion) > 0) {
                    UpdateCheckState(
                        status = UpdateStatus.AVAILABLE,
                        latestVersion = cleanLatest,
                        downloadUrl = bestApkUrl,
                        releaseUrl = htmlUrl,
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
}
