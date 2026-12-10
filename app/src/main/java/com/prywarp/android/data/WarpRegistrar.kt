package com.prywarp.android.data

import android.util.Base64
import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.FilterOutputStream
import java.io.OutputStream
import java.math.BigInteger
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.security.SecureRandom
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import prywarpcore.Prywarpcore

/**
 * Pure-Kotlin RFC 7748 X25519 keygen + anonymous Cloudflare WARP device registration.
 * Forces IPv4 (avoids broken IPv6 routes like 2a06:98c1:58::39d on mobile networks),
 * includes fallback Cloudflare API IPv4s, and supports TLS ClientHello split fallback.
 */
object WarpRegistrar {

    private const val API_HOST = "api.devices.cloudflare.com"
    private data class JvmRegTarget(val host: String, val ip4: String, val port: Int, val split: Boolean)
    private val JVM_FALLBACK_TARGETS = listOf(
        JvmRegTarget("api.devices.cloudflare.com", "162.159.137.105", 443, false),
        JvmRegTarget("api.devices.cloudflare.com", "104.18.32.7", 8443, true),
        JvmRegTarget("api.devices.cloudflare.com", "172.64.155.209", 8443, false),
        JvmRegTarget("api.devices.cloudflare.com", "104.21.48.1", 8443, true),
        JvmRegTarget("api.devices.cloudflare.com", "172.67.74.226", 2087, false),
        JvmRegTarget("api.devices.cloudflare.com", "188.114.96.1", 8443, true),
        JvmRegTarget("zero-trust-client.cloudflareclient.com", "162.159.138.105", 8443, true),
    )

    private val P: BigInteger = BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19))
    private val P_MINUS_2: BigInteger = P.subtract(BigInteger.valueOf(2))
    private val A24: BigInteger = BigInteger.valueOf(121665)

    private fun decodeLittleEndian(bytes: ByteArray): BigInteger {
        val reversed = ByteArray(bytes.size)
        for (i in bytes.indices) {
            reversed[i] = bytes[bytes.size - 1 - i]
        }
        return BigInteger(1, reversed)
    }

    private fun encodeLittleEndian32(v: BigInteger): ByteArray {
        val raw = v.mod(P).toByteArray()
        val out = ByteArray(32)
        val len = raw.size
        for (i in 0 until 32) {
            val srcIdx = len - 1 - i
            out[i] = if (srcIdx >= 0) raw[srcIdx] else 0
        }
        return out
    }

    internal fun x25519ScalarMult(kBytes: ByteArray, uBytes: ByteArray): ByteArray {
        val k = kBytes.copyOf(32)
        k[0] = (k[0].toInt() and 248).toByte()
        k[31] = (k[31].toInt() and 127).toByte()
        k[31] = (k[31].toInt() or 64).toByte()

        val u = uBytes.copyOf(32)
        u[31] = (u[31].toInt() and 127).toByte()

        val kInt = decodeLittleEndian(k)
        val uInt = decodeLittleEndian(u)

        val x1 = uInt
        var x2 = BigInteger.ONE
        var z2 = BigInteger.ZERO
        var x3 = uInt
        var z3 = BigInteger.ONE
        var swap = 0

        for (t in 254 downTo 0) {
            val kt = if (kInt.testBit(t)) 1 else 0
            swap = swap xor kt
            if (swap != 0) {
                val tx = x2; x2 = x3; x3 = tx
                val tz = z2; z2 = z3; z3 = tz
            }
            swap = kt

            val a = x2.add(z2).mod(P)
            val aa = a.multiply(a).mod(P)
            val b = x2.subtract(z2).mod(P)
            val bb = b.multiply(b).mod(P)
            val e = aa.subtract(bb).mod(P)
            val c = x3.add(z3).mod(P)
            val d = x3.subtract(z3).mod(P)
            val da = d.multiply(a).mod(P)
            val cb = c.multiply(b).mod(P)

            val daPlusCb = da.add(cb).mod(P)
            val daMinusCb = da.subtract(cb).mod(P)

            x3 = daPlusCb.multiply(daPlusCb).mod(P)
            z3 = x1.multiply(daMinusCb.multiply(daMinusCb).mod(P)).mod(P)
            x2 = aa.multiply(bb).mod(P)
            z2 = e.multiply(aa.add(A24.multiply(e)).mod(P)).mod(P)
        }

        if (swap != 0) {
            val tx = x2; x2 = x3; x3 = tx
            val tz = z2; z2 = z3; z3 = tz
        }

        val zInv = z2.modPow(P_MINUS_2, P)
        val res = x2.multiply(zInv).mod(P)
        return encodeLittleEndian32(res)
    }

    fun generateKeypair(): Pair<String, String> {
        val priv = ByteArray(32)
        SecureRandom().nextBytes(priv)
        priv[0] = (priv[0].toInt() and 248).toByte()
        priv[31] = (priv[31].toInt() and 127).toByte()
        priv[31] = (priv[31].toInt() or 64).toByte()

        val basepoint = ByteArray(32)
        basepoint[0] = 9
        val pub = x25519ScalarMult(priv, basepoint)

        val privB64 = Base64.encodeToString(priv, Base64.NO_WRAP)
        val pubB64 = Base64.encodeToString(pub, Base64.NO_WRAP)
        return privB64 to pubB64
    }

    /**
     * Wraps a TCP socket so the first TLS ClientHello write is split across 2 TCP segments
     * when a mobile network filters single-packet SNI handshakes.
     */
    private class SplitFirstWriteSocket(private val delegate: Socket) : Socket() {
        private var splitStream: OutputStream? = null

        override fun getInputStream() = delegate.getInputStream()

        override fun getOutputStream(): OutputStream {
            if (splitStream == null) {
                splitStream = object : FilterOutputStream(delegate.getOutputStream()) {
                    private var firstWriteDone = false
                    override fun write(b: ByteArray, off: Int, len: Int) {
                        if (!firstWriteDone && len > 20) {
                            firstWriteDone = true
                            val cut = 2
                            out.write(b, off, cut)
                            out.flush()
                            runCatching { Thread.sleep(15) }
                            out.write(b, off + cut, len - cut)
                            out.flush()
                        } else {
                            out.write(b, off, len)
                        }
                    }
                }
            }
            return splitStream!!
        }

        override fun close() = delegate.close()
        override fun isConnected() = delegate.isConnected
        override fun isClosed() = delegate.isClosed
        override fun getInetAddress() = delegate.inetAddress
        override fun getPort() = delegate.port
        override fun getLocalAddress() = delegate.localAddress
        override fun getLocalPort() = delegate.localPort
        override fun setSoTimeout(timeout: Int) { delegate.soTimeout = timeout }
        override fun getSoTimeout() = delegate.soTimeout
        override fun setTcpNoDelay(on: Boolean) { delegate.tcpNoDelay = on }
        override fun getTcpNoDelay() = delegate.tcpNoDelay
    }

    private fun postJsonOverIpv4(
        host: String,
        ipv4: String,
        port: Int,
        path: String,
        bodyBytes: ByteArray,
        splitClientHello: Boolean,
    ): String {
        val rawSocket = Socket()
        var sslSocket: SSLSocket? = null
        try {
            rawSocket.tcpNoDelay = true
            rawSocket.connect(InetSocketAddress(ipv4, port), 5_000)
            rawSocket.soTimeout = 7_000

            val transportSocket: Socket = if (splitClientHello) SplitFirstWriteSocket(rawSocket) else rawSocket
            val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
            sslSocket = (factory.createSocket(transportSocket, host, port, true) as SSLSocket).apply {
                soTimeout = 7_000
                startHandshake()
            }

            if (!HttpsURLConnection.getDefaultHostnameVerifier().verify(host, sslSocket.session)) {
                throw SecurityException("TLS hostname verification failed for $host")
            }

            val reqHeaders = buildString {
                append("POST $path HTTP/1.1\r\n")
                append("Host: $host\r\n")
                append("Content-Type: application/json; charset=UTF-8\r\n")
                append("User-Agent: okhttp/3.12.1\r\n")
                append("CF-Client-Version: a-6.10-2158\r\n")
                append("Content-Length: ${bodyBytes.size}\r\n")
                append("Connection: close\r\n\r\n")
            }.toByteArray(Charsets.US_ASCII)

            val out = sslSocket.outputStream
            out.write(reqHeaders)
            out.write(bodyBytes)
            out.flush()

            val input = BufferedInputStream(sslSocket.inputStream)
            val baos = ByteArrayOutputStream()
            val buf = ByteArray(4096)
            while (true) {
                val n = input.read(buf)
                if (n <= 0) break
                baos.write(buf, 0, n)
                if (baos.size() > 256 * 1024) break
            }

            val rawResp = baos.toString(Charsets.UTF_8.name())
            val splitIdx = rawResp.indexOf("\r\n\r\n")
            if (splitIdx < 0) throw IllegalStateException("Некорректный HTTP-ответ Cloudflare")

            val headerPart = rawResp.substring(0, splitIdx)
            val statusLine = headerPart.lineSequence().firstOrNull().orEmpty()
            val code = statusLine.split(" ").getOrNull(1)?.toIntOrNull() ?: 0
            if (code !in 200..299) {
                throw IllegalStateException("Cloudflare API HTTP $code ($ipv4)")
            }

            var bodyPart = rawResp.substring(splitIdx + 4)
            if (headerPart.lowercase(Locale.US).contains("transfer-encoding: chunked")) {
                bodyPart = decodeChunked(bodyPart)
            }
            return bodyPart
        } finally {
            runCatching { sslSocket?.close() }
            runCatching { rawSocket.close() }
        }
    }

    private fun decodeChunked(raw: String): String {
        val sb = StringBuilder()
        var idx = 0
        while (idx < raw.length) {
            val nl = raw.indexOf("\r\n", idx)
            if (nl == -1) break
            val sizeHex = raw.substring(idx, nl).substringBefore(';').trim()
            val sz = sizeHex.toIntOrNull(16) ?: break
            if (sz == 0) break
            val start = nl + 2
            val end = (start + sz).coerceAtMost(raw.length)
            sb.append(raw, start, end)
            idx = end + 2
        }
        return sb.toString()
    }

    fun registerAccount(): Result<WarpAccount> {
        // Primary path: pure-Go IPv4 + TLS Record Fragmentation (bypasses broken IPv6 and mobile SNI blocks)
        var goError: String? = null
        try {
            val rawGo = Prywarpcore.registerWarpAccountJson()
            val g = JSONObject(rawGo)
            if (g.optBoolean("ok", false)) {
                val resArr = g.optJSONArray("reserved")
                val reserved = if (resArr != null && resArr.length() >= 3) {
                    listOf(resArr.optInt(0), resArr.optInt(1), resArr.optInt(2))
                } else {
                    listOf(0, 0, 0)
                }
                return Result.success(
                    WarpAccount(
                        deviceId = g.optString("deviceId", ""),
                        privateKey = g.getString("privateKey"),
                        publicKey = g.optString("publicKey", ""),
                        peerPublicKey = g.getString("peerPublicKey"),
                        ip4 = g.getString("ip4"),
                        ip6 = g.optString("ip6", ""),
                        reserved = reserved,
                        createdAt = g.optString("createdAt", ""),
                    )
                )
            } else {
                goError = g.optString("error", "Go register error")
            }
        } catch (t: Throwable) {
            goError = t.message
        }

        // Secondary fallback: Android JVM TLS against official Cloudflare device APIs & non-443 ports
        var lastError: Throwable? = null
        val sdf = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.US).apply {
            timeZone = TimeZone.getTimeZone("UTC")
        }

        for (target in JVM_FALLBACK_TARGETS) {
            try {
                val (privB64, pubB64) = generateKeypair()
                val nowIso = sdf.format(Date())
                val bodyBytes = JSONObject().apply {
                    put("key", pubB64)
                    put("install_id", "")
                    put("fcm_token", "")
                    put("tos", nowIso)
                    put("model", "Android")
                    put("serial_number", "")
                    put("locale", "en_US")
                }.toString().toByteArray(Charsets.UTF_8)

                val respText = postJsonOverIpv4(
                    host = target.host,
                    ipv4 = target.ip4,
                    port = target.port,
                    path = "/v0a2158/reg",
                    bodyBytes = bodyBytes,
                    splitClientHello = target.split,
                )
                val json = JSONObject(respText)
                val cfg = json.getJSONObject("config")
                val clientId = cfg.optString("client_id", "")
                val reserved = if (clientId.isNotBlank()) {
                    val raw = Base64.decode(clientId, Base64.DEFAULT)
                    listOf(
                        (raw.getOrElse(0) { 0 }.toInt() and 0xFF),
                        (raw.getOrElse(1) { 0 }.toInt() and 0xFF),
                        (raw.getOrElse(2) { 0 }.toInt() and 0xFF),
                    )
                } else {
                    listOf(0, 0, 0)
                }
                val peerPub = cfg.getJSONArray("peers").getJSONObject(0).getString("public_key")
                val addresses = cfg.getJSONObject("interface").getJSONObject("addresses")
                val ip4Addr = addresses.getString("v4").substringBefore("/")
                val ip6Addr = addresses.optString("v6", "").substringBefore("/")
                return Result.success(
                    WarpAccount(
                        deviceId = json.optString("id", ""),
                        privateKey = privB64,
                        publicKey = pubB64,
                        peerPublicKey = peerPub,
                        ip4 = ip4Addr,
                        ip6 = ip6Addr,
                        reserved = reserved,
                        createdAt = nowIso,
                    )
                )
            } catch (t: Throwable) {
                lastError = t
            }
        }
        val msg = buildString {
            if (!goError.isNullOrBlank()) append("Go: $goError")
            if (lastError != null) {
                if (isNotEmpty()) append(" | ")
                append("JVM: ${lastError.message ?: lastError.javaClass.simpleName}")
            }
            if (isEmpty()) append("Не удалось зарегистрировать ключ WARP")
        }
        return Result.failure(IllegalStateException(msg))
    }

    fun registerMasqueAccount(): Result<MasqueAccount> {
        return try {
            val raw = Prywarpcore.registerMasqueAccountJson()
            val g = JSONObject(raw)
            if (!g.optBoolean("ok", false)) {
                return Result.failure(IllegalStateException(g.optString("error", "MASQUE enroll error")))
            }
            Result.success(
                MasqueAccount(
                    privateKey = g.getString("privateKey"),
                    peerPublicKey = g.getString("peerPublicKey"),
                    ip4 = g.getString("ip4"),
                    ip6 = g.optString("ip6", ""),
                    createdAt = g.optString("createdAt", ""),
                )
            )
        } catch (t: Throwable) {
            Result.failure(t)
        }
    }
}
