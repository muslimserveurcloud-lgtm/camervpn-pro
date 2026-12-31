package com.camervpn.com.vpn

import android.net.Uri
import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import java.net.URLDecoder

/**
 * Transforme les liens du panneau (un par ligne) en configuration Xray complète :
 * vless://, vmess://, trojan://, ss://, hysteria2:// (hy2://) ou un outbound JSON brut.
 * - plusieurs liens  => rotation avec balancer leastLoad + burstObservatory
 * - FakeDNS, blocage QUIC (UDP 443), statistiques activées.
 */
object XrayConfigBuilder {

    const val SOCKS_PORT = 10808

    class BuildResult(val json: String, val count: Int, val errors: List<String>)

    fun build(links: List<String>, blockQuic: Boolean = true): BuildResult {
        val outbounds = JSONArray()
        val errors = mutableListOf<String>()
        var i = 0
        for (raw in links) {
            val line = raw.trim()
            if (line.isEmpty() || line.startsWith("#")) continue
            try {
                val ob = parse(line)
                ob.put("tag", "proxy_$i")
                outbounds.put(ob)
                i++
            } catch (e: Exception) {
                errors.add("Lien ignoré (${line.take(18)}…) : ${e.message}")
            }
        }
        if (i == 0) return BuildResult("", 0, errors.ifEmpty { listOf("Aucun lien V2Ray valide") })

        outbounds.put(JSONObject().put("tag", "direct").put("protocol", "freedom"))
        outbounds.put(JSONObject().put("tag", "block").put("protocol", "blackhole"))
        outbounds.put(JSONObject().put("tag", "dns-out").put("protocol", "dns"))

        val rules = JSONArray()
        rules.put(
            JSONObject().put("type", "field").put("inboundTag", JSONArray().put("socks-in"))
                .put("network", "udp").put("port", "53").put("outboundTag", "dns-out")
        )
        if (blockQuic) {
            rules.put(JSONObject().put("type", "field").put("network", "udp").put("port", "443").put("outboundTag", "block"))
        }
        rules.put(
            JSONObject().put("type", "field")
                .put("ip", JSONArray().put("10.0.0.0/8").put("172.16.0.0/12").put("192.168.0.0/16").put("127.0.0.0/8"))
                .put("outboundTag", "direct")
        )
        val routing = JSONObject().put("domainStrategy", "AsIs")
        if (i > 1) {
            routing.put(
                "balancers", JSONArray().put(
                    JSONObject().put("tag", "camer_balancer")
                        .put("selector", JSONArray().put("proxy_"))
                        .put("strategy", JSONObject().put("type", "leastLoad"))
                        .put("fallbackTag", "proxy_0")
                )
            )
            rules.put(JSONObject().put("type", "field").put("network", "tcp,udp").put("balancerTag", "camer_balancer"))
        } else {
            rules.put(JSONObject().put("type", "field").put("network", "tcp,udp").put("outboundTag", "proxy_0"))
        }
        routing.put("rules", rules)

        val root = JSONObject()
        root.put("log", JSONObject().put("loglevel", "warning"))
        root.put("stats", JSONObject())
        root.put(
            "policy", JSONObject().put(
                "system", JSONObject().put("statsOutboundUplink", true).put("statsOutboundDownlink", true)
            )
        )
        root.put(
            "dns", JSONObject()
                .put("servers", JSONArray().put("fakedns").put("1.1.1.1").put("8.8.8.8"))
                .put("queryStrategy", "UseIPv4")
        )
        root.put("fakedns", JSONArray().put(JSONObject().put("ipPool", "198.18.0.0/15").put("poolSize", 65535)))
        root.put(
            "inbounds", JSONArray().put(
                JSONObject().put("tag", "socks-in").put("listen", "127.0.0.1").put("port", SOCKS_PORT)
                    .put("protocol", "socks")
                    .put("settings", JSONObject().put("auth", "noauth").put("udp", true).put("ip", "127.0.0.1"))
                    .put(
                        "sniffing", JSONObject().put("enabled", true)
                            .put("destOverride", JSONArray().put("http").put("tls").put("fakedns"))
                    )
            )
        )
        root.put("outbounds", outbounds)
        root.put("routing", routing)
        if (i > 1) {
            root.put(
                "burstObservatory", JSONObject()
                    .put("subjectSelector", JSONArray().put("proxy_"))
                    .put(
                        "pingConfig", JSONObject()
                            .put("destination", "https://www.gstatic.com/generate_204")
                            .put("interval", "30s").put("timeout", "5s").put("sampling", 3)
                    )
            )
        }
        return BuildResult(root.toString(), i, errors)
    }

    // ------------------------------------------------------------------ parsing

    private fun parse(line: String): JSONObject = when {
        line.startsWith("{") -> JSONObject(line)
        line.startsWith("vless://", true) -> parseVless(line)
        line.startsWith("vmess://", true) -> parseVmess(line)
        line.startsWith("trojan://", true) -> parseTrojan(line)
        line.startsWith("ss://", true) -> parseShadowsocks(line)
        line.startsWith("hysteria2://", true) || line.startsWith("hy2://", true) -> parseHysteria2(line)
        else -> throw IllegalArgumentException("format inconnu")
    }

    private fun q(uri: Uri, key: String): String? = uri.getQueryParameter(key)?.takeIf { it.isNotEmpty() }

    private fun parseVless(line: String): JSONObject {
        val u = Uri.parse(line)
        val settings = JSONObject()
            .put("address", u.host ?: throw IllegalArgumentException("hôte manquant"))
            .put("port", portOf(u))
            .put("id", decode(u.encodedUserInfo ?: throw IllegalArgumentException("UUID manquant")))
            .put("encryption", q(u, "encryption") ?: "none")
        q(u, "flow")?.let { settings.put("flow", it) }
        return JSONObject().put("protocol", "vless").put("settings", settings)
            .put("streamSettings", stream(u, q(u, "type") ?: "tcp", q(u, "security") ?: "none"))
    }

    private fun parseTrojan(line: String): JSONObject {
        val u = Uri.parse(line)
        val settings = JSONObject()
            .put("address", u.host ?: throw IllegalArgumentException("hôte manquant"))
            .put("port", portOf(u))
            .put("password", decode(u.encodedUserInfo ?: throw IllegalArgumentException("mot de passe manquant")))
        return JSONObject().put("protocol", "trojan").put("settings", settings)
            .put("streamSettings", stream(u, q(u, "type") ?: "tcp", q(u, "security") ?: "tls"))
    }

    private fun parseVmess(line: String): JSONObject {
        val body = line.substring(8).substringBefore("#")
        val j = JSONObject(String(b64(body)))
        val settings = JSONObject()
            .put("address", j.getString("add"))
            .put("port", j.optString("port", "443").toInt())
            .put("id", j.getString("id"))
            .put("security", j.optString("scy", "auto").ifEmpty { "auto" })
        val net = j.optString("net", "tcp").ifEmpty { "tcp" }
        val tls = j.optString("tls", "").ifEmpty { "none" }
        // On reconstruit une Uri factice pour réutiliser le même constructeur de transport
        val b = Uri.Builder().scheme("vmess").encodedAuthority("x@${j.getString("add")}:${j.optString("port", "443")}")
        j.optString("host").takeIf { it.isNotEmpty() }?.let { b.appendQueryParameter("host", it) }
        j.optString("path").takeIf { it.isNotEmpty() }?.let {
            b.appendQueryParameter("path", it)
            b.appendQueryParameter("serviceName", it)
        }
        j.optString("sni").takeIf { it.isNotEmpty() }?.let { b.appendQueryParameter("sni", it) }
        j.optString("alpn").takeIf { it.isNotEmpty() }?.let { b.appendQueryParameter("alpn", it) }
        j.optString("fp").takeIf { it.isNotEmpty() }?.let { b.appendQueryParameter("fp", it) }
        j.optString("type").takeIf { it.isNotEmpty() && it != "none" }?.let { b.appendQueryParameter("headerType", it) }
        if (j.optString("allowInsecure") == "1" || j.optBoolean("allowInsecure", false)) {
            b.appendQueryParameter("allowInsecure", "1")
        }
        return JSONObject().put("protocol", "vmess").put("settings", settings)
            .put("streamSettings", stream(b.build(), net, tls))
    }

    private fun parseShadowsocks(line: String): JSONObject {
        val noTag = line.substring(5).substringBefore("#")
        val method: String
        val password: String
        val host: String
        val port: Int
        if (noTag.contains("@")) {
            val userPart = noTag.substringBefore("@")
            val hostPart = noTag.substringAfter("@").substringBefore("?").substringBefore("/")
            val decoded = if (userPart.contains(":")) decode(userPart) else String(b64(decode(userPart)))
            method = decoded.substringBefore(":")
            password = decoded.substringAfter(":")
            host = hostPart.substringBeforeLast(":").trim('[', ']')
            port = hostPart.substringAfterLast(":").toInt()
        } else {
            val decoded = String(b64(noTag.substringBefore("?")))
            val creds = decoded.substringBeforeLast("@")
            val hp = decoded.substringAfterLast("@")
            method = creds.substringBefore(":")
            password = creds.substringAfter(":")
            host = hp.substringBeforeLast(":").trim('[', ']')
            port = hp.substringAfterLast(":").toInt()
        }
        val settings = JSONObject().put("address", host).put("port", port)
            .put("method", method).put("password", password)
        return JSONObject().put("protocol", "shadowsocks").put("settings", settings)
            .put("streamSettings", JSONObject().put("network", "raw"))
    }

    private fun parseHysteria2(line: String): JSONObject {
        val fixed = line.replaceFirst(Regex("^(hy2|hysteria2)://", RegexOption.IGNORE_CASE), "hysteria2://")
        val u = Uri.parse(fixed)
        val auth = decode(u.encodedUserInfo ?: "")
        val settings = JSONObject().put("version", 2)
            .put("address", u.host ?: throw IllegalArgumentException("hôte manquant"))
            .put("port", portOf(u))
        val tls = JSONObject().put("serverName", q(u, "sni") ?: u.host)
            .put("alpn", JSONArray().put("h3"))
        if (q(u, "insecure") == "1" || q(u, "allowInsecure") == "1") tls.put("allowInsecure", true)
        val stream = JSONObject().put("network", "hysteria")
            .put("hysteriaSettings", JSONObject().put("version", 2).put("auth", auth))
            .put("security", "tls").put("tlsSettings", tls)
        return JSONObject().put("protocol", "hysteria").put("settings", settings).put("streamSettings", stream)
    }

    // ---------------------------------------------------------------- transport

    private fun stream(u: Uri, networkIn: String, security: String): JSONObject {
        val network = when (networkIn.lowercase()) {
            "tcp", "raw" -> "raw"
            "websocket" -> "ws"
            "splithttp" -> "xhttp"
            else -> networkIn.lowercase()
        }
        val s = JSONObject().put("network", network)
        val host = q(u, "host")
        val path = q(u, "path")
        when (network) {
            "ws" -> s.put("wsSettings", JSONObject().put("path", path ?: "/").apply { host?.let { put("host", it) } })
            "httpupgrade" -> s.put(
                "httpupgradeSettings", JSONObject().put("path", path ?: "/").apply { host?.let { put("host", it) } }
            )
            "xhttp" -> s.put(
                "xhttpSettings", JSONObject().put("path", path ?: "/").put("mode", q(u, "mode") ?: "auto")
                    .apply { host?.let { put("host", it) } }
            )
            "grpc" -> s.put(
                "grpcSettings", JSONObject().put("serviceName", q(u, "serviceName") ?: path ?: "")
                    .put("multiMode", q(u, "mode") == "multi")
                    .apply { q(u, "authority")?.let { put("authority", it) } }
            )
            "raw" -> if (q(u, "headerType") == "http") {
                val req = JSONObject()
                    .put("path", JSONArray().put(path ?: "/"))
                    .put("headers", JSONObject().put("Host", JSONArray().put(host ?: u.host ?: "")))
                s.put("rawSettings", JSONObject().put("header", JSONObject().put("type", "http").put("request", req)))
            }
            "kcp", "mkcp" -> s.put("network", "kcp")
        }
        when (security.lowercase()) {
            "tls" -> {
                val t = JSONObject().put("serverName", q(u, "sni") ?: host ?: u.host)
                q(u, "alpn")?.let { a -> t.put("alpn", JSONArray(a.split(",").map { it.trim() })) }
                q(u, "fp")?.let { t.put("fingerprint", it) }
                if (q(u, "allowInsecure") == "1" || q(u, "insecure") == "1" || q(u, "allowInsecure") == "true") {
                    t.put("allowInsecure", true)
                }
                s.put("security", "tls").put("tlsSettings", t)
            }
            "reality" -> {
                val r = JSONObject().put("serverName", q(u, "sni") ?: u.host)
                    .put("fingerprint", q(u, "fp") ?: "chrome")
                    .put("publicKey", q(u, "pbk") ?: "")
                    .put("shortId", q(u, "sid") ?: "")
                q(u, "spx")?.let { r.put("spiderX", it) }
                s.put("security", "reality").put("realitySettings", r)
            }
            else -> s.put("security", "none")
        }
        return s
    }

    // -------------------------------------------------------------------- utils

    private fun portOf(u: Uri): Int = if (u.port > 0) u.port else 443

    private fun decode(s: String): String = try {
        URLDecoder.decode(s, "UTF-8")
    } catch (_: Exception) {
        s
    }

    private fun b64(s: String): ByteArray {
        val clean = s.trim().replace("\n", "").replace("\r", "")
        val flags = if (clean.contains('-') || clean.contains('_')) Base64.URL_SAFE or Base64.NO_WRAP else Base64.NO_WRAP
        val padded = clean + "=".repeat((4 - clean.length % 4) % 4)
        return Base64.decode(padded, flags)
    }
}
