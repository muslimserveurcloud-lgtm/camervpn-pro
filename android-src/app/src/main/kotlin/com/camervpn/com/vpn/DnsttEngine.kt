package com.camervpn.com.vpn

import android.content.Context
import java.io.File
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import kotlin.concurrent.thread

/**
 * Moteur SlowDNS (DNSTT) : lance le client dnstt (libdnstt.so, compilé en Go par le workflow)
 * qui ouvre un port TCP local. Le moteur SSH se connecte ensuite à 127.0.0.1:<localPort>.
 *
 *  resolver   : "8.8.8.8" / "8.8.8.8:53" (UDP), "https://dns.google/dns-query" (DoH),
 *               "tls://1.1.1.1:853" ou "1.1.1.1:853" (DoT)
 *  domain     : le nameserver (ex. ns.mondomaine.com)
 *  publicKey  : clé publique du serveur dnstt (64 caractères hex)
 */
class DnsttEngine(
    private val context: Context,
    private val resolver: String,
    private val domain: String,
    private val publicKey: String,
    private val log: (String) -> Unit
) {
    @Volatile private var process: Process? = null
    var localPort: Int = 0
        private set

    val isAlive: Boolean get() = process?.isAlive == true

    fun start() {
        require(domain.isNotBlank()) { "SlowDNS : nameserver (domaine NS) manquant." }
        require(publicKey.trim().matches(Regex("^[0-9a-fA-F]{64}$"))) {
            "SlowDNS : clé publique invalide (64 caractères hexadécimaux attendus)."
        }
        val bin = File(context.applicationInfo.nativeLibraryDir, "libdnstt.so")
        if (!bin.exists()) throw IllegalStateException("SlowDNS : moteur dnstt absent de cet APK.")
        localPort = ServerSocket(0).use { it.localPort }

        val r = resolver.trim().ifBlank { "8.8.8.8" }
        val transport = when {
            r.startsWith("https://", true) -> listOf("-doh", r)
            r.startsWith("tls://", true) -> listOf("-dot", r.removePrefix("tls://"))
            r.endsWith(":853") -> listOf("-dot", r)
            else -> listOf("-udp", if (r.contains(':')) r else "$r:53")
        }
        val cmd = listOf(bin.absolutePath) + transport +
            listOf("-pubkey", publicKey.trim(), domain.trim(), "127.0.0.1:$localPort")
        log("SlowDNS : démarrage (${transport[0].removePrefix("-").uppercase()} ${transport[1]}, NS ${domain.trim()}).")
        val p = ProcessBuilder(cmd).redirectErrorStream(true).start()
        process = p
        thread(name = "camer-dnstt-log", isDaemon = true) {
            try {
                p.inputStream.bufferedReader().forEachLine { line ->
                    if (line.isNotBlank()) log("dnstt : ${line.take(200)}")
                }
            } catch (_: Exception) {}
        }
        // Attendre que le port local réponde (max 10 s)
        val deadline = System.currentTimeMillis() + 10_000
        while (System.currentTimeMillis() < deadline) {
            if (!p.isAlive) throw IllegalStateException("SlowDNS : le client dnstt s'est arrêté (code ${p.exitValue()}).")
            try {
                Socket().use { it.connect(InetSocketAddress("127.0.0.1", localPort), 300) }
                log("SlowDNS : tunnel DNS prêt sur 127.0.0.1:$localPort.")
                return
            } catch (_: Exception) { Thread.sleep(200) }
        }
        throw IllegalStateException("SlowDNS : le tunnel DNS ne répond pas.")
    }

    fun stop() {
        try { process?.destroy() } catch (_: Exception) {}
        process = null
    }
}
