package com.camervpn.com

import android.content.Context
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.os.Debug
import com.camervpn.com.vpn.CamerVpnService
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket

/**
 * SecurityGuard CAMER VPN.
 * Détecte : débogueur, Frida, Xposed/LSPosed, GameGuardian (même renommé),
 * Parallel Space / clonage, outils de capture de trafic, proxy système, root.
 */
object SecurityGuard {

    private val bannedPackages = listOf(
        // GameGuardian
        "com.gameguardian.app", "catch_.me_.if_.you_.can_",
        // Clonage / espaces parallèles
        "com.lbe.parallel.intl", "com.parallel.space.lite", "com.parallel.space.pro",
        "com.excelliance.dualaid", "com.ludashi.dualspace", "com.dual.dualspace",
        "io.va.exposed", "io.va.exposed64", "com.vmos.pro", "com.f1player",
        // Capture de trafic
        "com.guoshi.httpcanary", "com.guoshi.httpcanary.premium", "app.greyshirts.sslcapture",
        "com.emanuelef.remote_capture", "com.minhui.networkcapture", "com.minhui.networkcapture.pro",
        "jp.co.taosoftware.android.packetcapture", "com.packagesniffer.frtparlak",
        "com.reqable.android", "com.evbadroid.proxymon", "org.proxydroid",
        "com.httpcanary.pro", "tech.httptoolkit.android.v1",
        // Hook
        "de.robv.android.xposed.installer", "org.lsposed.manager", "org.meowcat.edxposed.manager",
        "com.topjohnwu.magisk", "io.github.huskydg.magisk", "me.weishu.kernelsu"
    )

    /** Signature connue de GameGuardian renommé : nom d'activité caractéristique. */
    private val ggActivityMarkers = listOf("catch_.me_.if_.you_.can_", "gameguardian")

    @Volatile private var cachedPackageScan: List<String>? = null
    @Volatile private var lastScanAt = 0L

    fun run(context: Context): List<String> {
        val flags = mutableListOf<String>()
        if (isDebugged()) flags.add("debugger")
        if (isRooted()) flags.add("root")
        flags.addAll(scanMemoryMaps())
        if (isFridaPortOpen()) flags.add("frida")
        if (isCloned(context)) flags.add("parallel_space")
        if (hasSystemProxy()) flags.add("proxy")
        if (!CamerVpnService.isRunning && isOtherVpnActive(context)) flags.add("capture_vpn")
        flags.addAll(scanPackages(context))
        return flags.distinct()
    }

    private fun isDebugged(): Boolean {
        if (Debug.isDebuggerConnected() || Debug.waitingForDebugger()) return true
        return try {
            File("/proc/self/status").readLines()
                .firstOrNull { it.startsWith("TracerPid:") }
                ?.substringAfter(":")?.trim()?.toIntOrNull()?.let { it > 0 } ?: false
        } catch (_: Exception) {
            false
        }
    }

    fun isRooted(): Boolean {
        val paths = arrayOf(
            "/system/app/Superuser.apk", "/sbin/su", "/system/bin/su", "/system/xbin/su",
            "/data/local/xbin/su", "/data/local/bin/su", "/system/sd/xbin/su",
            "/system/bin/failsafe/su", "/data/local/su", "/su/bin/su", "/data/adb/magisk"
        )
        if (paths.any { File(it).exists() }) return true
        return Build.TAGS?.contains("test-keys") == true
    }

    private fun scanMemoryMaps(): List<String> {
        val out = mutableListOf<String>()
        try {
            val maps = File("/proc/self/maps").readText().lowercase()
            if (maps.contains("frida") || maps.contains("gum-js") || maps.contains("gadget")) out.add("frida")
            if (maps.contains("xposed") || maps.contains("lsposed") || maps.contains("edxp") ||
                maps.contains("substrate") || maps.contains("lspd")
            ) out.add("xposed")
        } catch (_: Exception) {
        }
        return out
    }

    private fun isFridaPortOpen(): Boolean {
        for (port in intArrayOf(27042, 27043)) {
            try {
                Socket().use { s ->
                    s.connect(InetSocketAddress("127.0.0.1", port), 150)
                    return true
                }
            } catch (_: Exception) {
            }
        }
        return false
    }

    private fun isCloned(context: Context): Boolean {
        val dir = context.filesDir.absolutePath
        val expected = context.packageName
        if (!dir.contains(expected)) return true
        val lower = dir.lowercase()
        if (lower.contains("parallel") || lower.contains("virtual") || lower.contains("dualspace")) return true
        // Un utilisateur Android secondaire anormal (ex. /data/user/999) = clonage
        val m = Regex("/data/user/(\\d+)/").find(dir)
        val user = m?.groupValues?.get(1)?.toIntOrNull() ?: 0
        return user >= 900
    }

    private fun hasSystemProxy(): Boolean {
        val host = System.getProperty("http.proxyHost")
        val port = System.getProperty("http.proxyPort")
        return !host.isNullOrBlank() && !port.isNullOrBlank() && port != "-1"
    }

    private fun isOtherVpnActive(context: Context): Boolean {
        return try {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            val caps = cm.getNetworkCapabilities(cm.activeNetwork) ?: return false
            caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
        } catch (_: Exception) {
            false
        }
    }

    /** Analyse des applications installées (mise en cache 5 minutes). */
    private fun scanPackages(context: Context): List<String> {
        val now = System.currentTimeMillis()
        cachedPackageScan?.let { if (now - lastScanAt < 5 * 60_000) return it }
        val found = mutableListOf<String>()
        val pm = context.packageManager
        try {
            @Suppress("DEPRECATION")
            val installed = pm.getInstalledPackages(PackageManager.GET_ACTIVITIES)
            for (p in installed) {
                val pkg = p.packageName
                if (pkg == context.packageName) continue
                if (bannedPackages.contains(pkg)) {
                    found.add("pkg:$pkg")
                    continue
                }
                val acts = p.activities ?: continue
                if (acts.any { a -> ggActivityMarkers.any { a.name.lowercase().contains(it) } }) {
                    found.add("gameguardian:$pkg")
                }
            }
        } catch (_: Exception) {
            // Si l'analyse complète échoue, on vérifie au moins la liste connue
            for (pkg in bannedPackages) {
                try {
                    pm.getPackageInfo(pkg, 0)
                    found.add("pkg:$pkg")
                } catch (_: Exception) {
                }
            }
        }
        cachedPackageScan = found
        lastScanAt = now
        return found
    }
}
