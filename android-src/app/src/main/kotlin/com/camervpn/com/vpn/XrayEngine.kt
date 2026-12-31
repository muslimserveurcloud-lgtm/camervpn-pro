package com.camervpn.com.vpn

import android.content.Context
import libv2ray.CoreCallbackHandler
import libv2ray.CoreController
import libv2ray.Libv2ray

/**
 * Moteur V2Ray/Xray (libv2ray.aar de AndroidLibXrayLite).
 * Xray écoute en SOCKS5 sur 127.0.0.1:10808 ; hev-socks5-tunnel lui envoie le trafic du TUN.
 */
class XrayEngine(private val context: Context) {

    @Volatile var lastStatus: String = ""
        private set

    private val callback = object : CoreCallbackHandler {
        override fun startup(): Long = 0
        override fun shutdown(): Long = 0
        override fun onEmitStatus(code: Long, message: String?): Long {
            lastStatus = message ?: ""
            return 0
        }
    }

    private val controller: CoreController by lazy {
        Libv2ray.initCoreEnv(context.filesDir.absolutePath, "")
        Libv2ray.newCoreController(callback)
    }

    fun start(configJson: String) {
        // tunFd = 0 : le TUN est géré par hev-socks5-tunnel, pas par Xray.
        controller.startLoop(configJson, 0)
    }

    val isRunning: Boolean
        get() = try { controller.isRunning } catch (_: Exception) { false }

    fun stop() {
        try {
            controller.stopLoop()
        } catch (_: Exception) {
        }
    }

    companion object {
        fun version(): String = try { Libv2ray.checkVersionX() } catch (_: Throwable) { "?" }
    }
}
