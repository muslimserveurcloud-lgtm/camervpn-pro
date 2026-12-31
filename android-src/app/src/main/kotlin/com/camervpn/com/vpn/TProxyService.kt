package com.camervpn.com.vpn

/**
 * Liaison JNI vers hev-socks5-tunnel (libhev-socks5-tunnel.so).
 * La bibliothèque est compilée par le workflow avec PKGNAME=com/camervpn/com/vpn.
 */
object TProxyService {
    init {
        System.loadLibrary("hev-socks5-tunnel")
    }

    @JvmStatic external fun TProxyStartService(configPath: String, fd: Int): Boolean
    @JvmStatic external fun TProxyStopService(): Boolean
    @JvmStatic external fun TProxyIsRunning(): Boolean
    /** [tx_packets, tx_bytes, rx_packets, rx_bytes] */
    @JvmStatic external fun TProxyGetStats(): LongArray?
}
