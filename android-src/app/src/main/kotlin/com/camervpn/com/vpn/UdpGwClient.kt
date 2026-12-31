package com.camervpn.com.vpn

import com.jcraft.jsch.ChannelDirectTCPIP
import com.jcraft.jsch.Session
import java.io.DataInputStream
import java.io.OutputStream
import java.net.InetAddress
import java.util.concurrent.ConcurrentHashMap
import kotlin.concurrent.thread

/**
 * Client BadVPN udpgw : fait passer l'UDP dans le tunnel SSH (comme HTTP Custom).
 * Un seul canal SSH direct-tcpip vers 127.0.0.1:<udpgwPort> côté serveur.
 *
 * Format d'un paquet (badvpn udpgw_proto.h) :
 *   longueur  : uint16 little-endian (taille de ce qui suit)
 *   flags     : uint8   (1 = keepalive, 2 = rebind, 4 = dns, 8 = ipv6)
 *   conid     : uint16 little-endian
 *   adresse   : IPv4 (4 octets) ou IPv6 (16 octets), ordre réseau
 *   port      : uint16 big-endian (ordre réseau)
 *   données   : le datagramme UDP
 */
class UdpGwClient(
    private val sessionProvider: () -> Session?,
    private val udpgwPort: Int,
    private val log: (String) -> Unit
) {
    fun interface Receiver { fun onPacket(addr: ByteArray, port: Int, data: ByteArray, len: Int) }

    private val lock = Any()
    @Volatile private var channel: ChannelDirectTCPIP? = null
    @Volatile private var out: OutputStream? = null
    @Volatile private var closed = false
    private val receivers = ConcurrentHashMap<Int, Receiver>()
    private var nextId = 1

    fun allocate(r: Receiver): Int = synchronized(lock) {
        var id = nextId
        repeat(65535) {
            if (!receivers.containsKey(id)) {
                receivers[id] = r
                nextId = if (id >= 65535) 1 else id + 1
                return id
            }
            id = if (id >= 65535) 1 else id + 1
        }
        throw IllegalStateException("udpgw : plus d'identifiants libres")
    }

    fun release(conid: Int) { receivers.remove(conid) }

    /** Envoie un datagramme. Ouvre le canal si besoin. */
    fun send(conid: Int, addr: ByteArray, port: Int, data: ByteArray, off: Int, len: Int) {
        if (closed) return
        val ipv6 = addr.size == 16
        var flags = if (ipv6) 8 else 0
        if (port == 53) flags = flags or 4
        val bodyLen = 1 + 2 + addr.size + 2 + len
        if (bodyLen > 65535) return
        val pkt = ByteArray(2 + bodyLen)
        var i = 0
        pkt[i++] = (bodyLen and 0xFF).toByte(); pkt[i++] = (bodyLen shr 8).toByte()
        pkt[i++] = flags.toByte()
        pkt[i++] = (conid and 0xFF).toByte(); pkt[i++] = (conid shr 8).toByte()
        System.arraycopy(addr, 0, pkt, i, addr.size); i += addr.size
        pkt[i++] = (port shr 8).toByte(); pkt[i++] = (port and 0xFF).toByte()
        System.arraycopy(data, off, pkt, i, len)
        synchronized(lock) {
            try {
                val o = ensureOpen() ?: return
                o.write(pkt); o.flush()
            } catch (e: Exception) {
                log("udpgw : envoi impossible (${e.message}).")
                resetChannel()
            }
        }
    }

    private fun ensureOpen(): OutputStream? {
        val c = channel
        if (c != null && c.isConnected && !c.isClosed) return out
        val s = sessionProvider() ?: return null
        if (!s.isConnected) return null
        val ch = s.getStreamForwarder("127.0.0.1", udpgwPort) as ChannelDirectTCPIP
        val ins = DataInputStream(ch.inputStream)
        val os = ch.outputStream
        ch.connect(10_000)
        channel = ch; out = os
        log("udpgw : UDP activé via SSH (port $udpgwPort).")
        thread(name = "camer-udpgw", isDaemon = true) { readLoop(ch, ins) }
        return os
    }

    private fun readLoop(ch: ChannelDirectTCPIP, ins: DataInputStream) {
        val buf = ByteArray(65536)
        try {
            while (!closed) {
                val l0 = ins.read(); val l1 = ins.read()
                if (l0 < 0 || l1 < 0) break
                val len = l0 or (l1 shl 8)
                if (len < 3) { ins.readFully(buf, 0, len); continue }
                ins.readFully(buf, 0, len)
                val flags = buf[0].toInt() and 0xFF
                val conid = (buf[1].toInt() and 0xFF) or ((buf[2].toInt() and 0xFF) shl 8)
                if (flags and 1 != 0) continue // keepalive
                val alen = if (flags and 8 != 0) 16 else 4
                if (len < 3 + alen + 2) continue
                val addr = buf.copyOfRange(3, 3 + alen)
                val port = ((buf[3 + alen].toInt() and 0xFF) shl 8) or (buf[4 + alen].toInt() and 0xFF)
                val start = 5 + alen
                val r = receivers[conid] ?: continue
                r.onPacket(addr, port, buf.copyOfRange(start, len), len - start)
            }
        } catch (_: Exception) {
        } finally {
            synchronized(lock) { if (channel === ch) resetChannel() }
        }
    }

    private fun resetChannel() {
        try { channel?.disconnect() } catch (_: Exception) {}
        channel = null; out = null
    }

    fun close() {
        closed = true
        synchronized(lock) { resetChannel() }
        receivers.clear()
    }

    companion object {
        fun parseHost(host: String): ByteArray? = try {
            if (host.all { it.isDigit() || it == '.' } || host.contains(':'))
                InetAddress.getByName(host).address else null
        } catch (_: Exception) { null }
    }
}
