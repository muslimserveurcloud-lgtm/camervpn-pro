package com.camervpn.com.vpn

import com.jcraft.jsch.JSch
import com.jcraft.jsch.Proxy
import com.jcraft.jsch.Session
import com.jcraft.jsch.SocketFactory
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.SocketAddress
import java.util.concurrent.ConcurrentHashMap
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.util.concurrent.Executors
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager
import kotlin.concurrent.thread

/**
 * Moteur SSH CAMER VPN (comme HTTP Custom / NPV Tunnel).
 * Modes :
 *  - ssh       : SSH direct (payload optionnel envoyé avant SSH)
 *  - ssh_ssl   : TLS (SNI personnalisé) puis SSH
 *  - websocket : payload HTTP (Upgrade) puis SSH, avec ou sans TLS
 *  - UDP       : SOCKS5 UDP ASSOCIATE envoyé au serveur via BadVPN udpgw (udpgwPort)
 *  - SlowDNS   : host = 127.0.0.1 (client DNSTT local lancé par CamerVpnService)
 * Le payload est déjà résolu par l'application : [host], [sni], [crlf] remplacés.
 * Un serveur SOCKS5 local (127.0.0.1:10808) envoie chaque connexion dans un canal SSH direct-tcpip.
 */
class SshEngine(
    private val mode: String,
    private val host: String,
    private val port: Int,
    private val sni: String,
    private val username: String,
    private val password: String,
    private val payload: String,
    private val proxyHost: String?,
    private val proxyPort: Int,
    private val useTls: Boolean,
    private val udpgwPort: Int = 0,
    private val log: (String) -> Unit
) {
    @Volatile private var udpgw: UdpGwClient? = null
    @Volatile private var session: Session? = null
    @Volatile private var server: ServerSocket? = null
    @Volatile private var running = false
    private val pool = Executors.newCachedThreadPool()

    val isAlive: Boolean get() = running && session?.isConnected == true

    fun start() {
        running = true
        val jsch = JSch()
        val s = jsch.getSession(username, host, port)
        s.setPassword(password)
        s.setConfig("StrictHostKeyChecking", "no")
        s.setConfig("PreferredAuthentications", "password,keyboard-interactive")
        s.setConfig("compression.s2c", "none")
        s.setConfig("compression.c2s", "none")
        s.setServerAliveInterval(15_000)
        s.setServerAliveCountMax(3)
        s.setProxy(TunnelProxy())
        log("SSH : connexion à $host:$port ($mode)…")
        s.connect(20_000)
        session = s
        log("SSH : authentifié en tant que $username.")
        if (udpgwPort in 1..65535) udpgw = UdpGwClient({ session }, udpgwPort, log)
        startSocks()
    }

    fun stop() {
        running = false
        try { udpgw?.close() } catch (_: Exception) {}
        try { server?.close() } catch (_: Exception) {}
        try { session?.disconnect() } catch (_: Exception) {}
        pool.shutdownNow()
    }

    // ---------------- Transport avant SSH : proxy, TLS/SNI, payload ----------------

    private inner class TunnelProxy : Proxy {
        private var socket: Socket? = null
        private var input: InputStream? = null
        private var output: OutputStream? = null

        override fun connect(socketFactory: SocketFactory?, h: String?, p: Int, timeout: Int) {
            val targetHost = proxyHost?.takeIf { it.isNotBlank() } ?: host
            val targetPort = if (!proxyHost.isNullOrBlank() && proxyPort > 0) proxyPort else port
            val raw = Socket()
            raw.tcpNoDelay = true
            raw.keepAlive = true
            raw.connect(InetSocketAddress(targetHost, targetPort), if (timeout > 0) timeout else 20_000)
            var sock: Socket = raw
            if (useTls) {
                val ctx = SSLContext.getInstance("TLS")
                ctx.init(null, arrayOf<TrustManager>(TrustAll), SecureRandom())
                val ssl = ctx.socketFactory.createSocket(raw, targetHost, targetPort, true) as SSLSocket
                val params = ssl.sslParameters
                params.serverNames = listOf(SNIHostName(sni.ifBlank { host }))
                ssl.sslParameters = params
                ssl.startHandshake()
                log("TLS : poignée de main OK (SNI ${sni.ifBlank { host }}).")
                sock = ssl
            }
            val ins = BufferedInputStream(sock.getInputStream(), 32 * 1024)
            val outs = sock.getOutputStream()
            if (payload.isNotEmpty()) {
                outs.write(payload.toByteArray(Charsets.ISO_8859_1))
                outs.flush()
                log("Payload envoyé (${payload.length} octets).")
                if (payload.contains("HTTP/", ignoreCase = true)) readHttpResponse(ins)
            }
            socket = sock
            input = ins
            output = outs
        }

        /** Lit les réponses HTTP (101/200) jusqu'à la bannière SSH. */
        private fun readHttpResponse(ins: BufferedInputStream) {
            repeat(3) {
                ins.mark(8)
                val peek = ByteArray(4)
                var got = 0
                while (got < 4) {
                    val n = ins.read(peek, got, 4 - got)
                    if (n < 0) return
                    got += n
                }
                ins.reset()
                if (String(peek, Charsets.ISO_8859_1) == "SSH-") return
                val head = readHeaders(ins) ?: return
                val status = head.lineSequence().firstOrNull() ?: ""
                log("Réponse : $status")
                if (status.contains(" 101") || status.contains(" 200")) return
            }
        }

        private fun readHeaders(ins: InputStream): String? {
            val buf = ByteArrayOutputStream()
            var last4 = 0
            while (buf.size() < 16_384) {
                val b = ins.read()
                if (b < 0) return null
                buf.write(b)
                last4 = (last4 shl 8) or b
                if (last4 == 0x0D0A0D0A) break
            }
            return String(buf.toByteArray(), Charsets.ISO_8859_1)
        }

        override fun getInputStream(): InputStream? = input
        override fun getOutputStream(): OutputStream? = output
        override fun getSocket(): Socket? = socket
        override fun close() {
            try { socket?.close() } catch (_: Exception) {}
        }
    }

    private object TrustAll : X509TrustManager {
        override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
        override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
        override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()
    }

    // ---------------- Serveur SOCKS5 local ----------------

    private fun startSocks() {
        val ss = ServerSocket(XrayConfigBuilder.SOCKS_PORT, 128, InetAddress.getByName("127.0.0.1"))
        ss.reuseAddress = true
        server = ss
        thread(name = "camer-socks", isDaemon = true) {
            while (running) {
                val client = try { ss.accept() } catch (_: Exception) { break }
                pool.execute { handleClient(client) }
            }
        }
        log("SOCKS5 local prêt sur 127.0.0.1:${XrayConfigBuilder.SOCKS_PORT}.")
    }

    private fun handleClient(client: Socket) {
        try {
            client.tcpNoDelay = true
            val ins = client.getInputStream()
            val outs = client.getOutputStream()
            // Salutation
            if (ins.read() != 5) { client.close(); return }
            val nMethods = ins.read()
            repeat(nMethods) { ins.read() }
            outs.write(byteArrayOf(5, 0))
            // Requête
            val ver = ins.read(); val cmd = ins.read(); ins.read()
            val atyp = ins.read()
            if (ver != 5) { client.close(); return }
            val dstHost = when (atyp) {
                1 -> ByteArray(4).also { readFully(ins, it) }.joinToString(".") { (it.toInt() and 0xFF).toString() }
                3 -> { val len = ins.read(); String(ByteArray(len).also { readFully(ins, it) }) }
                4 -> InetAddress.getByAddress(ByteArray(16).also { readFully(ins, it) }).hostAddress ?: ""
                else -> { client.close(); return }
            }
            val dstPort = (ins.read() shl 8) or ins.read()
            if (cmd == 3) { handleUdpAssociate(client); return }
            if (cmd != 1) {
                outs.write(byteArrayOf(5, 7, 0, 1, 0, 0, 0, 0, 0, 0)); client.close(); return
            }
            val s = session
            if (s == null || !s.isConnected) {
                outs.write(byteArrayOf(5, 1, 0, 1, 0, 0, 0, 0, 0, 0)); client.close(); return
            }
            val channel = s.getStreamForwarder(dstHost, dstPort)
            val chIn = channel.inputStream
            val chOut = channel.outputStream
            channel.connect(15_000)
            outs.write(byteArrayOf(5, 0, 0, 1, 0, 0, 0, 0, 0, 0))
            outs.flush()
            val up = pool.submit { pipe(ins, chOut) }
            pipe(chIn, outs)
            up.cancel(true)
            channel.disconnect()
        } catch (_: Exception) {
        } finally {
            try { client.close() } catch (_: Exception) {}
        }
    }

    // ---------------- UDP : SOCKS5 UDP ASSOCIATE -> udpgw ----------------

    private fun handleUdpAssociate(client: Socket) {
        val gw = udpgw
        val outs = client.getOutputStream()
        if (gw == null) {
            // Pas de udpgw configuré : l'UDP est refusé (le TCP marche quand même).
            outs.write(byteArrayOf(5, 7, 0, 1, 0, 0, 0, 0, 0, 0)); client.close(); return
        }
        val udp = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
        val lp = udp.localPort
        outs.write(byteArrayOf(5, 0, 0, 1, 127, 0, 0, 1, (lp shr 8).toByte(), (lp and 0xFF).toByte()))
        outs.flush()
        val flows = ConcurrentHashMap<String, Int>()
        val peerRef = java.util.concurrent.atomic.AtomicReference<SocketAddress?>(null)
        val reader = thread(name = "camer-udp", isDaemon = true) {
            val buf = ByteArray(65536)
            try {
                while (running && !udp.isClosed) {
                    val dp = DatagramPacket(buf, buf.size)
                    udp.receive(dp)
                    peerRef.set(dp.socketAddress)
                    val n = dp.length
                    if (n < 10 || buf[2].toInt() != 0) continue // fragmentation non gérée
                    var i = 3
                    val addr: ByteArray = when (buf[i++].toInt()) {
                        1 -> buf.copyOfRange(i, i + 4).also { i += 4 }
                        4 -> buf.copyOfRange(i, i + 16).also { i += 16 }
                        3 -> {
                            val l = buf[i++].toInt() and 0xFF
                            val name = String(buf, i, l, Charsets.ISO_8859_1); i += l
                            try { InetAddress.getByName(name).address } catch (_: Exception) { continue }
                        }
                        else -> continue
                    }
                    if (i + 2 > n) continue
                    val port = ((buf[i].toInt() and 0xFF) shl 8) or (buf[i + 1].toInt() and 0xFF); i += 2
                    val key = addr.joinToString(".") { (it.toInt() and 0xFF).toString() } + ":" + port
                    val conid = flows.getOrPut(key) {
                        gw.allocate { a, p, data, len ->
                            val to = peerRef.get() ?: return@allocate
                            val head = if (a.size == 16) 22 else 10
                            val pkt = ByteArray(head + len)
                            pkt[3] = if (a.size == 16) 4 else 1
                            System.arraycopy(a, 0, pkt, 4, a.size)
                            pkt[4 + a.size] = (p shr 8).toByte(); pkt[5 + a.size] = (p and 0xFF).toByte()
                            System.arraycopy(data, 0, pkt, head, len)
                            try { udp.send(DatagramPacket(pkt, pkt.size, to)) } catch (_: Exception) {}
                        }
                    }
                    gw.send(conid, addr, port, buf, i, n - i)
                }
            } catch (_: Exception) {}
        }
        try {
            // L'association dure tant que la connexion TCP de contrôle reste ouverte.
            val ins = client.getInputStream()
            while (running && ins.read() >= 0) { }
        } catch (_: Exception) {
        } finally {
            try { udp.close() } catch (_: Exception) {}
            flows.values.forEach { gw.release(it) }
            reader.interrupt()
            try { client.close() } catch (_: Exception) {}
        }
    }

    private fun readFully(ins: InputStream, b: ByteArray) {
        var off = 0
        while (off < b.size) {
            val n = ins.read(b, off, b.size - off)
            if (n < 0) throw java.io.EOFException()
            off += n
        }
    }

    private fun pipe(from: InputStream, to: OutputStream) {
        val buf = ByteArray(32 * 1024)
        try {
            while (true) {
                val n = from.read(buf)
                if (n < 0) break
                to.write(buf, 0, n)
                to.flush()
            }
        } catch (_: Exception) {
        } finally {
            try { to.close() } catch (_: Exception) {}
        }
    }
}
