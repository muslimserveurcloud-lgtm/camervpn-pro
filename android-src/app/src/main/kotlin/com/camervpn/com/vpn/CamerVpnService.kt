package com.camervpn.com.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import com.camervpn.com.MainActivity
import com.camervpn.com.R
import org.json.JSONObject
import java.io.File

/**
 * Service VPN natif de CAMER VPN.
 * TUN Android -> hev-socks5-tunnel -> SOCKS5 127.0.0.1:10808 -> Xray (V2Ray) ou SSH.
 * La limite d'octets et l'expiration sont appliquées ici, même si l'application est fermée.
 */
class CamerVpnService : VpnService() {

    companion object {
        private const val ACTION_START = "com.camervpn.com.START"
        private const val ACTION_STOP = "com.camervpn.com.STOP"
        private const val EXTRA_CONFIG = "config"
        private const val CHANNEL_ID = "camer_vpn"
        private const val NOTIF_ID = 1
        private const val PREFS = "camer_vpn_state"

        @Volatile var isRunning = false
            private set
        @Volatile private var state = "disconnected"
        @Volatile private var lastError = ""
        @Volatile private var sessionBytes = 0L
        private val logs = ArrayDeque<String>()

        fun start(context: Context, configJson: String) {
            val i = Intent(context, CamerVpnService::class.java)
                .setAction(ACTION_START).putExtra(EXTRA_CONFIG, configJson)
            if (Build.VERSION.SDK_INT >= 26) context.startForegroundService(i) else context.startService(i)
        }

        fun stop(context: Context) {
            val i = Intent(context, CamerVpnService::class.java).setAction(ACTION_STOP)
            context.startService(i)
        }

        @Synchronized
        fun log(line: String) {
            logs.addLast(line)
            while (logs.size > 200) logs.removeFirst()
        }

        @Synchronized
        fun statusMap(): Map<String, Any> = mapOf(
            "running" to isRunning,
            "state" to state,
            "error" to lastError,
            "session_bytes" to sessionBytes,
            "logs" to logs.toList()
        )
    }

    private var tun: ParcelFileDescriptor? = null
    private var xray: XrayEngine? = null
    private var ssh: SshEngine? = null
    private var dnstt: DnsttEngine? = null
    private var config: JSONObject? = null
    private var serverId = ""
    private var limitBytes = -1L
    private var deadlineElapsed = 0L
    private var killSwitch = true
    private var autoReconnect = true
    private var lastTx = 0L
    private var lastRx = 0L
    private var stopping = false
    private var reconnecting = false
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    private val handler = Handler(Looper.getMainLooper())

    private val monitor = object : Runnable {
        override fun run() {
            tick()
            if (isRunning) handler.postDelayed(this, 2000)
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopping = true
                shutdown("Déconnecté")
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_START -> {
                val cfg = intent.getStringExtra(EXTRA_CONFIG) ?: return START_NOT_STICKY
                getSharedPreferences(PREFS, MODE_PRIVATE).edit().putString("last_config", cfg).apply()
                startForegroundCompat("Connexion en cours…")
                Thread { connect(JSONObject(cfg)) }.start()
            }
            else -> {
                // Redémarrage par Android (START_STICKY) : on reprend la dernière configuration.
                val cfg = getSharedPreferences(PREFS, MODE_PRIVATE).getString("last_config", null)
                if (cfg != null && autoReconnectSaved()) {
                    startForegroundCompat("Reconnexion…")
                    Thread { connect(JSONObject(cfg)) }.start()
                } else {
                    stopSelf()
                }
            }
        }
        return START_STICKY
    }

    private fun autoReconnectSaved(): Boolean = try {
        JSONObject(getSharedPreferences(PREFS, MODE_PRIVATE).getString("last_config", "{}")!!)
            .optBoolean("auto_reconnect", true)
    } catch (_: Exception) {
        false
    }

    // ------------------------------------------------------------ connexion

    @Synchronized
    private fun connect(cfg: JSONObject) {
        stopping = false
        config = cfg
        serverId = cfg.optString("server_id")
        limitBytes = cfg.optLong("byte_limit", -1L)
        val remainingMs = cfg.optLong("remaining_ms", -1L)
        deadlineElapsed = if (remainingMs > 0) SystemClock.elapsedRealtime() + remainingMs else 0L
        killSwitch = cfg.optBoolean("kill_switch", true)
        autoReconnect = cfg.optBoolean("auto_reconnect", true)
        state = "connecting"
        lastError = ""
        if (limitBytes == 0L) { fail("Ton forfait de données est épuisé."); return }
        if (remainingMs == 0L) { fail("Ton abonnement a expiré."); return }
        try {
            stopEngines()
            startEngine(cfg)
            establishTun(cfg)
            startHev(cfg)
            isRunning = true
            state = "connected"
            lastTx = 0; lastRx = 0
            log("Connecté à ${cfg.optString("server_name")}.")
            updateNotification("Connecté : ${cfg.optString("server_name")}")
            registerNetworkWatcher()
            handler.removeCallbacks(monitor)
            handler.post(monitor)
        } catch (e: Throwable) {
            fail("Échec de connexion : ${e.message ?: e.javaClass.simpleName}")
        }
    }

    private fun startEngine(cfg: JSONObject) {
        when (val engine = cfg.optString("engine")) {
            "xray" -> {
                val arr = cfg.optJSONArray("links")
                val links = (0 until (arr?.length() ?: 0)).map { arr!!.getString(it) }
                val built = XrayConfigBuilder.build(links, cfg.optBoolean("block_quic", true))
                built.errors.forEach { log(it) }
                if (built.count == 0) throw IllegalStateException(built.errors.firstOrNull() ?: "Aucun lien")
                log("Xray ${XrayEngine.version()} : ${built.count} lien(s)" + if (built.count > 1) " en rotation leastLoad." else ".")
                File(filesDir, "xray_last.json").writeText(built.json)
                xray = XrayEngine(this).also { it.start(built.json) }
            }
            "ssh" -> {
                val s = cfg.getJSONObject("ssh")
                var host = s.getString("host")
                var port = s.getInt("port")
                var tls = s.optBoolean("tls", false)
                var payload = s.optString("payload")
                var proxyHost: String? = s.optString("proxy_host").ifBlank { null }
                var proxyPort = s.optInt("proxy_port", 0)
                val d = s.optJSONObject("dnstt")
                if (d != null) {
                    // SlowDNS : SSH passe par le tunnel DNS local
                    val engine = DnsttEngine(
                        this,
                        resolver = d.optString("resolver"),
                        domain = d.optString("domain"),
                        publicKey = d.optString("public_key"),
                        log = { log(it) }
                    )
                    dnstt = engine
                    engine.start()
                    host = "127.0.0.1"; port = engine.localPort
                    tls = false; payload = ""; proxyHost = null; proxyPort = 0
                }
                ssh = SshEngine(
                    mode = s.optString("mode", "ssh"),
                    host = host,
                    port = port,
                    sni = s.optString("sni"),
                    username = s.getString("username"),
                    password = s.getString("password"),
                    payload = payload,
                    proxyHost = proxyHost,
                    proxyPort = proxyPort,
                    useTls = tls,
                    udpgwPort = s.optInt("udpgw_port", 0),
                    log = { log(it) }
                ).also { it.start() }
            }
            else -> throw IllegalStateException("Protocole « $engine » non pris en charge par cette version.")
        }
    }

    private fun establishTun(cfg: JSONObject) {
        val b = Builder()
            .setSession(cfg.optString("server_name", "CAMER VPN"))
            .setMtu(1500)
            .addAddress("198.18.0.1", 30)
            .addRoute("0.0.0.0", 0)
            .addDnsServer("198.18.0.2")
        try { b.addDisallowedApplication(packageName) } catch (_: Exception) {}
        if (Build.VERSION.SDK_INT >= 29) b.setMetered(false)
        val intent = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE
        )
        b.setConfigureIntent(intent)
        tun?.close()
        tun = b.establish() ?: throw IllegalStateException("Autorisation VPN refusée")
    }

    private fun startHev(cfg: JSONObject) {
        // Xray et SSH (via udpgw) acceptent tous deux SOCKS5 UDP ASSOCIATE
        val udp = "udp"
        val yaml = """
            tunnel:
              mtu: 1500
              ipv4: 198.18.0.1
            socks5:
              port: ${XrayConfigBuilder.SOCKS_PORT}
              address: 127.0.0.1
              udp: '$udp'
            mapdns:
              address: 198.18.0.2
              port: 53
              network: 100.64.0.0
              netmask: 255.192.0.0
              cache-size: 10000
            misc:
              task-stack-size: 81920
              tcp-read-write-timeout: 300000
              udp-read-write-timeout: 60000
              log-level: warn
        """.trimIndent()
        val f = File(filesDir, "hev.yml")
        f.writeText(yaml)
        val fd = tun!!.fd
        if (!TProxyService.TProxyStartService(f.absolutePath, fd)) {
            throw IllegalStateException("Le tunnel TUN n'a pas démarré")
        }
    }

    // ------------------------------------------------------------ surveillance

    private fun tick() {
        val stats = try { TProxyService.TProxyGetStats() } catch (_: Throwable) { null }
        if (stats != null && stats.size >= 4) {
            val tx = stats[1]; val rx = stats[3]
            val delta = (tx - lastTx).coerceAtLeast(0) + (rx - lastRx).coerceAtLeast(0)
            lastTx = tx; lastRx = rx
            if (delta > 0) {
                sessionBytes += delta
                UsageStore.add(this, serverId, delta)
                if (limitBytes > 0) {
                    limitBytes = (limitBytes - delta).coerceAtLeast(0)
                    if (limitBytes == 0L) { blockAndStop("Forfait de données épuisé."); return }
                }
            }
        }
        if (deadlineElapsed > 0 && SystemClock.elapsedRealtime() >= deadlineElapsed) {
            blockAndStop("Abonnement expiré.")
            return
        }
        // Moteur tombé : reconnexion automatique
        val engineDown = (xray != null && !xray!!.isRunning) || (ssh != null && !ssh!!.isAlive) ||
            (dnstt != null && !dnstt!!.isAlive)
        if (engineDown && !stopping) reconnect("Moteur déconnecté")
    }

    private fun registerNetworkWatcher() {
        if (networkCallback != null) return
        val cm = getSystemService(CONNECTIVITY_SERVICE) as ConnectivityManager
        val cb = object : ConnectivityManager.NetworkCallback() {
            private var lost = false
            override fun onLost(network: Network) { lost = true; log("Réseau perdu…") }
            override fun onAvailable(network: Network) {
                if (lost) { lost = false; reconnect("Réseau revenu") }
            }
        }
        val req = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        try {
            cm.registerNetworkCallback(req, cb)
            networkCallback = cb
        } catch (_: Exception) {
        }
    }

    private fun reconnect(reason: String) {
        if (!autoReconnect || stopping || reconnecting) return
        val cfg = config ?: return
        reconnecting = true
        state = "reconnecting"
        log("$reason : reconnexion automatique…")
        updateNotification("Reconnexion…")
        Thread {
            try {
                Thread.sleep(2000)
                // On garde le TUN ouvert (Kill Switch) et on relance seulement le moteur.
                stopEngines()
                startEngine(cfg)
                state = "connected"
                log("Reconnecté.")
                updateNotification("Connecté : ${cfg.optString("server_name")}")
            } catch (e: Throwable) {
                log("Reconnexion échouée : ${e.message}")
                handler.postDelayed({ reconnecting = false; reconnect("Nouvel essai") }, 5000)
                return@Thread
            }
            reconnecting = false
        }.start()
    }

    private fun blockAndStop(message: String) {
        log(message)
        lastError = message
        stopping = true
        getSharedPreferences(PREFS, MODE_PRIVATE).edit().remove("last_config").apply()
        shutdown(message)
        stopSelf()
    }

    private fun fail(message: String) {
        log(message)
        lastError = message
        state = "error"
        if (killSwitch && tun != null && !stopping) {
            // Kill Switch : le TUN reste en place, aucun trafic ne sort hors VPN.
            updateNotification("Bloqué (Kill Switch) : $message")
            reconnect("Erreur")
        } else {
            shutdown(message)
            stopSelf()
        }
    }

    private fun stopEngines() {
        try { xray?.stop() } catch (_: Throwable) {}
        try { ssh?.stop() } catch (_: Throwable) {}
        try { dnstt?.stop() } catch (_: Throwable) {}
        xray = null
        ssh = null
        dnstt = null
    }

    private fun shutdown(reason: String) {
        handler.removeCallbacks(monitor)
        networkCallback?.let {
            try { (getSystemService(CONNECTIVITY_SERVICE) as ConnectivityManager).unregisterNetworkCallback(it) } catch (_: Exception) {}
        }
        networkCallback = null
        try { TProxyService.TProxyStopService() } catch (_: Throwable) {}
        stopEngines()
        try { tun?.close() } catch (_: Exception) {}
        tun = null
        isRunning = false
        state = "disconnected"
        log(reason)
        if (Build.VERSION.SDK_INT >= 24) stopForeground(STOP_FOREGROUND_REMOVE)
        else @Suppress("DEPRECATION") stopForeground(true)
    }

    override fun onRevoke() {
        stopping = true
        shutdown("VPN arrêté par Android")
        stopSelf()
    }

    override fun onDestroy() {
        if (isRunning) shutdown("Service arrêté")
        super.onDestroy()
    }

    // ------------------------------------------------------------ notification

    private fun buildNotification(text: String): Notification {
        val nm = getSystemService(NOTIFICATION_SERVICE) as NotificationManager
        if (Build.VERSION.SDK_INT >= 26 && nm.getNotificationChannel(CHANNEL_ID) == null) {
            nm.createNotificationChannel(
                NotificationChannel(CHANNEL_ID, "CAMER VPN", NotificationManager.IMPORTANCE_LOW)
            )
        }
        val open = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE
        )
        val stopI = PendingIntent.getService(
            this, 1, Intent(this, CamerVpnService::class.java).setAction(ACTION_STOP), PendingIntent.FLAG_IMMUTABLE
        )
        val b = if (Build.VERSION.SDK_INT >= 26) Notification.Builder(this, CHANNEL_ID)
        else @Suppress("DEPRECATION") Notification.Builder(this)
        return b.setContentTitle("CAMER VPN")
            .setContentText(text)
            .setSmallIcon(R.drawable.ic_stat_vpn)
            .setContentIntent(open)
            .setOngoing(true)
            .addAction(Notification.Action.Builder(null, "Déconnecter", stopI).build())
            .build()
    }

    private fun startForegroundCompat(text: String) {
        val n = buildNotification(text)
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIF_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIF_ID, n)
        }
    }

    private fun updateNotification(text: String) {
        val nm = getSystemService(NOTIFICATION_SERVICE) as NotificationManager
        nm.notify(NOTIF_ID, buildNotification(text))
    }
}
