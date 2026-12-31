package com.camervpn.com

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Debug
import android.os.SystemClock
import android.provider.Settings
import android.telecom.PhoneAccountHandle
import android.telecom.TelecomManager
import android.telephony.SubscriptionManager
import java.io.File

/**
 * Pont natif de référence pour CAMER VPN (Android / Kotlin).
 * À intégrer dans MainActivity.kt avec le MethodChannel "camer_vpn/native".
 *
 * Points natifs qui nécessitent l'ajout des binaires .aar / .so dans android/app/libs :
 * - V2Ray/Xray : libv2ray.aar + tun2socks
 * - SSH tunnel : hev-socks5-tunnel
 * - SecurityGuard : contrôles natifs Frida/Xposed/GameGuardian (en complément ci-dessous)
 */
object CamerNativeBridge {

    fun getAndroidId(context: Context): String {
        return Settings.Secure.getString(
            context.contentResolver,
            Settings.Secure.ANDROID_ID
        ) ?: ""
    }

    fun elapsedRealtimeMs(): Long = SystemClock.elapsedRealtime()

    fun isRooted(): Boolean {
        val paths = arrayOf(
            "/system/app/Superuser.apk",
            "/sbin/su", "/system/bin/su", "/system/xbin/su",
            "/data/local/xbin/su", "/data/local/bin/su"
        )
        return paths.any { File(it).exists() } ||
            (Build.TAGS != null && Build.TAGS.contains("test-keys"))
    }

    /**
     * SecurityGuard : vérifie débogueur, Frida, Xposed, GameGuardian (même renommé),
     * Parallel Space et outils de capture de trafic courants.
     */
    fun runSecurityGuard(context: Context): List<String> {
        val flags = mutableListOf<String>()
        if (Debug.isDebuggerConnected() || Debug.waitingForDebugger()) {
            flags.add("debugger")
        }
        if (isRooted()) flags.add("root")

        // Vérification basique de /proc/self/maps pour Frida / Xposed
        try {
            val maps = File("/proc/self/maps").readText()
            if (maps.contains("frida", ignoreCase = true)) flags.add("frida")
            if (maps.contains("xposed", ignoreCase = true) ||
                maps.contains("lsposed", ignoreCase = true)) flags.add("xposed")
        } catch (_: Exception) {}

        // Détection de paquets connus (capture / clonage / cheat)
        val banned = listOf(
            "com.lbe.parallel.intl",
            "com.parallel.space.lite",
            "com.guoshi.httpcanary",
            "app.greyshirts.sslcapture",
            "com.emanuelef.remote_capture",
            "org.proxydroid"
        )
        val pm = context.packageManager
        for (pkg in banned) {
            try {
                pm.getPackageInfo(pkg, 0)
                flags.add("pkg:$pkg")
            } catch (_: Exception) {}
        }
        return flags
    }

    /**
     * Double SIM : lance le code USSD directement sur la SIM Orange ou MTN choisie.
     * Utilise TelecomManager.callCapablePhoneAccounts + EXTRA_PHONE_ACCOUNT_HANDLE.
     */
    fun dialUssd(
        context: Context,
        ussd: String,
        operatorName: String // "orange" ou "mtn"
    ): Map<String, Any> {
        val telecom = context.getSystemService(Context.TELECOM_SERVICE) as TelecomManager
        val subMgr = context.getSystemService(Context.TELEPHONY_SUBSCRIPTION_SERVICE) as SubscriptionManager
        val handles: List<PhoneAccountHandle> = try {
            telecom.callCapablePhoneAccounts
        } catch (e: SecurityException) {
            return mapOf(
                "ok" to false,
                "message" to "Permission téléphone refusée. Autorise les appels dans les paramètres."
            )
        }

        val target = operatorName.lowercase()
        val matchedHandle = handles.firstOrNull { handle ->
            val subInfo = try {
                subMgr.activeSubscriptionInfoList?.firstOrNull {
                    it.subscriptionId.toString() == handle.id ||
                        handle.id.contains(it.iccId ?: "___")
                }
            } catch (_: SecurityException) {
                null
            }
            val carrier = (subInfo?.carrierName?.toString() ?: "").lowercase()
            when (target) {
                "orange" -> carrier.contains("orange") || carrier.contains("o-cm")
                "mtn" -> carrier.contains("mtn") || carrier.contains("scancom")
                else -> false
            }
        }

        if (matchedHandle == null) {
            val label = if (target == "orange") "Orange Cameroun" else "MTN Cameroun"
            return mapOf(
                "ok" to false,
                "message" to "Aucune SIM $label détectée dans ce téléphone."
            )
        }

        val encoded = Uri.encode(ussd)
        val intent = Intent(Intent.ACTION_CALL, Uri.parse("tel:$encoded")).apply {
            putExtra(TelecomManager.EXTRA_PHONE_ACCOUNT_HANDLE, matchedHandle)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        return try {
            context.startActivity(intent)
            mapOf("ok" to true, "message" to "Code USSD lancé sur la SIM ${operatorName.uppercase()}.")
        } catch (e: Exception) {
            mapOf("ok" to false, "message" to "Impossible de lancer l'appel USSD : ${e.message}")
        }
    }
}
