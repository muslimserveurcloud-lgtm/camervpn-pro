package com.camervpn.com

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.SystemClock
import com.camervpn.com.vpn.CamerVpnService
import com.camervpn.com.vpn.UsageStore
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import org.json.JSONObject

/**
 * Point d'entrée Android de CAMER VPN.
 * Toutes les fonctions natives passent par le canal "camer_vpn/native".
 */
class MainActivity : FlutterActivity() {

    companion object {
        private const val CHANNEL = "camer_vpn/native"
        private const val REQ_VPN = 7001
        private const val REQ_PHONE = 7002
        private const val REQ_NOTIF = 7003
    }

    private var pendingVpnResult: MethodChannel.Result? = null
    private var pendingVpnConfig: String? = null
    private var pendingUssd: Triple<String, String, MethodChannel.Result>? = null

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        CrashReporter.install(applicationContext)
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, CHANNEL)
            .setMethodCallHandler { call, result -> handle(call, result) }
    }

    private fun handle(call: MethodCall, result: MethodChannel.Result) {
        try {
            when (call.method) {
                "getAndroidId" -> result.success(NativeBridge.getAndroidId(this))
                "elapsedRealtimeMs" -> result.success(SystemClock.elapsedRealtime())
                "getAppSignatureSha256" -> result.success(NativeBridge.getSignatureSha256(this))
                "getVersionCode" -> result.success(NativeBridge.getVersionCode(this))
                "getDeviceInfo" -> result.success(NativeBridge.getDeviceInfo())
                "runSecurityGuard" -> result.success(SecurityGuard.run(this))
                "isRooted" -> result.success(SecurityGuard.isRooted())
                "startVpn" -> startVpn(call, result)
                "stopVpn" -> {
                    CamerVpnService.stop(this)
                    result.success(true)
                }
                "getVpnStatus" -> result.success(CamerVpnService.statusMap())
                "drainPendingUsage" -> result.success(UsageStore.drain(this))
                "requestBatteryExemptionOnce" -> {
                    NativeBridge.requestBatteryExemptionOnce(this)
                    result.success(null)
                }
                "getLastCrashReport" -> result.success(CrashReporter.read(this))
                "dialUssd" -> {
                    val ussd = call.argument<String>("ussd") ?: ""
                    val op = call.argument<String>("operator") ?: ""
                    dialUssdWithPermission(ussd, op, result)
                }
                else -> result.notImplemented()
            }
        } catch (e: Exception) {
            result.error("NATIVE_ERROR", e.message, null)
        }
    }

    // ---------------- VPN ----------------

    private fun startVpn(call: MethodCall, result: MethodChannel.Result) {
        @Suppress("UNCHECKED_CAST")
        val args = call.arguments as? Map<String, Any?>
        if (args == null) {
            result.error("BAD_ARGS", "Configuration VPN manquante", null)
            return
        }
        val json = JSONObject(args).toString()
        askNotificationPermission()
        val prepare = VpnService.prepare(this)
        if (prepare == null) {
            CamerVpnService.start(this, json)
            result.success(true)
        } else {
            pendingVpnResult = result
            pendingVpnConfig = json
            @Suppress("DEPRECATION")
            startActivityForResult(prepare, REQ_VPN)
        }
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        @Suppress("DEPRECATION")
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQ_VPN) {
            val res = pendingVpnResult
            val cfg = pendingVpnConfig
            pendingVpnResult = null
            pendingVpnConfig = null
            if (resultCode == Activity.RESULT_OK && cfg != null) {
                CamerVpnService.start(this, cfg)
                res?.success(true)
            } else {
                res?.success(false)
            }
        }
    }

    private fun askNotificationPermission() {
        if (Build.VERSION.SDK_INT >= 33 &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), REQ_NOTIF)
        }
    }

    // ---------------- USSD double SIM ----------------

    private fun dialUssdWithPermission(ussd: String, op: String, result: MethodChannel.Result) {
        val needed = arrayOf(Manifest.permission.CALL_PHONE, Manifest.permission.READ_PHONE_STATE)
        val missing = needed.filter { checkSelfPermission(it) != PackageManager.PERMISSION_GRANTED }
        if (missing.isEmpty()) {
            result.success(UssdDialer.dial(this, ussd, op))
        } else {
            pendingUssd = Triple(ussd, op, result)
            requestPermissions(missing.toTypedArray(), REQ_PHONE)
        }
    }

    override fun onRequestPermissionsResult(
        requestCode: Int,
        permissions: Array<out String>,
        grantResults: IntArray
    ) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode == REQ_PHONE) {
            val p = pendingUssd ?: return
            pendingUssd = null
            val granted = grantResults.isNotEmpty() && grantResults.all { it == PackageManager.PERMISSION_GRANTED }
            if (granted) {
                p.third.success(UssdDialer.dial(this, p.first, p.second))
            } else {
                p.third.success(
                    mapOf(
                        "ok" to false,
                        "message" to "Autorise « Téléphone » pour CAMER VPN afin de payer par USSD."
                    )
                )
            }
        }
    }
}
