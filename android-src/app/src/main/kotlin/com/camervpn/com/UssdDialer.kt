package com.camervpn.com

import android.annotation.SuppressLint
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.telecom.PhoneAccountHandle
import android.telecom.TelecomManager
import android.telephony.SubscriptionInfo
import android.telephony.SubscriptionManager
import android.telephony.TelephonyManager

/**
 * Paiement USSD double SIM : lance le code directement sur la SIM Orange ou MTN choisie
 * grâce à TelecomManager.callCapablePhoneAccounts + EXTRA_PHONE_ACCOUNT_HANDLE.
 * Cameroun : MTN = MCC 624 / MNC 01, Orange = MCC 624 / MNC 02.
 */
object UssdDialer {

    @SuppressLint("MissingPermission")
    fun dial(context: Context, ussd: String, operatorName: String): Map<String, Any> {
        val target = operatorName.lowercase()
        val label = if (target == "orange") "Orange" else "MTN"
        if (ussd.isBlank()) return mapOf("ok" to false, "message" to "Code USSD vide.")

        val telecom = context.getSystemService(Context.TELECOM_SERVICE) as TelecomManager
        val subMgr = context.getSystemService(Context.TELEPHONY_SUBSCRIPTION_SERVICE) as SubscriptionManager
        val tm = context.getSystemService(Context.TELEPHONY_SERVICE) as TelephonyManager

        val handles: List<PhoneAccountHandle> = try {
            telecom.callCapablePhoneAccounts
        } catch (e: SecurityException) {
            return mapOf("ok" to false, "message" to "Permission téléphone refusée.")
        }
        val subs: List<SubscriptionInfo> = try {
            subMgr.activeSubscriptionInfoList ?: emptyList()
        } catch (e: SecurityException) {
            emptyList()
        }
        if (subs.isEmpty()) {
            return mapOf("ok" to false, "message" to "Aucune carte SIM détectée dans ce téléphone.")
        }

        val wantedSub = subs.firstOrNull { matches(it, target) }
            ?: return mapOf(
                "ok" to false,
                "message" to "Aucune SIM $label détectée dans ce téléphone. Insère ta SIM $label ou choisis l'autre opérateur."
            )

        val handle = handles.firstOrNull { h -> subIdOf(tm, h) == wantedSub.subscriptionId }
            ?: handles.firstOrNull { h -> h.id == wantedSub.subscriptionId.toString() }
            ?: handles.firstOrNull { h ->
                val iccid = try { wantedSub.iccId } catch (_: Exception) { null }
                !iccid.isNullOrEmpty() && h.id.contains(iccid)
            }
            ?: if (handles.size == 1 && subs.size == 1) handles.first() else null

        val intent = Intent(Intent.ACTION_CALL, Uri.parse("tel:" + Uri.encode(ussd))).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            if (handle != null) putExtra(TelecomManager.EXTRA_PHONE_ACCOUNT_HANDLE, handle)
            // Extras utilisés par certains constructeurs (Samsung, Tecno, Infinix, Xiaomi)
            putExtra("com.android.phone.extra.slot", wantedSub.simSlotIndex)
            putExtra("slot", wantedSub.simSlotIndex)
            putExtra("simSlot", wantedSub.simSlotIndex)
            putExtra("subscription", wantedSub.subscriptionId)
        }
        return try {
            context.startActivity(intent)
            mapOf("ok" to true, "message" to "Code USSD lancé sur la SIM $label (emplacement ${wantedSub.simSlotIndex + 1}).")
        } catch (e: Exception) {
            mapOf("ok" to false, "message" to "Impossible de lancer le code USSD : ${e.message}")
        }
    }

    private fun matches(info: SubscriptionInfo, target: String): Boolean {
        val mnc = if (Build.VERSION.SDK_INT >= 29) info.mncString?.toIntOrNull() else @Suppress("DEPRECATION") info.mnc
        val mcc = if (Build.VERSION.SDK_INT >= 29) info.mccString?.toIntOrNull() else @Suppress("DEPRECATION") info.mcc
        val name = "${info.carrierName} ${info.displayName}".lowercase()
        return when (target) {
            "orange" -> (mcc == 624 && mnc == 2) || name.contains("orange")
            "mtn" -> (mcc == 624 && mnc == 1) || name.contains("mtn")
            else -> false
        }
    }

    private fun subIdOf(tm: TelephonyManager, handle: PhoneAccountHandle): Int? {
        if (Build.VERSION.SDK_INT < 30) return null
        return try {
            tm.getSubscriptionId(handle)
        } catch (_: Exception) {
            null
        }
    }
}
