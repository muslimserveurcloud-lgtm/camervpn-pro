package com.camervpn.com.vpn

import android.content.Context

/**
 * Consommation en attente par serveur.
 * Le service VPN y ajoute les octets, l'application les envoie à Supabase (app_sync)
 * toutes les 60 secondes puis remet à zéro. Jamais de valeur négative.
 */
object UsageStore {
    private const val PREFS = "camer_usage"

    @Synchronized
    fun add(context: Context, serverId: String, bytes: Long) {
        if (bytes <= 0 || serverId.isBlank()) return
        val p = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val cur = p.getLong(serverId, 0L)
        p.edit().putLong(serverId, cur + bytes).apply()
    }

    @Synchronized
    fun drain(context: Context): List<Map<String, Any>> {
        val p = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val out = p.all.mapNotNull { (k, v) ->
            val b = (v as? Long) ?: return@mapNotNull null
            if (b > 0) mapOf("server_id" to k, "bytes" to b) else null
        }
        p.edit().clear().apply()
        return out
    }
}
