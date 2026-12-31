import 'package:flutter/services.dart';

/// Horloge fiable basée sur l'heure serveur + elapsedRealtime natif.
/// Ne dépend jamais de l'heure locale du téléphone (protège le forfait gratuit
/// et la date d'expiration contre le changement d'heure système).
class TrustedClock {
  static const MethodChannel _channel = MethodChannel('camer_vpn/native');

  int? _serverEpochAtSyncMs;
  int? _elapsedAtSyncMs;

  bool get isSynced => _serverEpochAtSyncMs != null && _elapsedAtSyncMs != null;

  Future<void> syncWithServerTime(int serverTimeMs) async {
    final elapsed = await _elapsedRealtimeMs();
    _serverEpochAtSyncMs = serverTimeMs;
    _elapsedAtSyncMs = elapsed;
  }

  Future<int> nowMs() async {
    if (!isSynced) {
      throw StateError('Horloge serveur non synchronisée.');
    }
    final elapsed = await _elapsedRealtimeMs();
    final delta = elapsed - _elapsedAtSyncMs!;
    if (delta < 0) {
      throw StateError('Compteur elapsedRealtime réinitialisé — resynchronisation requise.');
    }
    return _serverEpochAtSyncMs! + delta;
  }

  Future<bool> isExpired(DateTime? expiresAt) async {
    if (expiresAt == null) return false;
    final current = await nowMs();
    return current >= expiresAt.toUtc().millisecondsSinceEpoch;
  }

  Future<int> _elapsedRealtimeMs() async {
    final res = await _channel.invokeMethod<int>('elapsedRealtimeMs');
    return res ?? 0;
  }
}
