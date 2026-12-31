import 'dart:async';
import 'package:supabase_flutter/supabase_flutter.dart';
import '../models/vpn_models.dart';
import 'security_service.dart';
import 'trusted_clock.dart';

/// Client Supabase de CAMER VPN.
/// - Utilise UNIQUEMENT la clé publique (publishable key), injectée via --dart-define.
/// - Aucun serveur, mot de passe ou clé privée en dur dans l'APK.
/// - Toutes les vérifications de blocage, expiration et quota sont faites côté serveur.
class SupabaseService {
  static const String supabaseUrl = String.fromEnvironment(
    'SUPABASE_URL',
    defaultValue: '[à remplir]',
  );
  static const String supabasePublishableKey = String.fromEnvironment(
    'SUPABASE_PUBLISHABLE_KEY',
    defaultValue: '[à remplir]',
  );

  final SecurityService security;
  final TrustedClock clock;
  SupabaseClient get _client => Supabase.instance.client;

  Timer? _telemetryTimer;

  SupabaseService({required this.security, required this.clock});

  static Future<void> initialize() async {
    if (supabaseUrl.contains('[à remplir]') ||
        supabasePublishableKey.contains('[à remplir]')) {
      throw StateError(
        'SUPABASE_URL ou SUPABASE_PUBLISHABLE_KEY manquant (passe-les via --dart-define).',
      );
    }
    await Supabase.initialize(
      url: supabaseUrl,
      publishableKey: supabasePublishableKey,
    );
  }

  // 1. app_config
  Future<AppConfigInfo> fetchAppConfig({
    required int versionCode,
    required String androidId,
  }) async {
    final sig = await security.getAppSignatureSha256();
    final rooted = await security.isRooted();
    final res = await _client.rpc('app_config', params: {
      'p_version_code': versionCode,
      'p_signature_sha256': sig,
      'p_is_rooted': rooted,
      'p_android_id': androidId,
    });
    final cfg = AppConfigInfo.fromJson(Map<String, dynamic>.from(res as Map));
    await clock.syncWithServerTime(cfg.serverTimeMs);
    return cfg;
  }

  // 2. app_identity_sync (restauration après réinstallation via ANDROID_ID)
  Future<Map<String, dynamic>> identitySync({
    required String androidId,
    String? installId,
    String? deviceModel,
    String? osVersion,
    int? versionCode,
  }) async {
    final rooted = await security.isRooted();
    final res = await _client.rpc('app_identity_sync', params: {
      'p_android_id': androidId,
      'p_install_id': installId,
      'p_device_model': deviceModel,
      'p_os_version': osVersion,
      'p_app_version_code': versionCode,
      'p_is_rooted': rooted,
    });
    final map = Map<String, dynamic>.from(res as Map);
    if (map['server_time_ms'] != null) {
      await clock.syncWithServerTime(map['server_time_ms'] as int);
    }
    if (map['ok'] == true && map['session_token'] != null) {
      await security.saveDeviceId(androidId);
      await security.saveSession(map['session_token'].toString());
      final codeObj = map['code'];
      if (codeObj is Map && codeObj['code'] != null) {
        await security.saveCode(codeObj['code'].toString());
      }
    }
    return map;
  }

  // 3. app_activate (1 code = 1 appareil par défaut sauf réglage panneau)
  Future<Map<String, dynamic>> activateCode({
    required String code,
    required String androidId,
    String? deviceModel,
    String? osVersion,
    int? versionCode,
  }) async {
    final res = await _client.rpc('app_activate', params: {
      'p_code': code.trim(),
      'p_android_id': androidId,
      'p_device_model': deviceModel,
      'p_os_version': osVersion,
      'p_app_version_code': versionCode,
    });
    final map = Map<String, dynamic>.from(res as Map);
    if (map['server_time_ms'] != null) {
      await clock.syncWithServerTime(map['server_time_ms'] as int);
    }
    if (map['ok'] == true && map['session_token'] != null) {
      await security.saveDeviceId(androidId);
      await security.saveSession(map['session_token'].toString());
      await security.saveCode(code.trim().toUpperCase());
      final servers = (map['servers'] as List<dynamic>? ?? [])
          .map((e) => Map<String, dynamic>.from(e as Map))
          .toList();
      await security.savePaidServersEncrypted(servers);
    }
    return map;
  }

  // 4. app_sync (télémétrie toutes les 60 s + refus des octets négatifs côté SQL)
  Future<Map<String, dynamic>> syncTelemetry({
    required List<ServerUsageDelta> usages,
    List<String> securityFlags = const [],
  }) async {
    final androidId = await security.readDeviceId() ?? '';
    final token = await security.readSession() ?? '';
    final res = await _client.rpc('app_sync', params: {
      'p_android_id': androidId,
      'p_session_token': token,
      'p_server_usages': usages.map((u) => u.toJson()).toList(),
      'p_security_flags': securityFlags,
    });
    final map = Map<String, dynamic>.from(res as Map);
    if (map['server_time_ms'] != null) {
      await clock.syncWithServerTime(map['server_time_ms'] as int);
    }
    if (map['servers'] is List) {
      final list = (map['servers'] as List<dynamic>)
          .map((e) => Map<String, dynamic>.from(e as Map))
          .toList();
      await security.savePaidServersEncrypted(list);
    }
    return map;
  }

  void startTelemetryLoop(Future<List<ServerUsageDelta>> Function() collectDeltas,
      void Function(Map<String, dynamic> syncResult) onResult) {
    _telemetryTimer?.cancel();
    _telemetryTimer = Timer.periodic(const Duration(seconds: 60), (_) async {
      final deltas = await collectDeltas();
      final flags = await security.runSecurityGuard();
      final res = await syncTelemetry(usages: deltas, securityFlags: flags);
      onResult(res);
    });
  }

  void stopTelemetryLoop() {
    _telemetryTimer?.cancel();
    _telemetryTimer = null;
  }

  // 5. app_free (forfait gratuit quotidien, compteur monotone, serveurs jamais en clair)
  Future<Map<String, dynamic>> syncFreeTier({int usedBytesDelta = 0}) async {
    final androidId = await security.readDeviceId() ?? '';
    final token = await security.readSession() ?? '';
    final safeDelta = usedBytesDelta < 0 ? 0 : usedBytesDelta;
    final res = await _client.rpc('app_free', params: {
      'p_android_id': androidId,
      'p_session_token': token,
      'p_used_bytes_delta': safeDelta,
    });
    final map = Map<String, dynamic>.from(res as Map);
    if (map['server_time_ms'] != null) {
      await clock.syncWithServerTime(map['server_time_ms'] as int);
    }
    return map;
  }

  // 6. app_messages_list & app_messages_seen
  Future<({int unreadCount, List<AppMessage> messages})> fetchMessages() async {
    final androidId = await security.readDeviceId() ?? '';
    final token = await security.readSession() ?? '';
    final res = await _client.rpc('app_messages_list', params: {
      'p_android_id': androidId,
      'p_session_token': token,
    });
    final map = Map<String, dynamic>.from(res as Map);
    final items = (map['messages'] as List<dynamic>? ?? [])
        .map((e) => AppMessage.fromJson(Map<String, dynamic>.from(e as Map)))
        .toList();
    return (
      unreadCount: (map['unread_count'] ?? 0) as int,
      messages: items,
    );
  }

  Future<void> markMessagesSeen(List<String> ids) async {
    if (ids.isEmpty) return;
    final androidId = await security.readDeviceId() ?? '';
    final token = await security.readSession() ?? '';
    await _client.rpc('app_messages_seen', params: {
      'p_android_id': androidId,
      'p_session_token': token,
      'p_message_ids': ids,
    });
  }

  // 7. Paiements Orange Money / MTN MoMo
  Future<({String orangeCode, String mtnCode, List<PayPlan> plans})>
      fetchPayPlans() async {
    final res = await _client.rpc('app_pay_plans');
    final map = Map<String, dynamic>.from(res as Map);
    final plans = (map['plans'] as List<dynamic>? ?? [])
        .map((e) => PayPlan.fromJson(Map<String, dynamic>.from(e as Map)))
        .toList();
    return (
      orangeCode: (map['orange_merchant_code'] ?? '').toString(),
      mtnCode: (map['mtn_merchant_code'] ?? '').toString(),
      plans: plans,
    );
  }

  Future<Map<String, dynamic>> createPayOrder({
    required String planId,
    required String operatorName, // 'orange' ou 'mtn'
    required String payerPhone,
    String? resellerCode,
  }) async {
    final androidId = await security.readDeviceId() ?? '';
    final token = await security.readSession() ?? '';
    final res = await _client.rpc('app_pay_create', params: {
      'p_android_id': androidId,
      'p_session_token': token,
      'p_plan_id': planId,
      'p_operator': operatorName,
      'p_payer_phone': payerPhone,
      'p_reseller_code': resellerCode,
    });
    return Map<String, dynamic>.from(res as Map);
  }

  Future<Map<String, dynamic>> checkPayStatus(String reference) async {
    final androidId = await security.readDeviceId() ?? '';
    final token = await security.readSession() ?? '';
    final res = await _client.rpc('app_pay_status', params: {
      'p_android_id': androidId,
      'p_session_token': token,
      'p_reference': reference,
    });
    return Map<String, dynamic>.from(res as Map);
  }

  Future<Map<String, dynamic>> claimPayOrder({
    required String reference,
    String? txRef,
  }) async {
    final androidId = await security.readDeviceId() ?? '';
    final token = await security.readSession() ?? '';
    final res = await _client.rpc('app_pay_claim', params: {
      'p_android_id': androidId,
      'p_session_token': token,
      'p_reference': reference,
      'p_tx_ref': txRef,
    });
    return Map<String, dynamic>.from(res as Map);
  }
}
