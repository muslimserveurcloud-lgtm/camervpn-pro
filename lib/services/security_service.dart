import 'dart:async';
import 'dart:convert';
import 'package:cryptography/cryptography.dart';
import 'package:flutter/services.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';

/// SecurityGuard + chiffrement local Android Keystore + vérification Ed25519 KMR3.
class SecurityService {
  static const MethodChannel _channel = MethodChannel('camer_vpn/native');

  /// Clé publique Ed25519 UNIQUEMENT (base64, injectée via --dart-define).
  /// La clé privée reste EXCLUSIVEMENT côté serveur Supabase.
  static const String _kmr3PubKeyB64 = String.fromEnvironment(
    'KMR3_ED25519_PUBKEY',
    defaultValue: '[à remplir]',
  );

  // Stockage chiffré via Android Keystore (encryptedSharedPreferences)
  final FlutterSecureStorage _secure = const FlutterSecureStorage(
    aOptions: AndroidOptions(encryptedSharedPreferences: true),
  );

  Timer? _guardTimer;

  Future<String> getAndroidId() async {
    final id = await _channel.invokeMethod<String>('getAndroidId');
    return (id ?? '').trim();
  }

  Future<String> getAppSignatureSha256() async {
    final sig = await _channel.invokeMethod<String>('getAppSignatureSha256');
    return (sig ?? '').trim();
  }

  /// Exécute les contrôles natifs : débogueur, Frida, Xposed, GameGuardian
  /// (y compris renommé), Parallel Space, capture de trafic / VPN sniffers, root.
  Future<List<String>> runSecurityGuard() async {
    final flags = await _channel.invokeMethod<List<dynamic>>('runSecurityGuard');
    return (flags ?? const []).map((e) => e.toString()).toList();
  }

  Future<int> getVersionCode() async {
    final v = await _channel.invokeMethod<int>('getVersionCode');
    return v ?? 1;
  }

  Future<bool> isRooted() async {
    final r = await _channel.invokeMethod<bool>('isRooted');
    return r == true;
  }

  /// Vérifie toutes les 30 secondes tant que l'application / le VPN tourne.
  void startPeriodicGuard(void Function(List<String> flags) onThreat) {
    _guardTimer?.cancel();
    _guardTimer = Timer.periodic(const Duration(seconds: 30), (_) async {
      final flags = await runSecurityGuard();
      if (flags.isNotEmpty) {
        onThreat(flags);
      }
    });
  }

  void stopPeriodicGuard() {
    _guardTimer?.cancel();
    _guardTimer = null;
  }

  /// Vérifie une clé hors ligne KMR3 signée Ed25519 (validité max 7 jours).
  /// Format attendu : KMR3.<payloadBase64Url>.<signatureBase64Url>
  Future<Map<String, dynamic>?> verifyOfflineKmr3Key(
    String rawKey, {
    required int trustedNowMs,
    required String androidId,
  }) async {
    if (_kmr3PubKeyB64.isEmpty || _kmr3PubKeyB64 == '[à remplir]') {
      return null;
    }
    final parts = rawKey.trim().split('.');
    if (parts.length != 3 || parts[0] != 'KMR3') return null;

    final payloadBytes = base64Url.decode(base64Url.normalize(parts[1]));
    final sigBytes = base64Url.decode(base64Url.normalize(parts[2]));
    final pubBytes = base64.decode(_kmr3PubKeyB64);

    final algorithm = Ed25519();
    final publicKey = SimplePublicKey(pubBytes, type: KeyPairType.ed25519);
    final ok = await algorithm.verify(
      payloadBytes,
      signature: Signature(sigBytes, publicKey: publicKey),
    );
    if (!ok) return null;

    final data = jsonDecode(utf8.decode(payloadBytes)) as Map<String, dynamic>;
    final issuedAtMs = (data['iat'] ?? 0) as int;
    final expMs = (data['exp'] ?? 0) as int;
    final max7DaysMs = const Duration(days: 7).inMilliseconds;

    if (data['android_id'] != androidId) return null;
    if (expMs <= trustedNowMs) return null;
    if (expMs - issuedAtMs > max7DaysMs) return null;
    return data;
  }

  // --- Stockage chiffré (session, code, appareil, serveurs PAYANTS uniquement) ---
  Future<void> saveSession(String token) =>
      _secure.write(key: 'cv_session_token', value: token);
  Future<String?> readSession() => _secure.read(key: 'cv_session_token');

  Future<void> saveCode(String code) =>
      _secure.write(key: 'cv_activation_code', value: code);
  Future<String?> readCode() => _secure.read(key: 'cv_activation_code');

  Future<void> saveDeviceId(String id) =>
      _secure.write(key: 'cv_android_id', value: id);
  Future<String?> readDeviceId() => _secure.read(key: 'cv_android_id');

  /// INTERDICTION de stocker les serveurs gratuits en clair (ni même en cache disque).
  Future<void> savePaidServersEncrypted(List<Map<String, dynamic>> servers) async {
    final paidOnly = servers.where((s) => s['is_free'] != true).toList();
    await _secure.write(key: 'cv_paid_servers', value: jsonEncode(paidOnly));
  }

  Future<List<Map<String, dynamic>>> readPaidServersEncrypted() async {
    final raw = await _secure.read(key: 'cv_paid_servers');
    if (raw == null || raw.isEmpty) return [];
    final list = jsonDecode(raw) as List<dynamic>;
    return list.cast<Map<String, dynamic>>();
  }

  Future<void> clearAll() => _secure.deleteAll();
}
