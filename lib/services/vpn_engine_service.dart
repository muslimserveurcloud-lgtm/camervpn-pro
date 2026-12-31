import 'dart:async';
import 'package:flutter/services.dart';
import '../models/vpn_models.dart';

/// Pont vers le VpnService natif Android (Kotlin).
/// - V2Ray / Xray : libv2ray.aar + tun2socks, rotation multi-liens (leastLoad,
///   burstObservatory, FakeDNS, blocage QUIC, compteur d'octets).
/// - SSH / Payload : hev-socks5-tunnel, résolution [host], [sni], [crlf].
/// - UDP : BadVPN udpgw dans le tunnel SSH. SlowDNS : client DNSTT natif.
/// - Limite d'octets & expiration appliquées par le service natif même appli fermée.
/// - Kill Switch, reconnexion auto, exemption batterie une seule fois, rapport crash.
/// - Double SIM USSD : dialUssd(ussd, operator) avec EXTRA_PHONE_ACCOUNT_HANDLE.
class VpnEngineService {
  static const MethodChannel _channel = MethodChannel('camer_vpn/native');

  /// Construit le payload SSH en remplaçant [host], [sni] et [crlf].
  String resolvePayload(VpnServer server) {
    final p = server.payload;
    final template = (p != null && p.isNotEmpty) ? p :
        'GET / HTTP/1.1[crlf]Host: [host][crlf]Upgrade: websocket[crlf]Connection: Upgrade[crlf][crlf]';
    return template
        .replaceAll('[host]', server.host)
        .replaceAll('[sni]', server.sni ?? server.host)
        .replaceAll('[crlf]', '\r\n')
        .replaceAll('[lf]', '\n');
  }

  /// Choisit le moteur natif selon le protocole du serveur.
  /// xray : V2Ray/VLESS/VMess/Trojan/Shadowsocks/Hysteria2 (liens un par ligne)
  /// ssh  : SSH, SSH SSL, WebSocket, Request (payload), UDP (BadVPN udpgw)
  ///        et SlowDNS (SSH à travers le client DNSTT natif)
  String engineFor(VpnServer s) {
    if (s.isV2RayFamily || s.protocol == 'hysteria') return 'xray';
    if (const ['ssh', 'ssh_ssl', 'websocket', 'request', 'http', 'udp', 'slowdns']
        .contains(s.protocol)) return 'ssh';
    return s.protocol; // protocole inconnu : refusé proprement par le service natif
  }

  Map<String, dynamic> _sshBlock(VpnServer s) {
    final tls = s.protocol == 'ssh_ssl' ||
        (s.protocol == 'websocket' && (s.sslPort != null || s.port == 443));
    final plainSsh = const ['ssh', 'udp', 'slowdns'].contains(s.protocol);
    final port = s.protocol == 'ssh_ssl'
        ? (s.sslPort ?? s.port)
        : (plainSsh ? (s.sshPort ?? s.port) : s.port);
    final needsPayload = s.protocol != 'slowdns' &&
        (!plainSsh || (s.payload?.isNotEmpty ?? false));
    return {
      'mode': plainSsh ? 'ssh' : s.protocol,
      'host': s.host,
      'port': port,
      'sni': s.sni ?? s.host,
      'username': s.username ?? '',
      'password': s.password ?? '',
      'payload': needsPayload && s.protocol != 'ssh_ssl' ? resolvePayload(s) : '',
      'proxy_host': s.proxyHost ?? '',
      'proxy_port': s.proxyPort ?? 0,
      'tls': tls,
      // UDP : BadVPN udpgw sur le serveur (7300 par défaut, 0 = désactivé)
      'udpgw_port': s.udpgwPort,
      if (s.protocol == 'slowdns')
        'dnstt': {
          'resolver': s.dnsServer ?? '8.8.8.8',
          'domain': s.nameserver ?? '',
          'public_key': s.publicKey ?? '',
        },
    };
  }

  /// [remainingMs] : temps restant calculé avec l'horloge fiable (heure serveur),
  /// -1 = pas d'expiration. Le service natif l'applique avec elapsedRealtime.
  Future<bool> connect({
    required VpnServer server,
    required int byteLimit,
    required int remainingMs,
    required bool killSwitch,
    required bool autoReconnect,
  }) async {
    final engine = engineFor(server);
    final Map<String, dynamic> payload = {
      'engine': engine,
      'server_id': server.id,
      'server_name': server.name,
      'protocol': server.protocol,
      'links': engine == 'xray' ? server.parsedLinks : <String>[],
      'ssh': engine == 'ssh' ? _sshBlock(server) : null,
      'byte_limit': byteLimit,
      'remaining_ms': remainingMs,
      'kill_switch': killSwitch,
      'auto_reconnect': autoReconnect,
      'block_quic': true,
    };
    final ok = await _channel.invokeMethod<bool>('startVpn', payload);
    return ok == true;
  }

  /// État du service natif : running, state, error, session_bytes, logs.
  Future<Map<String, dynamic>> status() async {
    final res = await _channel.invokeMethod<Map<dynamic, dynamic>>('getVpnStatus');
    return Map<String, dynamic>.from(res ?? {});
  }

  Future<void> disconnect() async {
    await _channel.invokeMethod('stopVpn');
  }

  /// Lit et remet à zéro les deltas en attente par serveur depuis le service natif.
  Future<List<ServerUsageDelta>> drainPendingUsage() async {
    final raw = await _channel.invokeMethod<List<dynamic>>('drainPendingUsage');
    if (raw == null) return [];
    return raw.map((e) {
      final m = Map<String, dynamic>.from(e as Map);
      final bytes = (m['bytes'] as num? ?? 0).toInt();
      return ServerUsageDelta(
        serverId: m['server_id'].toString(),
        bytes: bytes < 0 ? 0 : bytes,
      );
    }).where((d) => d.bytes > 0).toList();
  }

  /// Demande d'exemption batterie UNE SEULE FOIS.
  Future<void> requestBatteryExemptionOnce() async {
    await _channel.invokeMethod('requestBatteryExemptionOnce');
  }

  /// Récupère le rapport du dernier crash (si disponible).
  Future<String?> getLastCrashReport() async {
    return _channel.invokeMethod<String>('getLastCrashReport');
  }

  /// Double SIM : lance le code USSD sur la SIM MTN ou Orange choisie.
  /// Retourne un message d'erreur clair si la SIM n'est pas détectée.
  Future<({bool ok, String message})> dialUssd({
    required String ussdCode,
    required String operatorName, // 'orange' ou 'mtn'
  }) async {
    try {
      final res = await _channel.invokeMethod<Map<dynamic, dynamic>>(
        'dialUssd',
        {'ussd': ussdCode, 'operator': operatorName},
      );
      final m = Map<String, dynamic>.from(res ?? {});
      return (
        ok: m['ok'] == true,
        message: (m['message'] ?? '').toString(),
      );
    } on PlatformException catch (e) {
      return (ok: false, message: e.message ?? 'Impossible de lancer le code USSD.');
    }
  }
}
