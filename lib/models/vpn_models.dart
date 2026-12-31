class AppConfigInfo {
  final int serverTimeMs;
  final int latestVersionCode;
  final int minVersionCode;
  final String latestVersionName;
  final bool updateRequired;
  final String apkUrl;
  final bool signatureValid;
  final bool rootBlocked;
  final String groupUrl;
  final String welcomeMessage;
  final bool freeEnabled;
  final int freeDailyBytes;
  final String orangeMerchantCode;
  final String mtnMerchantCode;

  AppConfigInfo({
    required this.serverTimeMs,
    required this.latestVersionCode,
    required this.minVersionCode,
    required this.latestVersionName,
    required this.updateRequired,
    required this.apkUrl,
    required this.signatureValid,
    required this.rootBlocked,
    required this.groupUrl,
    required this.welcomeMessage,
    required this.freeEnabled,
    required this.freeDailyBytes,
    required this.orangeMerchantCode,
    required this.mtnMerchantCode,
  });

  factory AppConfigInfo.fromJson(Map<String, dynamic> j) => AppConfigInfo(
        serverTimeMs: (j['server_time_ms'] ?? 0) as int,
        latestVersionCode: (j['latest_version_code'] ?? 1) as int,
        minVersionCode: (j['min_version_code'] ?? 1) as int,
        latestVersionName: (j['latest_version_name'] ?? '1.0.0').toString(),
        updateRequired: j['update_required'] == true,
        apkUrl: (j['apk_url'] ?? '').toString(),
        signatureValid: j['signature_valid'] != false,
        rootBlocked: j['root_blocked'] == true,
        groupUrl: (j['group_url'] ?? '').toString(),
        welcomeMessage: (j['welcome_message'] ?? '').toString(),
        freeEnabled: j['free_enabled'] != false,
        freeDailyBytes: (j['free_daily_bytes'] ?? 0) as int,
        orangeMerchantCode: (j['orange_merchant_code'] ?? '').toString(),
        mtnMerchantCode: (j['mtn_merchant_code'] ?? '').toString(),
      );
}

class VpnServer {
  final String id;
  final String name;
  final String flag;
  final String carrier;
  final String protocol;
  final String host;
  final int port;
  final int? sshPort;
  final int? sslPort;
  final String? sni;
  final String? payload;
  final String? proxyHost;
  final int? proxyPort;
  final String? rawLinks;
  final String? username;
  final String? password;
  final String? uuid;
  final String? dnsServer;
  final String? nameserver;
  final String? publicKey;
  final String? obfs;
  final int udpgwPort;
  final bool isFree;
  final bool locked;
  final int? quotaBytes;
  final int usedBytes;
  final String? note;
  final DateTime? expiresAt;

  VpnServer({
    required this.id,
    required this.name,
    required this.flag,
    required this.carrier,
    required this.protocol,
    required this.host,
    required this.port,
    this.sshPort,
    this.sslPort,
    this.sni,
    this.payload,
    this.proxyHost,
    this.proxyPort,
    this.rawLinks,
    this.username,
    this.password,
    this.uuid,
    this.dnsServer,
    this.nameserver,
    this.publicKey,
    this.obfs,
    this.udpgwPort = 7300,
    this.isFree = false,
    this.locked = true,
    this.quotaBytes,
    this.usedBytes = 0,
    this.note,
    this.expiresAt,
  });

  List<String> get parsedLinks => (rawLinks ?? '')
      .split('\n')
      .map((l) => l.trim())
      .where((l) => l.isNotEmpty)
      .toList();

  bool get isV2RayFamily => const [
        'v2ray',
        'vless',
        'vmess',
        'trojan',
        'shadowsocks',
        'singbox',
        'hysteria'
      ].contains(protocol);

  factory VpnServer.fromJson(Map<String, dynamic> j) => VpnServer(
        id: j['id'].toString(),
        name: (j['name'] ?? '').toString(),
        flag: (j['flag'] ?? '🇨🇲').toString(),
        carrier: (j['carrier'] ?? 'all').toString(),
        protocol: (j['protocol'] ?? 'ssh').toString(),
        host: (j['host'] ?? '').toString(),
        port: (j['port'] ?? 443) as int,
        sshPort: j['ssh_port'] as int?,
        sslPort: j['ssl_port'] as int?,
        sni: j['sni']?.toString(),
        payload: j['payload']?.toString(),
        proxyHost: j['proxy_host']?.toString(),
        proxyPort: j['proxy_port'] as int?,
        rawLinks: j['raw_links']?.toString(),
        username: j['username']?.toString(),
        password: j['password']?.toString(),
        uuid: j['uuid']?.toString(),
        dnsServer: j['dns_server']?.toString(),
        nameserver: j['nameserver']?.toString(),
        publicKey: j['public_key']?.toString(),
        obfs: j['obfs']?.toString(),
        udpgwPort: (j['udpgw_port'] ?? 7300) as int,
        isFree: j['is_free'] == true,
        locked: j['locked'] != false,
        quotaBytes: j['quota_bytes'] as int?,
        usedBytes: (j['used_bytes'] ?? 0) as int,
        note: j['note']?.toString(),
        expiresAt: j['expires_at'] != null
            ? DateTime.tryParse(j['expires_at'].toString())
            : null,
      );

  Map<String, dynamic> toJson() => {
        'id': id,
        'name': name,
        'flag': flag,
        'carrier': carrier,
        'protocol': protocol,
        'host': host,
        'port': port,
        'ssh_port': sshPort,
        'ssl_port': sslPort,
        'sni': sni,
        'payload': payload,
        'proxy_host': proxyHost,
        'proxy_port': proxyPort,
        'raw_links': rawLinks,
        'username': username,
        'password': password,
        'uuid': uuid,
        'dns_server': dnsServer,
        'nameserver': nameserver,
        'public_key': publicKey,
        'obfs': obfs,
        'udpgw_port': udpgwPort,
        'is_free': isFree,
        'locked': locked,
        'quota_bytes': quotaBytes,
        'used_bytes': usedBytes,
        'note': note,
        'expires_at': expiresAt?.toIso8601String(),
      };
}

class AppMessage {
  final String id;
  final String title;
  final String body;
  final String level;
  final String? linkUrl;
  final bool seen;
  final DateTime createdAt;

  AppMessage({
    required this.id,
    required this.title,
    required this.body,
    required this.level,
    this.linkUrl,
    required this.seen,
    required this.createdAt,
  });

  factory AppMessage.fromJson(Map<String, dynamic> j) => AppMessage(
        id: j['id'].toString(),
        title: (j['title'] ?? '').toString(),
        body: (j['body'] ?? '').toString(),
        level: (j['level'] ?? 'info').toString(),
        linkUrl: j['link_url']?.toString(),
        seen: j['seen'] == true,
        createdAt: DateTime.tryParse((j['created_at'] ?? '').toString()) ??
            DateTime.now(),
      );
}

class PayPlan {
  final String id;
  final String name;
  final String description;
  final int priceFcfa;
  final int durationDays;
  final int quotaBytes;
  final int maxDevices;

  PayPlan({
    required this.id,
    required this.name,
    required this.description,
    required this.priceFcfa,
    required this.durationDays,
    required this.quotaBytes,
    required this.maxDevices,
  });

  factory PayPlan.fromJson(Map<String, dynamic> j) => PayPlan(
        id: j['id'].toString(),
        name: (j['name'] ?? '').toString(),
        description: (j['description'] ?? '').toString(),
        priceFcfa: (j['price_fcfa'] ?? 0) as int,
        durationDays: (j['duration_days'] ?? 30) as int,
        quotaBytes: (j['quota_bytes'] ?? 0) as int,
        maxDevices: (j['max_devices'] ?? 1) as int,
      );
}

class ServerUsageDelta {
  final String serverId;
  final int bytes;

  ServerUsageDelta({required this.serverId, required this.bytes});

  Map<String, dynamic> toJson() => {
        'server_id': serverId,
        'bytes': bytes < 0 ? 0 : bytes,
      };
}

String formatBytes(int bytes) {
  if (bytes < 1024) return '$bytes o';
  if (bytes < 1024 * 1024) return '${(bytes / 1024).toStringAsFixed(1)} Ko';
  if (bytes < 1024 * 1024 * 1024) {
    return '${(bytes / (1024 * 1024)).toStringAsFixed(1)} Mo';
  }
  return '${(bytes / (1024 * 1024 * 1024)).toStringAsFixed(2)} Go';
}
