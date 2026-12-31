import 'package:flutter/material.dart';
import '../models/vpn_models.dart';
import '../services/security_service.dart';
import '../services/supabase_service.dart';
import '../services/trusted_clock.dart';
import '../services/vpn_engine_service.dart';
import '../theme/camer_theme.dart';
import 'pay_screen.dart';
import 'servers_screen.dart';

class ConnectionScreen extends StatefulWidget {
  final SupabaseService supabase;
  final VpnEngineService vpn;
  final SecurityService security;
  final TrustedClock clock;
  final AppConfigInfo config;
  final List<VpnServer> initialServers;
  final int remainingBytes;
  final DateTime? expiresAt;
  final String? resellerCode;

  const ConnectionScreen({
    super.key,
    required this.supabase,
    required this.vpn,
    required this.security,
    required this.clock,
    required this.config,
    required this.initialServers,
    required this.remainingBytes,
    this.expiresAt,
    this.resellerCode,
  });

  @override
  State<ConnectionScreen> createState() => _ConnectionScreenState();
}

class _ConnectionScreenState extends State<ConnectionScreen> {
  late List<VpnServer> _servers;
  VpnServer? _selected;
  bool _connected = false;
  bool _busy = false;
  bool _killSwitch = true;
  bool _autoReconnect = true;
  late int _remainingBytes;
  int _unreadCount = 0;
  List<AppMessage> _messages = [];
  final List<String> _logs = [];

  @override
  void initState() {
    super.initState();
    _servers = widget.initialServers;
    _selected = _servers.isNotEmpty ? _servers.first : null;
    _remainingBytes = widget.remainingBytes;
    if (widget.config.welcomeMessage.isNotEmpty) {
      _logs.add(widget.config.welcomeMessage);
    }
    if (widget.config.groupUrl.isNotEmpty) {
      _logs.add('Groupe officiel : ${widget.config.groupUrl}');
    }
    _loadMessages();
    widget.vpn.requestBatteryExemptionOnce();
  }

  void _addLog(String line) {
    if (!mounted) return;
    setState(() => _logs.insert(0, line));
  }

  Future<void> _loadMessages() async {
    try {
      final res = await widget.supabase.fetchMessages();
      if (!mounted) return;
      setState(() {
        _unreadCount = res.unreadCount;
        _messages = res.messages;
      });
    } catch (_) {}
  }

  Future<void> _openNotifications() async {
    await showModalBottomSheet<void>(
      context: context,
      backgroundColor: CamerTheme.surface,
      builder: (_) => SafeArea(
        child: ListView(
          padding: const EdgeInsets.all(16),
          children: [
            const Text('Notifications CAMER VPN',
                style: TextStyle(fontSize: 18, fontWeight: FontWeight.w700)),
            const SizedBox(height: 12),
            if (widget.config.groupUrl.isNotEmpty)
              Card(
                child: ListTile(
                  leading: const Icon(Icons.group, color: CamerTheme.primaryBlue),
                  title: const Text('Rejoindre le groupe officiel'),
                  subtitle: Text(widget.config.groupUrl),
                ),
              ),
            for (final m in _messages)
              Card(
                child: ListTile(
                  title: Text(m.title, style: const TextStyle(fontWeight: FontWeight.w700)),
                  subtitle: Text(m.body),
                ),
              ),
            if (_messages.isEmpty)
              const Padding(
                padding: EdgeInsets.all(16),
                child: Text('Aucune notification pour le moment.',
                    style: TextStyle(color: CamerTheme.textMuted)),
              ),
          ],
        ),
      ),
    );
    final unseen = _messages.where((m) => !m.seen).map((m) => m.id).toList();
    if (unseen.isNotEmpty) {
      await widget.supabase.markMessagesSeen(unseen);
      _loadMessages();
    }
  }

  Future<void> _toggleConnection() async {
    if (_connected) {
      await widget.vpn.disconnect();
      widget.supabase.stopTelemetryLoop();
      widget.security.stopPeriodicGuard();
      setState(() => _connected = false);
      _addLog('Déconnecté.');
      return;
    }

    if (_selected == null) {
      _addLog('Choisis un serveur d\'abord.');
      return;
    }

    setState(() => _busy = true);
    try {
      final flags = await widget.security.runSecurityGuard();
      if (flags.isNotEmpty) {
        _addLog('Bloqué par SecurityGuard : ${flags.join(', ')}');
        return;
      }

      if (await widget.clock.isExpired(widget.expiresAt)) {
        _addLog('Compte expiré. Renouvelle ton forfait.');
        return;
      }
      if (_remainingBytes <= 0) {
        _addLog('Quota épuisé. Achète un forfait.');
        return;
      }
      var remainingMs = -1;
      if (widget.expiresAt != null) {
        final now = await widget.clock.nowMs();
        remainingMs = widget.expiresAt!.toUtc().millisecondsSinceEpoch - now;
        if (remainingMs < 1) remainingMs = 0;
      }

      final ok = await widget.vpn.connect(
        server: _selected!,
        byteLimit: _remainingBytes,
        remainingMs: remainingMs,
        killSwitch: _killSwitch,
        autoReconnect: _autoReconnect,
      );

      if (!ok) {
        _addLog('Impossible de démarrer le tunnel VPN.');
        return;
      }

      setState(() => _connected = true);
      _addLog('Connexion à ${_selected!.name} (${_selected!.protocol.toUpperCase()})…');
      _pollNativeStatus();

      widget.security.startPeriodicGuard((threatFlags) async {
        _addLog('Alerte sécurité : ${threatFlags.join(', ')} — arrêt du VPN.');
        await widget.vpn.disconnect();
        if (mounted) setState(() => _connected = false);
      });

      widget.supabase.startTelemetryLoop(
        () => widget.vpn.drainPendingUsage(),
        (syncRes) async {
          if (syncRes['blocked'] == true) {
            _addLog('Serveur : ${syncRes['reason'] ?? 'accès bloqué'}.');
            await widget.vpn.disconnect();
            if (mounted) setState(() => _connected = false);
            return;
          }
          if (!mounted) return;
          setState(() {
            _remainingBytes = (syncRes['remaining_bytes'] as num? ?? _remainingBytes).toInt();
            if (syncRes['servers'] is List) {
              _servers = (syncRes['servers'] as List<dynamic>)
                  .map((e) => VpnServer.fromJson(Map<String, dynamic>.from(e as Map)))
                  .toList();
            }
          });
        },
      );
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  /// Affiche les journaux et erreurs du service natif (Xray / SSH).
  Future<void> _pollNativeStatus() async {
    var seen = 0;
    for (var i = 0; i < 30 && mounted && _connected; i++) {
      await Future<void>.delayed(const Duration(seconds: 1));
      final st = await widget.vpn.status();
      final logs = (st['logs'] as List<dynamic>? ?? []).map((e) => e.toString()).toList();
      for (final l in logs.skip(seen)) {
        _addLog(l);
      }
      seen = logs.length;
      if (st['running'] != true && st['state'] != 'connecting') {
        if (mounted) setState(() => _connected = false);
        return;
      }
    }
  }

  void _openPay() {
    Navigator.push(
      context,
      MaterialPageRoute(
        builder: (_) => PayScreen(
          supabase: widget.supabase,
          vpn: widget.vpn,
          resellerCode: widget.resellerCode,
        ),
      ),
    );
  }

  @override
  void dispose() {
    widget.supabase.stopTelemetryLoop();
    widget.security.stopPeriodicGuard();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text('CAMER VPN', style: TextStyle(fontWeight: FontWeight.w800)),
        actions: [
          IconButton(
            tooltip: 'Acheter un forfait',
            icon: const Icon(Icons.shopping_cart_rounded),
            onPressed: _openPay,
          ),
          Stack(
            alignment: Alignment.center,
            children: [
              IconButton(
                icon: const Icon(Icons.notifications_rounded),
                onPressed: _openNotifications,
              ),
              if (_unreadCount > 0)
                Positioned(
                  right: 8,
                  top: 8,
                  child: Container(
                    padding: const EdgeInsets.all(4),
                    decoration: const BoxDecoration(
                      color: CamerTheme.dangerRed,
                      shape: BoxShape.circle,
                    ),
                    child: Text(
                      '$_unreadCount',
                      style: const TextStyle(fontSize: 10, fontWeight: FontWeight.bold),
                    ),
                  ),
                ),
            ],
          ),
        ],
      ),
      body: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Card(
              child: ListTile(
                onTap: () => Navigator.push(
                  context,
                  MaterialPageRoute(
                    builder: (_) => ServersScreen(
                      servers: _servers,
                      selected: _selected,
                      onSelect: (s) => setState(() => _selected = s),
                    ),
                  ),
                ),
                leading: Text(_selected?.flag ?? '🇨🇲', style: const TextStyle(fontSize: 28)),
                title: Text(_selected?.name ?? 'Choisir un serveur',
                    style: const TextStyle(fontWeight: FontWeight.w700)),
                subtitle: Text(_selected != null
                    ? '${_selected!.protocol.toUpperCase()} • ${_selected!.carrier.toUpperCase()}'
                    : 'Appuie pour sélectionner'),
                trailing: const Icon(Icons.chevron_right),
              ),
            ),
            const SizedBox(height: 16),
            Text(
              'Quota restant : ${formatBytes(_remainingBytes)}',
              textAlign: TextAlign.center,
              style: const TextStyle(color: CamerTheme.textMuted),
            ),
            const SizedBox(height: 20),
            Center(
              child: GestureDetector(
                onTap: _busy ? null : _toggleConnection,
                child: Container(
                  width: 148,
                  height: 148,
                  decoration: BoxDecoration(
                    shape: BoxShape.circle,
                    color: _connected ? CamerTheme.activeGreen : CamerTheme.deepNavy,
                    border: Border.all(
                      color: _connected
                          ? CamerTheme.activeGreenBright
                          : CamerTheme.primaryBlue,
                      width: 6,
                    ),
                  ),
                  child: Center(
                    child: _busy
                        ? const CircularProgressIndicator(color: Colors.white)
                        : Text(
                            _connected ? 'CONNECTÉ' : 'CONNECTER',
                            style: const TextStyle(
                              fontWeight: FontWeight.w800,
                              fontSize: 15,
                            ),
                          ),
                  ),
                ),
              ),
            ),
            const SizedBox(height: 16),
            Row(
              children: [
                Expanded(
                  child: SwitchListTile(
                    dense: true,
                    contentPadding: EdgeInsets.zero,
                    title: const Text('Kill Switch', style: TextStyle(fontSize: 13)),
                    value: _killSwitch,
                    onChanged: (v) => setState(() => _killSwitch = v),
                  ),
                ),
                Expanded(
                  child: SwitchListTile(
                    dense: true,
                    contentPadding: EdgeInsets.zero,
                    title: const Text('Reconnexion auto', style: TextStyle(fontSize: 13)),
                    value: _autoReconnect,
                    onChanged: (v) => setState(() => _autoReconnect = v),
                  ),
                ),
              ],
            ),
            const SizedBox(height: 8),
            Expanded(
              child: Card(
                child: ListView.builder(
                  padding: const EdgeInsets.all(12),
                  itemCount: _logs.length,
                  itemBuilder: (_, i) => Padding(
                    padding: const EdgeInsets.only(bottom: 4),
                    child: Text(
                      _logs[i],
                      style: const TextStyle(fontSize: 12, color: CamerTheme.textMuted),
                    ),
                  ),
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }
}
