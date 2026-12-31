import 'package:app_links/app_links.dart';
import 'package:flutter/services.dart';
import 'package:flutter/material.dart';
import 'models/vpn_models.dart';
import 'screens/activation_screen.dart';
import 'screens/connection_screen.dart';
import 'services/security_service.dart';
import 'services/supabase_service.dart';
import 'services/trusted_clock.dart';
import 'services/vpn_engine_service.dart';
import 'theme/camer_theme.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  await SupabaseService.initialize();
  runApp(const CamerVpnApp());
}

class CamerVpnApp extends StatefulWidget {
  const CamerVpnApp({super.key});

  @override
  State<CamerVpnApp> createState() => _CamerVpnAppState();
}

class _CamerVpnAppState extends State<CamerVpnApp> {
  final _security = SecurityService();
  final _clock = TrustedClock();
  final _vpn = VpnEngineService();
  late final SupabaseService _supabase;

  AppConfigInfo? _config;
  bool _loading = true;
  String? _bootError;
  String? _resellerCode;
  Map<String, dynamic>? _sessionData;

  @override
  void initState() {
    super.initState();
    _supabase = SupabaseService(security: _security, clock: _clock);
    _listenResellerLink();
    _bootstrap();
  }

  /// Bouton « Mettre à jour » : copie le lien de l'APK officiel.
  Widget _updateButton() {
    final url = _config?.apkUrl ?? '';
    if (url.isEmpty) return const SizedBox.shrink();
    return Padding(
      padding: const EdgeInsets.only(top: 16),
      child: FilledButton.icon(
        onPressed: () {
          Clipboard.setData(ClipboardData(text: url));
          ScaffoldMessenger.of(context).showSnackBar(
            const SnackBar(content: Text('Lien copié : colle-le dans ton navigateur.')),
          );
        },
        icon: const Icon(Icons.system_update),
        label: const Text('Copier le lien de mise à jour'),
      ),
    );
  }

  /// Lien revendeur : camer://achat?r=CODE
  void _listenResellerLink() {
    final appLinks = AppLinks();
    appLinks.uriLinkStream.listen((uri) {
      if (uri.scheme == 'camer' && uri.host == 'achat') {
        final code = uri.queryParameters['r'];
        if (code != null && code.isNotEmpty && mounted) {
          setState(() => _resellerCode = code.toUpperCase());
        }
      }
    });
  }

  Future<void> _bootstrap() async {
    try {
      final androidId = await _security.getAndroidId();
      await _security.saveDeviceId(androidId);
      final versionCode = await _security.getVersionCode();
      final cfg = await _supabase.fetchAppConfig(
        versionCode: versionCode,
        androidId: androidId,
      );
      if (cfg.updateRequired) {
        setState(() {
          _config = cfg;
          _bootError = 'Mise à jour obligatoire vers ${cfg.latestVersionName}.';
          _loading = false;
        });
        return;
      }
      if (!cfg.signatureValid || cfg.rootBlocked) {
        setState(() {
          _config = cfg;
          _bootError = 'Application non autorisée sur cet appareil.';
          _loading = false;
        });
        return;
      }

      // Restauration automatique après réinstallation via ANDROID_ID
      final sync = await _supabase.identitySync(androidId: androidId);
      setState(() {
        _config = cfg;
        if (sync['ok'] == true && sync['restored'] == true) {
          _sessionData = sync;
        }
        _loading = false;
      });
    } catch (e) {
      setState(() {
        _bootError = 'Erreur au démarrage : $e';
        _loading = false;
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'CAMER VPN',
      debugShowCheckedModeBanner: false,
      theme: CamerTheme.darkTheme(),
      home: _buildHome(),
    );
  }

  Widget _buildHome() {
    if (_loading) {
      return const Scaffold(body: Center(child: CircularProgressIndicator()));
    }
    if (_bootError != null) {
      return Scaffold(
        body: Center(
          child: Padding(
            padding: const EdgeInsets.all(24),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                Text(_bootError!, textAlign: TextAlign.center),
                if (_config?.updateRequired == true) _updateButton(),
                const SizedBox(height: 16),
                OutlinedButton(
                  onPressed: () {
                    setState(() {
                      _loading = true;
                      _bootError = null;
                    });
                    _bootstrap();
                  },
                  child: const Text('Réessayer'),
                ),
              ],
            ),
          ),
        ),
      );
    }
    if (_sessionData == null) {
      return ActivationScreen(
        supabase: _supabase,
        security: _security,
        clock: _clock,
        initialResellerCode: _resellerCode,
        onActivated: (data) => setState(() => _sessionData = data),
      );
    }

    final rawServers = (_sessionData?['servers'] as List<dynamic>? ?? []);
    final servers = rawServers
        .map((e) => VpnServer.fromJson(Map<String, dynamic>.from(e as Map)))
        .toList();
    final codeObj = _sessionData?['code'] as Map<String, dynamic>?;
    final remaining = ((codeObj?['remaining_bytes'] ??
            _sessionData?['remaining_bytes'] ??
            0) as num)
        .toInt();
    final exp = codeObj?['expires_at'] != null
        ? DateTime.tryParse(codeObj!['expires_at'].toString())
        : null;

    return ConnectionScreen(
      supabase: _supabase,
      vpn: _vpn,
      security: _security,
      clock: _clock,
      config: _config!,
      initialServers: servers,
      remainingBytes: remaining,
      expiresAt: exp,
      resellerCode: _resellerCode,
    );
  }
}
