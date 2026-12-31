import 'package:flutter/material.dart';
import '../services/security_service.dart';
import '../services/supabase_service.dart';
import '../services/trusted_clock.dart';
import '../theme/camer_theme.dart';

class ActivationScreen extends StatefulWidget {
  final SupabaseService supabase;
  final SecurityService security;
  final TrustedClock clock;
  final String? initialResellerCode;
  final void Function(Map<String, dynamic> sessionData) onActivated;

  const ActivationScreen({
    super.key,
    required this.supabase,
    required this.security,
    required this.clock,
    required this.onActivated,
    this.initialResellerCode,
  });

  @override
  State<ActivationScreen> createState() => _ActivationScreenState();
}

class _ActivationScreenState extends State<ActivationScreen> {
  final _codeCtrl = TextEditingController();
  bool _loading = false;
  String? _error;

  @override
  void dispose() {
    _codeCtrl.dispose();
    super.dispose();
  }

  Future<void> _activate() async {
    final code = _codeCtrl.text.trim();
    if (code.isEmpty) {
      setState(() => _error = 'Entre ton code d\'activation ou ta clé KMR3.');
      return;
    }

    setState(() {
      _loading = true;
      _error = null;
    });

    try {
      final flags = await widget.security.runSecurityGuard();
      if (flags.isNotEmpty) {
        setState(() {
          _error = 'Sécurité : outil interdit détecté (${flags.join(', ')}).';
          _loading = false;
        });
        return;
      }

      final androidId = await widget.security.getAndroidId();

      // Clé hors ligne KMR3 signée Ed25519
      if (code.startsWith('KMR3.')) {
        final nowMs = await widget.clock.nowMs();
        final payload = await widget.security.verifyOfflineKmr3Key(
          code,
          trustedNowMs: nowMs,
          androidId: androidId,
        );
        if (payload == null) {
          setState(() {
            _error = 'Clé hors ligne KMR3 invalide ou expirée (validité max 7 jours).';
            _loading = false;
          });
          return;
        }
        await widget.security.saveCode(code);
        widget.onActivated({'ok': true, 'offline_kmr3': true, 'payload': payload});
        return;
      }

      final res = await widget.supabase.activateCode(
        code: code,
        androidId: androidId,
      );

      if (res['ok'] == true) {
        widget.onActivated(res);
      } else {
        setState(() => _error = (res['error'] ?? 'Activation refusée.').toString());
      }
    } catch (e) {
      setState(() => _error = 'Erreur réseau ou serveur : $e');
    } finally {
      if (mounted) setState(() => _loading = false);
    }
  }

  Future<void> _useFreeTier() async {
    setState(() {
      _loading = true;
      _error = null;
    });
    try {
      final res = await widget.supabase.syncFreeTier(usedBytesDelta: 0);
      if (res['ok'] == true) {
        widget.onActivated({...res, 'is_free_mode': true});
      } else {
        setState(() => _error = (res['error'] ?? 'Forfait gratuit indisponible.').toString());
      }
    } catch (e) {
      setState(() => _error = 'Erreur : $e');
    } finally {
      if (mounted) setState(() => _loading = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      body: SafeArea(
        child: Padding(
          padding: const EdgeInsets.all(24),
          child: Column(
            mainAxisAlignment: MainAxisAlignment.center,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              const Icon(Icons.shield_rounded, size: 72, color: CamerTheme.activeGreen),
              const SizedBox(height: 12),
              const Text(
                'CAMER VPN',
                textAlign: TextAlign.center,
                style: TextStyle(fontSize: 28, fontWeight: FontWeight.w800),
              ),
              const SizedBox(height: 6),
              const Text(
                'Active ton code ou continue avec le forfait gratuit quotidien.',
                textAlign: TextAlign.center,
                style: TextStyle(color: CamerTheme.textMuted),
              ),
              if (widget.initialResellerCode != null &&
                  widget.initialResellerCode!.isNotEmpty) ...[
                const SizedBox(height: 12),
                Text(
                  'Code revendeur détecté : ${widget.initialResellerCode}',
                  textAlign: TextAlign.center,
                  style: const TextStyle(
                    color: CamerTheme.activeGreenBright,
                    fontWeight: FontWeight.w600,
                  ),
                ),
              ],
              const SizedBox(height: 28),
              TextField(
                controller: _codeCtrl,
                textCapitalization: TextCapitalization.characters,
                decoration: const InputDecoration(
                  labelText: 'Code client ou clé KMR3',
                  prefixIcon: Icon(Icons.vpn_key_rounded),
                ),
              ),
              if (_error != null) ...[
                const SizedBox(height: 12),
                Text(
                  _error!,
                  style: const TextStyle(color: CamerTheme.dangerRed, fontSize: 13),
                  textAlign: TextAlign.center,
                ),
              ],
              const SizedBox(height: 16),
              ElevatedButton(
                onPressed: _loading ? null : _activate,
                child: _loading
                    ? const SizedBox(
                        width: 20,
                        height: 20,
                        child: CircularProgressIndicator(strokeWidth: 2, color: Colors.white),
                      )
                    : const Text('Activer mon compte'),
              ),
              const SizedBox(height: 10),
              OutlinedButton(
                onPressed: _loading ? null : _useFreeTier,
                child: const Text('Forfait gratuit quotidien'),
              ),
            ],
          ),
        ),
      ),
    );
  }
}
