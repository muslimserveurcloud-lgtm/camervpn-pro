import 'dart:async';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import '../models/vpn_models.dart';
import '../services/supabase_service.dart';
import '../services/vpn_engine_service.dart';
import '../theme/camer_theme.dart';

/// Achat d'un forfait par Orange Money ou MTN MoMo (USSD, double SIM).
/// 1. app_pay_plans  -> liste des forfaits
/// 2. app_pay_create -> commande + code USSD
/// 3. dialUssd       -> lancé sur la SIM de l'opérateur choisi
/// 4. app_pay_status -> suivi ; app_pay_claim -> code d'activation
class PayScreen extends StatefulWidget {
  final SupabaseService supabase;
  final VpnEngineService vpn;
  final String? resellerCode;

  const PayScreen({
    super.key,
    required this.supabase,
    required this.vpn,
    this.resellerCode,
  });

  @override
  State<PayScreen> createState() => _PayScreenState();
}

class _PayScreenState extends State<PayScreen> {
  List<PayPlan> _plans = [];
  PayPlan? _plan;
  String _operator = 'orange';
  final _phone = TextEditingController();
  final _txRef = TextEditingController();
  bool _loading = true;
  bool _busy = false;
  String? _error;
  Map<String, dynamic>? _order;
  String? _activationCode;
  Timer? _poll;

  @override
  void initState() {
    super.initState();
    _load();
  }

  Future<void> _load() async {
    try {
      final res = await widget.supabase.fetchPayPlans();
      setState(() {
        _plans = res.plans;
        _plan = res.plans.isNotEmpty ? res.plans.first : null;
        _loading = false;
      });
    } catch (e) {
      setState(() {
        _error = 'Impossible de charger les forfaits : $e';
        _loading = false;
      });
    }
  }

  Future<void> _pay() async {
    if (_plan == null) return;
    final phone = _phone.text.replaceAll(RegExp(r'\s'), '');
    if (!RegExp(r'^6\d{8}$').hasMatch(phone)) {
      setState(() => _error = 'Numéro invalide : 9 chiffres commençant par 6.');
      return;
    }
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      final order = await widget.supabase.createPayOrder(
        planId: _plan!.id,
        operatorName: _operator,
        payerPhone: phone,
        resellerCode: widget.resellerCode,
      );
      if (order['ok'] == false) {
        setState(() => _error = (order['error'] ?? order['message'] ?? 'Commande refusée').toString());
        return;
      }
      setState(() => _order = order);
      final ussd = (order['ussd_code'] ?? '').toString();
      final r = await widget.vpn.dialUssd(ussdCode: ussd, operatorName: _operator);
      if (!r.ok) setState(() => _error = r.message);
      _startPolling();
    } catch (e) {
      setState(() => _error = 'Erreur : $e');
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  void _startPolling() {
    _poll?.cancel();
    _poll = Timer.periodic(const Duration(seconds: 8), (_) => _check());
  }

  Future<void> _check() async {
    final ref = _order?['reference']?.toString();
    if (ref == null) return;
    try {
      final st = await widget.supabase.checkPayStatus(ref);
      if (!mounted) return;
      final status = (st['status'] ?? '').toString();
      final code = st['activation_code']?.toString();
      setState(() {
        _order = {...?_order, 'status': status};
        if (code != null && code.isNotEmpty) _activationCode = code;
      });
      if (_activationCode != null || status == 'expired' || status == 'rejected') {
        _poll?.cancel();
      }
    } catch (_) {}
  }

  Future<void> _claim() async {
    final ref = _order?['reference']?.toString();
    if (ref == null) return;
    setState(() => _busy = true);
    try {
      final res = await widget.supabase.claimPayOrder(
        reference: ref,
        txRef: _txRef.text.trim().isEmpty ? null : _txRef.text.trim(),
      );
      setState(() {
        if (res['ok'] == false) {
          _error = (res['error'] ?? 'Déclaration refusée.').toString();
        } else {
          _order = {...?_order, 'status': (res['status'] ?? _order?['status']).toString()};
          _error = null;
        }
      });
      _startPolling();
      await _check();
    } catch (e) {
      setState(() => _error = 'Erreur : $e');
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  void dispose() {
    _poll?.cancel();
    _phone.dispose();
    _txRef.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('Acheter un forfait')),
      body: _loading
          ? const Center(child: CircularProgressIndicator())
          : ListView(
              padding: const EdgeInsets.all(16),
              children: [
                if (_activationCode != null) _success() else ..._form(),
                if (_error != null)
                  Padding(
                    padding: const EdgeInsets.only(top: 12),
                    child: Text(_error!, style: const TextStyle(color: CamerTheme.dangerRed)),
                  ),
              ],
            ),
    );
  }

  Widget _success() => Card(
        child: Padding(
          padding: const EdgeInsets.all(20),
          child: Column(
            children: [
              const Icon(Icons.check_circle, color: CamerTheme.activeGreen, size: 56),
              const SizedBox(height: 12),
              const Text('Paiement confirmé !', style: TextStyle(fontSize: 18, fontWeight: FontWeight.w700)),
              const SizedBox(height: 12),
              SelectableText(_activationCode!,
                  style: const TextStyle(fontSize: 22, fontWeight: FontWeight.w800, letterSpacing: 2)),
              const SizedBox(height: 12),
              FilledButton.icon(
                onPressed: () => Clipboard.setData(ClipboardData(text: _activationCode!)),
                icon: const Icon(Icons.copy),
                label: const Text('Copier le code'),
              ),
              const SizedBox(height: 8),
              const Text('Entre ce code sur l\'écran d\'activation.',
                  style: TextStyle(color: CamerTheme.textMuted)),
            ],
          ),
        ),
      );

  String _statusLabel(String? s) => switch (s) {
        'claimed' => 'déclaré payé, en attente de validation',
        'paid' => 'payé',
        'rejected' => 'refusé',
        'expired' => 'expiré',
        _ => 'en attente du paiement',
      };

  List<Widget> _form() {
    final status = _order?['status']?.toString();
    return [
      const Text('Choisis ton forfait', style: TextStyle(fontWeight: FontWeight.w700)),
      const SizedBox(height: 8),
      if (_plans.isEmpty)
        const Text('Aucun forfait disponible.', style: TextStyle(color: CamerTheme.textMuted)),
      for (final p in _plans)
        Card(
          child: RadioListTile<String>(
            value: p.id,
            groupValue: _plan?.id,
            onChanged: _order == null ? (_) => setState(() => _plan = p) : null,
            title: Text('${p.name} — ${p.priceFcfa} FCFA',
                style: const TextStyle(fontWeight: FontWeight.w700)),
            subtitle: Text('${p.durationDays} jours • '
                '${p.quotaBytes > 0 ? formatBytes(p.quotaBytes) : 'Illimité'} • '
                '${p.maxDevices} appareil(s)'
                '${p.description.isNotEmpty ? '\n${p.description}' : ''}'),
          ),
        ),
      const SizedBox(height: 12),
      SegmentedButton<String>(
        segments: const [
          ButtonSegment(value: 'orange', label: Text('Orange Money')),
          ButtonSegment(value: 'mtn', label: Text('MTN MoMo')),
        ],
        selected: {_operator},
        onSelectionChanged: _order == null ? (s) => setState(() => _operator = s.first) : null,
      ),
      const SizedBox(height: 12),
      TextField(
        controller: _phone,
        enabled: _order == null,
        keyboardType: TextInputType.phone,
        decoration: const InputDecoration(labelText: 'Numéro qui paie (6XXXXXXXX)'),
      ),
      const SizedBox(height: 16),
      if (_order == null)
        FilledButton(
          onPressed: _busy || _plan == null ? null : _pay,
          child: _busy
              ? const SizedBox(width: 20, height: 20, child: CircularProgressIndicator(strokeWidth: 2))
              : const Text('Payer par USSD'),
        )
      else ...[
        Card(
          child: ListTile(
            title: Text('Référence : ${_order!['reference']}'),
            subtitle: Text('Montant : ${_order!['amount_fcfa']} FCFA\n'
                'Code USSD : ${_order!['ussd_code']}\n'
                'Statut : ${_statusLabel(status)}'),
          ),
        ),
        const SizedBox(height: 8),
        TextField(
          controller: _txRef,
          decoration: const InputDecoration(
            labelText: 'ID de transaction reçu par SMS (si demandé)',
          ),
        ),
        const SizedBox(height: 8),
        Row(
          children: [
            Expanded(
              child: OutlinedButton(
                onPressed: _busy
                    ? null
                    : () => widget.vpn.dialUssd(
                        ussdCode: (_order!['ussd_code'] ?? '').toString(), operatorName: _operator),
                child: const Text('Relancer l\'USSD'),
              ),
            ),
            const SizedBox(width: 8),
            Expanded(
              child: FilledButton(
                onPressed: _busy ? null : _claim,
                child: const Text('J\'ai payé'),
              ),
            ),
          ],
        ),
      ],
    ];
  }
}
