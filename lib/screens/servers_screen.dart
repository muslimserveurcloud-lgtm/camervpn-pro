import 'package:flutter/material.dart';
import '../models/vpn_models.dart';
import '../theme/camer_theme.dart';

class ServersScreen extends StatelessWidget {
  final List<VpnServer> servers;
  final VpnServer? selected;
  final ValueChanged<VpnServer> onSelect;

  const ServersScreen({
    super.key,
    required this.servers,
    required this.selected,
    required this.onSelect,
  });

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('Serveurs CAMER VPN')),
      body: servers.isEmpty
          ? const Center(
              child: Text(
                'Aucun serveur disponible pour le moment.',
                style: TextStyle(color: CamerTheme.textMuted),
              ),
            )
          : ListView.builder(
              padding: const EdgeInsets.all(14),
              itemCount: servers.length,
              itemBuilder: (context, i) {
                final s = servers[i];
                final isSelected = selected?.id == s.id;
                return Card(
                  margin: const EdgeInsets.only(bottom: 10),
                  shape: RoundedRectangleBorder(
                    borderRadius: BorderRadius.circular(14),
                    side: BorderSide(
                      color: isSelected
                          ? CamerTheme.activeGreen
                          : const Color(0xFF1E3A5F),
                      width: isSelected ? 1.8 : 1,
                    ),
                  ),
                  child: ListTile(
                    onTap: () {
                      onSelect(s);
                      Navigator.pop(context);
                    },
                    leading: Text(s.flag, style: const TextStyle(fontSize: 28)),
                    title: Text(
                      s.name,
                      style: const TextStyle(fontWeight: FontWeight.w700),
                    ),
                    subtitle: Text(
                      '${s.protocol.toUpperCase()} • ${s.carrier.toUpperCase()}${s.isFree ? ' • GRATUIT' : ''}',
                      style: const TextStyle(color: CamerTheme.textMuted, fontSize: 12),
                    ),
                    trailing: isSelected
                        ? const Icon(Icons.check_circle, color: CamerTheme.activeGreen)
                        : const Icon(Icons.chevron_right, color: CamerTheme.textMuted),
                  ),
                );
              },
            ),
    );
  }
}
