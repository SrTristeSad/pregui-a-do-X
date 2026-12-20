import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

void main() => runApp(const PreguicaApp());

class PreguicaApp extends StatelessWidget {
  const PreguicaApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'Preguiça do X',
      debugShowCheckedModeBanner: false,
      theme: ThemeData(
        colorScheme: ColorScheme.fromSeed(seedColor: const Color(0xff21665a)),
        useMaterial3: true,
      ),
      darkTheme: ThemeData(
        colorScheme: ColorScheme.fromSeed(
          seedColor: const Color(0xff71d8b7),
          brightness: Brightness.dark,
        ),
        useMaterial3: true,
      ),
      home: const ProtectionPage(),
    );
  }
}

class ProtectionPage extends StatefulWidget {
  const ProtectionPage({super.key});

  @override
  State<ProtectionPage> createState() => _ProtectionPageState();
}

class _ProtectionPageState extends State<ProtectionPage>
    with WidgetsBindingObserver {
  static const _channel = MethodChannel('preguicadox/protection');
  Timer? _poll;
  String _status = 'off';
  String? _error;
  int _blocked = 0;

  bool get _active => _status == 'on';
  bool get _starting => _status == 'starting';

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _startPolling();
  }

  void _startPolling() {
    _poll?.cancel();
    unawaited(_refresh());
    _poll = Timer.periodic(const Duration(seconds: 1), (_) => _refresh());
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.resumed) {
      _startPolling();
    } else if (state == AppLifecycleState.paused ||
        state == AppLifecycleState.detached) {
      _poll?.cancel();
    }
  }

  Future<void> _refresh() async {
    try {
      final state = await _channel.invokeMapMethod<String, dynamic>('state');
      if (!mounted || state == null) return;
      setState(() {
        _status = state['status'] as String;
        _blocked = state['blocked'] as int;
        _error = state['error'] as String?;
      });
    } on PlatformException catch (error) {
      _show(error.message ?? 'Falha ao consultar o estado.');
    }
  }

  Future<void> _toggle() async {
    try {
      await _channel.invokeMethod<void>(_active ? 'stop' : 'start');
      await _refresh();
    } on PlatformException catch (error) {
      _show(error.message ?? 'Falha ao alterar a proteção.');
    }
  }

  Future<void> _openRules() async {
    try {
      final initial = await _channel.invokeMethod<String>('rules') ?? '';
      if (!mounted) return;
      final count = await Navigator.of(context).push<int>(
        MaterialPageRoute(builder: (context) => RulesPage(initial: initial)),
      );
      if (count != null)
        _show('Linhas válidas nas regras personalizadas: $count.');
    } on PlatformException catch (error) {
      _show(error.message ?? 'Falha ao carregar as regras.');
    }
  }

  void _show(String text) {
    if (!mounted) return;
    final messenger = ScaffoldMessenger.of(context);
    messenger.hideCurrentSnackBar();
    messenger.showSnackBar(SnackBar(content: Text(text)));
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _poll?.cancel();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final colors = theme.colorScheme;
    final status = switch (_status) {
      'on' => 'Proteção ativa',
      'starting' => 'Iniciando proteção',
      _ => 'Proteção desativada',
    };
    return Scaffold(
      appBar: AppBar(title: const Text('Preguiça do X')),
      body: SafeArea(
        child: ListView(
          padding: const EdgeInsets.fromLTRB(20, 12, 20, 28),
          children: [
            Card(
              margin: EdgeInsets.zero,
              color:
                  _active ? colors.primaryContainer : colors.surfaceContainer,
              child: Padding(
                padding: const EdgeInsets.all(22),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Icon(
                      _active
                          ? Icons.verified_user_outlined
                          : Icons.shield_outlined,
                      size: 34,
                      color: colors.primary,
                    ),
                    const SizedBox(height: 14),
                    Text(status, style: theme.textTheme.headlineSmall),
                    const SizedBox(height: 6),
                    const Text('VPN local com DNS filtrante criptografado da AdGuard.'),
                    const SizedBox(height: 18),
                    SizedBox(
                      width: double.infinity,
                      child: FilledButton(
                        onPressed: _starting ? null : _toggle,
                        child: Text(
                          _active ? 'Desativar proteção' : 'Ativar proteção',
                        ),
                      ),
                    ),
                  ],
                ),
              ),
            ),
            if (_error != null) ...[
              const SizedBox(height: 12),
              Text(_error!, style: TextStyle(color: colors.error)),
            ],
            const SizedBox(height: 16),
            ListTile(
              contentPadding: EdgeInsets.zero,
              leading: const Icon(Icons.block),
              title: const Text('Bloqueios pela lista local nesta sessão'),
              trailing: Text('$_blocked', style: theme.textTheme.titleLarge),
            ),
            const Divider(),
            ListTile(
              contentPadding: EdgeInsets.zero,
              enabled: !_active && !_starting,
              leading: const Icon(Icons.tune),
              title: const Text('Regras e exceções'),
              subtitle: Text(
                _active || _starting
                    ? 'Desative a proteção para editar.'
                    : 'Adicione domínios ou cole filtros compatíveis.',
              ),
              onTap: _active || _starting ? null : _openRules,
            ),
            const Divider(),
            const ListTile(
              contentPadding: EdgeInsets.zero,
              leading: Icon(Icons.dashboard_customize_outlined),
              title: Text('Painel rápido do Android'),
              subtitle: Text(
                'Edite os atalhos do painel e adicione Preguiça do X.',
              ),
            ),
            const SizedBox(height: 10),
            Text(
              'O filtro de anúncios e rastreadores também cobre redes comuns em sites adultos. '
              'Ele não bloqueia anúncios servidos pelo mesmo domínio do conteúdo, nem anúncios '
              'dentro da página; apps com DNS próprio também podem escapar.',
              style: theme.textTheme.bodySmall,
            ),
          ],
        ),
      ),
    );
  }
}

class RulesPage extends StatefulWidget {
  const RulesPage({super.key, required this.initial});

  final String initial;

  @override
  State<RulesPage> createState() => _RulesPageState();
}

class _RulesPageState extends State<RulesPage> {
  static const _channel = MethodChannel('preguicadox/protection');
  late final _text = TextEditingController(text: widget.initial);
  bool _saving = false;

  Future<void> _save() async {
    setState(() => _saving = true);
    try {
      final count = await _channel.invokeMethod<int>('saveRules', _text.text);
      if (mounted) Navigator.of(context).pop(count);
    } on PlatformException catch (error) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text(error.message ?? 'Falha ao salvar as regras.')),
      );
    } finally {
      if (mounted) setState(() => _saving = false);
    }
  }

  @override
  void dispose() {
    _text.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('Regras e exceções')),
      body: SafeArea(
        child: Padding(
          padding: const EdgeInsets.all(16),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              const Text(
                'Use uma regra por linha. Para bloquear, digite ads.example.com '
                'ou ||ads.example.com^. Para liberar, use @@||ads.example.com^.',
              ),
              const SizedBox(height: 12),
              Expanded(
                child: TextField(
                  controller: _text,
                  maxLines: null,
                  maxLength: 120000,
                  expands: true,
                  autocorrect: false,
                  enableSuggestions: false,
                  textAlignVertical: TextAlignVertical.top,
                  decoration: const InputDecoration(
                    border: OutlineInputBorder(),
                    hintText: 'ads.example.com',
                    labelText: 'Regras personalizadas',
                  ),
                ),
              ),
              const SizedBox(height: 12),
              FilledButton(
                onPressed: _saving ? null : _save,
                child: const Text('Salvar regras'),
              ),
            ],
          ),
        ),
      ),
    );
  }
}
