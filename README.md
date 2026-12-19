# Preguiça do X

Bloqueador DNS para Android 8 ou superior. Usa uma VPN local para entregar as consultas DNS do sistema ao filtro em Lua. A interface é Flutter e o serviço Android é Kotlin.

## Uso

1. Abra o app, toque em **Ativar proteção** e autorize a VPN quando o Android pedir.
2. Para ativar ou desativar fora do app, edite os atalhos do painel rápido e adicione **Preguiça do X**. A notificação também tem a opção **Desativar**.
3. Para adicionar exceções ou colar regras personalizadas, desative a proteção e abra **Regras e exceções**. Depois, reative a VPN.

A configuração inicial inclui uma lista curta de publicidade e rastreamento. O serviço responde localmente quando o filtro bloqueia uma consulta. As consultas permitidas seguem por DNS sobre HTTPS ao [Quad9 Secure](https://docs.quad9.net/services/), que também filtra domínios conhecidos por distribuir malware e phishing. O app mantém um contador em memória por sessão e grava apenas as regras personalizadas e a preferência de notificação. O Quad9 recebe as consultas encaminhadas.

### Formatos de regras

| Linha | Efeito |
| --- | --- |
| `ads.example.org` | Bloqueia o domínio e subdomínios. |
| `\|\|ads.example.org^` | Bloqueia o domínio e subdomínios. |
| `@@\|\|safe.ads.example.org^` | Libera o domínio e subdomínios. |
| `0.0.0.0 tracker.example.org` | Bloqueia no formato hosts. `127.0.0.1` também é aceito. |

Exceções têm prioridade. O app aceita o subconjunto de regras do uBlock Origin representável por domínio. Filtros cosméticos, scripts e regras com opções específicas de navegação são ignorados. O texto das listas é tratado como dados pelo motor Lua.

### Limitações desta versão

- O túnel atende DNS do sistema sobre UDP em IPv4 e IPv6. Consultas que exigem TCP DNS, DNS próprio de apps, DNS privado em modo estrito e anúncios servidos no mesmo domínio do conteúdo podem ficar fora do filtro ou falhar.
- Esta versão não tem atualização automática de listas, firewall por app ou cache próprio. O serviço usa DoH. O transporte DoT do núcleo permanece nos testes da JVM.
- A verificação em dispositivo Android, a reconexão entre redes e o consumo de bateria e memória precisam de testes em aparelho.

## Desenvolvimento

Requisitos para compilar o app: Flutter 3.29.3, JDK 17, Android SDK 35 e Build Tools 35.0.0.

```sh
flutter pub get
flutter analyze
flutter build apk --debug
lua5.4 tests/domain_filter_test.lua
bash scripts/test-kotlin.sh
```

O teste Kotlin também requer `kotlinc`. As suítes Kotlin e Lua compartilham os casos de `tests/rules_conformance.txt`. O app executa `engine/domain_filter.lua` via LuaJ e usa o núcleo de rede em `android-core`. O workflow **Android APK** publica o APK de teste como artefato da compilação.
