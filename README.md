# Preguiça do X

Bloqueador DNS para Android 8 ou superior. Usa uma VPN local para filtrar consultas DNS. A interface é Flutter e o serviço Android é Kotlin.

## Uso

1. Abra o app, toque em **Ativar proteção** e autorize a VPN quando o Android pedir.
2. Para ativar ou desativar fora do app, edite os atalhos do painel rápido e adicione **Preguiça do X**. A notificação também tem a opção **Desativar**.
3. Para adicionar exceções ou colar regras personalizadas, desative a proteção e abra **Regras e exceções**. Depois, reative a VPN.

A configuração inicial combina uma lista local pequena com o DNS sobre HTTPS padrão da [AdGuard DNS](https://adguard-dns.io/pt_br/public-dns.html), que filtra anúncios e rastreadores. Isso amplia a cobertura de redes publicitárias usadas em sites adultos sem bloquear os próprios sites adultos. O app não usa o servidor Family, que bloquearia também conteúdo adulto. As consultas permitidas são encaminhadas à AdGuard; portanto, a AdGuard recebe os nomes consultados. O serviço VPN roda em processo separado da interface Flutter e a filtragem Android usa o núcleo Kotlin, para reduzir memória residente. A implementação Lua continua no projeto e compartilha os testes de regras.

### Formatos de regras

| Linha | Efeito |
| --- | --- |
| `ads.example.org` | Bloqueia o domínio e subdomínios. |
| `\|\|ads.example.org^` | Bloqueia o domínio e subdomínios. |
| `@@\|\|safe.ads.example.org^` | Libera o domínio e subdomínios. |
| `0.0.0.0 tracker.example.org` | Bloqueia no formato hosts. `127.0.0.1` também é aceito. |

Exceções têm prioridade. O app aceita o subconjunto de regras do uBlock Origin representável por domínio. Filtros cosméticos, scripts e regras com opções específicas de navegação são ignorados. O texto das listas é tratado como dados pelo motor Lua.

### Limitações desta versão

- O túnel atende DNS do sistema sobre UDP em IPv4 e IPv6. Consultas que exigem TCP DNS, DNS próprio de apps e DNS privado em modo estrito podem escapar ou falhar.
- Filtros DNS não removem o espaço visual de anúncios e não conseguem distinguir anúncios e conteúdo quando o site serve ambos pelo mesmo domínio.
- Esta versão não tem atualização automática de listas, firewall por app ou cache próprio. O transporte DoT do núcleo permanece nos testes da JVM.
- A medição de memória e consumo de bateria em um celular físico ainda precisa ser feita; os testes em emulador não estimam descarga real.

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
