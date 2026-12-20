# Changelog

## 0.1.1

- Preserva as funções carregadas por reflexão pelo LuaJ no APK otimizado.
- Encerra o túnel e remove a notificação ao desativar a proteção.

## 0.1.0

- Aplicativo Android com interface Flutter em português, serviço de VPN DNS em Kotlin e motor Lua integrado.
- Filtro de anúncios e rastreadores com exceções manuais, contador de bloqueios, notificação e atalho no painel rápido.
- DNS criptografado com Quad9 Secure, integração UDP IPv4/IPv6 e workflow para gerar APK de teste.

## Esta revisão

### Motor de regras (`engine/domain_filter.lua`)
- Endereços IP e linhas como `0.0.0.0 0.0.0.0` não viram mais regras de domínio.
  Antes, `1.2.3.4` bloqueava o próprio nome `1.2.3.4` por engano.
- Comentário no fim de linha em listas hosts (`0.0.0.0 x.org # nota`) é removido.
  Antes, a regra inteira era descartada em silêncio, e o anúncio passava.
- `_` é aceito nos nomes, como em consultas reais (`_dmarc.example.org`).
  Antes, o import rejeitava `||under_score.org^`, mas a consulta era tratada como inválida.
- `a..` é rejeitado. Antes, era aceito como `a.`.
- Caracteres são validados antes de converter para minúsculas, na mesma ordem do Kotlin (defesa extra; no Lua não há caso prático).
- `import` informa o motivo da recusa (`comment`, `unsupported`, `invalid`).

### Núcleo DNS (`android-core`)
- Novo `DomainFilter` em Kotlin, com as mesmas regras do Lua. Antes, `DomainPolicy`
  era só uma interface, e o filtro não tinha implementação.
- `DnsFilter` confere se a resposta do upstream tem o mesmo nome e o mesmo tipo da
  consulta. Antes, só conferia o ID e o bit QR, o que permitia respostas trocadas.
- Comparação de nomes sem diferenciar maiúsculas, como exige a DNS. Tipo e classe
  são comparados exatamente.
- Qualquer falha do upstream vira SERVFAIL, inclusive exceções que não são `IOException`.
  Antes, uma exceção inesperada derrubava o laço de pacotes.
- `DotUpstream` aceita porta configurável (padrão 853), usada nos testes.
- `DohUpstream` usa `URI.toURL()` (o construtor `URL` está depreciado no Java 21) e
  recusa endpoints sem host.
- Limites de tamanho de nome e rótulo têm constantes nomeadas.

### Testes e CI
- `tests/rules_conformance.txt`: 41 casos compartilhados entre Lua e Kotlin.
- `scripts/test-kotlin.sh`: compila e roda 26 testes JVM com `kotlinc`, sem Gradle nem
  Android SDK. Inclui DoH e DoT contra servidores TLS locais.
- `.github/workflows/kotlin-tests.yml`: roda a suíte Kotlin no CI.

### Documentação
- README com o estado real, formato das regras, requisitos da camada Android
  (exclusão da própria VPN) e limitações conhecidas.
- Removida a afirmação de que as regras Lua eram "compiladas".
# 0.1.2

- Trocado o upstream DNS para AdGuard DNS padrão, que filtra anúncios e rastreadores sem bloquear sites adultos.
- Removido o runtime LuaJ da execução Android; o núcleo Kotlin aplica as mesmas regras e os testes Lua permanecem no projeto.
- Isolado o serviço VPN em um processo próprio para que a interface Flutter não permaneça na memória só para manter a proteção ativa.
- Estado e contador da proteção agora são compartilhados entre processos pelas preferências Android.

