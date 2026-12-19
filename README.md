# Preguiça do X

Bloqueador de publicidade e rastreamento para Android.

## Estado
Projeto inicial, ainda sem APK funcional.

## Arquitetura
- Flutter: interface e configurações.
- Kotlin: VpnService, notificação persistente e TileService.
- Lua 5.4: regras personalizadas, compiladas para consulta eficiente.
- DNS local com encaminhamento criptografado DoH/DoT.
- Sem interceptação TLS, root ou servidor VPN remoto.

## Próximas etapas
- [ ] Implementar transporte DNS IPv4/IPv6 e ciclo de vida da VPN.
- [ ] Integrar filtros por domínio e exceções.
- [ ] Verificar licenças das listas compatíveis com uBlock Origin.
- [ ] Integrar Lua ao serviço nativo.
- [ ] Interface Flutter e controles rápidos.
- [ ] Testes de conectividade, privacidade, bateria e build APK.

Filtros DNS não bloqueiam todos os anúncios, nem substituem antivírus. O resolvedor DNS externo recebe consultas permitidas.
