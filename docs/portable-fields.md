# Поля b5.configuration · схема 1

Сформировано командой `router-api config-document reference`. [Правила и примеры](portable.md).

| Поле | Тип | Обязательно при наличии родителя | Назначение, единицы и пределы |
|---|---|---|---|
| `format` | string | да | b5.configuration |
| `schema` | integer | да | 1, версия контракта |
| `sections` | object | да | только настройки, без состояния и ревизии |
| `sections.services` | object | нет | параметры служб из подтверждённых источников |
| `sections.services.system` | object | да | Имя устройства и часы |
| `sections.services.system.hostname` | string | да | Имя узла, 1–64 байта |
| `sections.services.system.timezone` | string | да | Идентификатор часового пояса |
| `sections.services.system.ntp` | boolean | да | Автоматическая синхронизация |
| `sections.services.panel` | object | да | Ограничения сеансов и источники TLS |
| `sections.services.panel.idle_minutes` | integer | да | Простой от 1 минуты до общего предела |
| `sections.services.panel.absolute_minutes` | integer | да | Общий предел от 1 до 720 минут |
| `sections.services.panel.tls` | string | да | absent либо local, installed, external с суффиксом -reissue |
| `sections.services.panel.tls_lan` | string | да | То же для LAN |
| `sections.services.schedule` | object | да | Расписание защищённых копий |
| `sections.services.schedule.enabled` | boolean | да | Активность планировщика |
| `sections.services.schedule.recipient_ref` | string | да | Пусто или backup-recipient, подтвердить отдельно |
| `sections.services.schedule.hours` | integer | да | Период 1–720 часов |
| `sections.services.schedule.keep` | integer | да | Количество 1–64 |
| `sections.services.schedule.mib` | integer | да | Лимит 1–4096 МиБ |
| `sections.services.units` | array | да | Политика запуска по ID службы |
| `sections.services.units[].id` | string | да | ID из реестра служб |
| `sections.services.units[].mode` | string | да | Автозапуск systemd или missing |
| `sections.services.dependencies` | array | да | Обращение с закрытыми зависимостями по ID |
| `sections.services.dependencies[].id` | string | да | Класс, без имени секрета |
| `sections.services.dependencies[].policy` | string | да | never, local-only, reissue, reenter, separate или confirm-recipient |
| `sections.services.zapret` | object | да | Сохранённый профиль или встроенный |
| `sections.services.zapret.profile` | string | да | builtin, alt11 или alt11-tcp |
| `sections.services.zapret.exclude` | array | да | Исключения доменов по строкам |
| `sections.services.transport` | object | да | Источники и политика прокси |
| `sections.services.transport.base` | string | да | absent, direct или external |
| `sections.services.transport.active` | string | да | absent, direct, external или derived |
| `sections.services.transport.sources` | array | да | Источники по порядку владельца |
| `sections.services.transport.sources[].id` | string | да | Локальная ссылка на источник |
| `sections.services.transport.sources[].managed` | boolean | да | Управляемое обновление |
| `sections.services.transport.sources[].internal` | boolean | да | Внутренний источник |
| `sections.services.transport.sources[].interval_minutes` | integer | да | Период обновления в минутах, 0 без расписания |
| `sections.services.transport.servers` | array | да | До 4096 ссылок по ID |
| `sections.services.transport.servers[].id` | integer | да | ID каталога 1–9007199254740991, адрес и параметры передаются отдельно |
| `sections.services.transport.servers[].protocol` | string | да | vless или hysteria2 |
| `sections.services.transport.servers[].port` | integer | да | Порт 1–65535 |
| `sections.services.transport.routing` | object | нет | Действующая политика |
| `sections.services.transport.routing.default` | string | да | direct, block или ID группы |
| `sections.services.transport.routing.groups` | array | да | До 8 групп |
| `sections.services.transport.routing.groups[].id` | string | да | Ссылка внутри документа |
| `sections.services.transport.routing.groups[].members` | array | да | 1–16 ID серверов по порядку |
| `sections.services.transport.routing.groups[].selected` | integer | да | Выбранный ID из списка |
| `sections.services.transport.routing.rules` | array | да | До 32 правил в порядке обработки |
| `sections.services.transport.routing.rules[].source` | string | да | Сеть источника или пусто |
| `sections.services.transport.routing.rules[].network` | string | да | Сеть назначения или пусто |
| `sections.services.transport.routing.rules[].match` | string | да | Вид сопоставления |
| `sections.services.transport.routing.rules[].domain` | string | да | Условие домена |
| `sections.services.transport.routing.rules[].target` | string | да | direct, block или ID группы |
| `sections.services.vpn` | object | да | Заданные профили WireGuard, включая остановленные |
| `sections.services.vpn.server` | object | нет | Сервер и назначенные узлы |
| `sections.services.vpn.server.account_ref` | string | да | wg-server, ключи отдельно |
| `sections.services.vpn.server.address` | string | да | Префикс туннеля |
| `sections.services.vpn.server.endpoint` | string | да | IP с портом |
| `sections.services.vpn.server.peers` | array | да | Узлы в порядке владельца |
| `sections.services.vpn.server.peers[].id` | string | да | Ссылка на локальную запись без имени и ключей |
| `sections.services.vpn.server.peers[].allowed_ip` | string | да | Разрешённый префикс |
| `sections.services.vpn.server.peers[].zone` | string | да | Зона назначения |
| `sections.services.vpn.server.peers[].target` | string | да | IP назначения |
| `sections.services.vpn.client` | object | нет | Исходящий профиль |
| `sections.services.vpn.client.account_ref` | string | да | wg-client, ключи отдельно |
| `sections.services.vpn.client.mode` | string | да | Режим выбора клиента |
| `sections.services.vpn.client.mac` | string | да | MAC клиента |
| `sections.services.vpn.client.ipv4` | string | да | Выбранный IPv4 или пусто |
| `sections.services.vpn.client.ipv6` | string | да | Выбранный IPv6 или пусто |
| `sections.services.vpn.client.tunnel4` | string | да | IPv4 в туннеле или пусто |
| `sections.services.vpn.client.tunnel6` | string | да | IPv6 в туннеле или пусто |
| `sections.services.vpn.client.endpoint` | string | да | IP с портом |
| `sections.services.vpn.client.dns` | string | да | IP сервера или пусто |
| `sections.services.vpn.client.keepalive` | integer | да | Период в секундах |
| `sections.services.vpn.client.allowed_ips` | string | да | Разрешённые маршруты |
| `sections.services.ddns` | array | да | Динамический DNS, в том числе выключенные профили |
| `sections.services.ddns[].id` | string | да | manual либо профиль панели |
| `sections.services.ddns[].enabled` | boolean | да | Для ручного профиля см. также автозапуск |
| `sections.services.ddns[].provider` | string | да | manual, dyndns2 или dual |
| `sections.services.ddns[].record` | string | да | Имя записи DNS |
| `sections.services.ddns[].type` | string | да | A или AAAA |
| `sections.services.ddns[].port_ref` | string | да | Логическая роль или external |
| `sections.services.ddns[].account_ref` | string | да | Ссылка на конечную точку и учётную запись по ID |
| `sections.services.ddns[].address_source` | string | да | interface или url-ref, адрес задаётся отдельно |
| `sections.services.ddns[].allow_private` | boolean | да | Разрешение частных адресов |
| `sections.services.ddns[].interval_seconds` | integer | да | Период 5–3600 секунд |
| `sections.services.mqtt` | array | да | Настройки панели и ручной файл независимо |
| `sections.services.mqtt[].id` | string | да | manual или panel |
| `sections.services.mqtt[].enabled` | boolean | да | Для ручного профиля см. также автозапуск |
| `sections.services.mqtt[].account_ref` | string | да | Ссылка на узел, имя клиента, топик и данные входа |
| `sections.services.mqtt[].protocol` | string | да | mqtt или mqtts |
| `sections.services.mqtt[].port` | integer | да | Порт 1–65535 |
| `sections.services.mqtt[].ca_required` | boolean | да | Требуется отдельный корневой сертификат |
| `sections.services.mqtt[].plain_lan` | boolean | да | Разрешение MQTT в локальной сети |
| `sections.services.mqtt[].interval_seconds` | integer | да | Период 5–3600 секунд |
| `sections.services.mqtt[].discovery` | boolean | да | Обнаружение Home Assistant |
| `sections.services.monitoring` | array | да | Настройки панели, файла или встроенные проверки |
| `sections.services.monitoring[].id` | string | да | manual, builtin или panel |
| `sections.services.monitoring[].interval_seconds` | integer | да | Период 1–3600 секунд |
| `sections.services.monitoring[].timeout_seconds` | integer | да | Тайм-аут 1–30 секунд |
| `sections.services.monitoring[].dns_server` | string | да | IP с портом или пусто |
| `sections.services.monitoring[].targets` | array | да | 1–16 целей в исходном порядке |
| `sections.services.monitoring[].targets[].id` | string | да | Локальный идентификатор цели |
| `sections.services.monitoring[].targets[].kind` | string | да | tcp, icmp, dns или https |
| `sections.services.monitoring[].targets[].path` | string | да | Путь трафика по схеме наблюдения |
| `sections.services.monitoring[].targets[].address` | string | да | Адрес цели, без URL |
| `sections.services.monitoring[].targets[].tls_name` | string | да | Имя для HTTPS или пусто |
| `sections.services.monitoring[].targets[].query` | string | да | Имя для DNS или пусто |
| `sections.services.failover` | object | нет | Параметры резервирования |
| `sections.services.failover.endpoint_ref` | string | да | failover, адрес проверки отдельно |
| `sections.services.failover.ca_required` | boolean | да | Требуется CA |
| `sections.services.failover.interval_seconds` | integer | да | Интервал проверки в секундах |
| `sections.services.failover.lan_ref` | string | да | Роль LAN |
| `sections.services.failover.wan_ref` | string | да | Роль WAN |
| `sections.services.failover.lan_prefix` | string | да | Префикс LAN |
| `sections.services.failover.lan_address` | string | да | Адрес LAN |
| `sections.services.failover.target_ip` | string | да | Адрес назначения |
| `sections.services.recovery` | object | нет | Проверка доступности группы |
| `sections.services.recovery.endpoint_ref` | string | да | recovery, адрес проверки отдельно |
| `sections.services.recovery.ca_required` | boolean | да | Требуется CA |
| `sections.services.recovery.interval_seconds` | integer | да | Интервал проверки в секундах |
| `sections.services.recovery.group_ref` | string | да | Ссылка на группу или external |
| `sections.services.recovery.expected_status` | integer | да | Ожидаемый код HTTP |
| `sections.services.wifi` | object | нет | Сохранённые в работе параметры точки |
| `sections.services.wifi.identity_ref` | string | да | wifi, повторный ввод SSID и пароля |
| `sections.services.wifi.channel` | integer | да | Канал 1–233 |
| `sections.services.wifi.security` | string | да | wpa2 или wpa3 |
| `sections.services.wifi.wired` | boolean | да | Проводное подключение |
| `sections.services.sqm_preset` | object | нет | Сохранённая очередь без автоматического запуска |
| `sections.services.sqm_preset.clients` | array | нет | ограничения клиентов |
| `sections.services.sqm_preset.clients[].mac` | string | да | MAC клиента |
| `sections.services.sqm_preset.clients[].up_kbit` | integer | да | исходящий предел в кбит/с |
| `sections.services.sqm_preset.clients[].down_kbit` | integer | да | входящий предел в кбит/с |
| `sections.services.sqm_preset.clients[].priority` | string | да | приоритет |
| `sections.services.sqm_preset.mode` | string | да | cake или fq_codel |
| `sections.services.sqm_preset.up_kbit` | integer | да | 256–2500000 кбит/с |
| `sections.services.sqm_preset.down_kbit` | integer | да | 256–2500000 кбит/с |
| `sections.services.sqm_preset.overhead` | integer | да | 0–128 байт |
| `sections.services.sqm` | object | нет | Сохранённая в работе очередь |
| `sections.services.sqm.clients` | array | нет | ограничения клиентов |
| `sections.services.sqm.clients[].mac` | string | да | MAC клиента |
| `sections.services.sqm.clients[].up_kbit` | integer | да | исходящий предел в кбит/с |
| `sections.services.sqm.clients[].down_kbit` | integer | да | входящий предел в кбит/с |
| `sections.services.sqm.clients[].priority` | string | да | приоритет |
| `sections.services.sqm.mode` | string | да | cake или fq_codel |
| `sections.services.sqm.up_kbit` | integer | да | 256–2500000 кбит/с |
| `sections.services.sqm.down_kbit` | integer | да | 256–2500000 кбит/с |
| `sections.services.sqm.overhead` | integer | да | 0–128 байт |
| `sections.network` | object | нет | настройки сети, требуют профили WAN и LAN |
| `sections.network.line` | object | нет | явные параметры канального уровня WAN |
| `sections.network.line.vlan_id` | integer | да | 0 без VLAN, иначе 1–4094 |
| `sections.network.line.priority` | integer | да | 0–7, без VLAN только 0 |
| `sections.network.line.mtu` | integer | да | байт, 0 либо 1280–1500 |
| `sections.network.line.mac` | string | да | явная подмена MAC, пусто для исходного |
| `sections.network.dhcp_provider` | object | нет | заданный профиль DHCP, в том числе сохранённый для другого режима |
| `sections.network.dhcp_provider.client_id` | string | нет | mac, duid или duid-only |
| `sections.network.dhcp_provider.hostname` | string | нет | имя DHCP до 63 байт |
| `sections.network.dhcp_provider.route_metric` | integer | нет | 0–4294967295, 0 сохраняет исходную метрику |
| `sections.network.dhcp_provider.dns_mode` | string | нет | auto или manual |
| `sections.network.dhcp_provider.dns` | array | нет | 1–3 IPv4 при manual, в порядке приоритета |
| `sections.network.pppoe` | object | нет | ограничения PPPoE, без учётных данных |
| `sections.network.pppoe.mtu` | integer | да | байт, 0 либо 1280–1492 |
| `sections.network.pppoe.mru` | integer | да | байт, 0 либо 1280–1492 |
| `sections.network.bridge` | object | нет | LAN с логическими участниками |
| `sections.network.bridge.members` | array | да | lan и до семи lan-1…lan-7 |
| `sections.network.bridge.stp` | boolean | да | протокол связующего дерева |
| `sections.network.bridge.vlan` | object | нет | профиль VLAN |
| `sections.network.bridge.vlan.segments` | array | да | 1–8 сегментов |
| `sections.network.bridge.vlan.segments[].vid` | integer | да | 2–4094 |
| `sections.network.bridge.vlan.segments[].role` | string | да | guest или iot |
| `sections.network.bridge.vlan.segments[].address` | string | да | IPv4 с префиксом 1–30 |
| `sections.network.bridge.vlan.segments[].pool_start` | string | да | первый IPv4 DHCP |
| `sections.network.bridge.vlan.segments[].pool_end` | string | да | последний IPv4 DHCP |
| `sections.network.bridge.vlan.ports` | array | да | один профиль на каждый порт моста |
| `sections.network.bridge.vlan.ports[].name` | string | да | ссылка на участника моста |
| `sections.network.bridge.vlan.ports[].pvid` | integer | да | 0, 1 либо VID сегмента |
| `sections.network.bridge.vlan.ports[].tagged` | array | да | список VID с тегами |
| `sections.network.reservations` | object | да | до 128 постоянных назначений DHCP, по id |
| `sections.network.reservations.mode` | string | да | merge либо replace |
| `sections.network.reservations.destructive` | boolean | нет | true требуется именно при replace или непустом delete |
| `sections.network.reservations.items` | array | да | массив объектов, лимит раздела |
| `sections.network.reservations.items[].id` | string | да | устойчивый ID |
| `sections.network.reservations.items[].mac` | string | да | канонический уникальный MAC |
| `sections.network.reservations.items[].address` | string | да | уникальный IPv4 в LAN |
| `sections.network.reservations.delete` | array | нет | множество id, только merge, лимит раздела |
| `sections.network.dns` | object | да | настройки локального DNS |
| `sections.network.dns.primary` | string | да | IPv4 или IPv6, пусто для системного выбора |
| `sections.network.dns.backup` | string | да | второй IP или пустая строка |
| `sections.network.dns.router_only` | boolean | да | запретить прямой DNS из LAN |
| `sections.network.dns.records` | array | да | до 24 локальных записей |
| `sections.network.dns.records[].name` | string | да | доменное имя до 253 байт |
| `sections.network.dns.records[].address` | string | да | IP узла |
| `sections.network.dns.resolver` | object | нет | политика разрешения имён |
| `sections.network.dns.resolver.filter` | object | нет | фильтр доменов |
| `sections.network.dns.resolver.filter.allow` | array | да | до 4096 исключений |
| `sections.network.dns.resolver.filter.block` | array | да | 1–4096 доменов |
| `sections.network.dns.resolver.filter.scopes` | array | да | до 32 префиксов клиентов |
| `sections.network.dns.resolver.dnssec` | boolean | нет | проверять DNSSEC |
| `sections.network.dns.resolver.rules` | array | нет | до 16 суффиксов |
| `sections.network.dns.resolver.rules[].suffix` | string | да | доменный суффикс |
| `sections.network.dns.resolver.rules[].server` | string | да | числовой IP сервера |
| `sections.network.dns.resolver.rules[].segment` | string | нет | префикс клиента |
| `sections.network.dns.resolver.rules[].hostname` | string | нет | имя сервера TLS |
| `sections.network.dns.resolver.hostname` | string | нет | имя сервера TLS |
| `sections.network.dns.resolver.transport` | string | да | udp, tcp, dot или doh |
| `sections.network.dns.resolver.fallback` | string | да | closed, secondary или plaintext |
| `sections.network.edge` | object | да | пересылка, NAT и режим зон |
| `sections.network.edge.igd` | object | нет | разрешения клиентов изолированной LAN, без включения и пробросов |
| `sections.network.edge.igd.client_a` | boolean | да | разрешать заявки клиента A в изолированной LAN |
| `sections.network.edge.igd.client_b` | boolean | да | разрешать заявки клиента B в изолированной LAN |
| `sections.network.edge.enabled` | boolean | да | маршрутизация и исходящий NAT IPv4 |
| `sections.network.edge.zoned` | boolean | да | включить политику зон LAN, WAN, управления и VLAN |
| `sections.network.edge.devices` | array | да | до 32 правил устройств |
| `sections.network.edge.devices[].zone` | string | да | внутренняя зона |
| `sections.network.edge.devices[].mac` | string | да | MAC клиента |
| `sections.network.edge.devices[].action` | string | да | block или allow |
| `sections.network.edge.devices[].schedule` | object | нет | еженедельное расписание |
| `sections.network.edge.devices[].schedule.timezone` | string | да | часовой пояс IANA до 64 байт |
| `sections.network.edge.devices[].schedule.days` | array | да | 1–7 дней ISO |
| `sections.network.edge.devices[].schedule.start` | string | да | начало ЧЧ:ММ |
| `sections.network.edge.devices[].schedule.end` | string | да | конец ЧЧ:ММ |
| `sections.network.edge.devices[].schedule.clock_failure` | string | да | block или allow при сбое часов |
| `sections.network.edge.forwards` | array | да | до 32 перенаправлений в порядке владельца |
| `sections.network.edge.forwards[].name` | string | нет | имя правила |
| `sections.network.edge.forwards[].enabled` | boolean | нет | без значения включено в старом формате |
| `sections.network.edge.forwards[].wan_end` | integer | нет | последний внешний порт, до 65535 |
| `sections.network.edge.forwards[].sources` | array | нет | ограничение по IPv4 источника |
| `sections.network.edge.forwards[].hairpin` | boolean | нет | разрешить доступ изнутри по внешнему адресу |
| `sections.network.edge.forwards[].protocol` | string | да | протокол транспорта |
| `sections.network.edge.forwards[].wan_port` | integer | да | первый внешний порт 1–65535 |
| `sections.network.edge.forwards[].lan_address` | string | да | IPv4 получателя LAN |
| `sections.network.edge.forwards[].lan_port` | integer | да | первый внутренний порт 1–65535 |
| `sections.network.edge.allow` | array | да | до 32 разрешённых источников IPv4 |
| `sections.network.edge.block` | array | да | до 32 запрещённых источников IPv4 |
| `sections.network.routing` | object | да | IPv4, IPv6 и резервный путь |
| `sections.network.routing.backup_wan` | object | нет | альтернативный статический выход |
| `sections.network.routing.backup_wan.port_ref` | string | да | backup, требует сопоставления свободного порта |
| `sections.network.routing.backup_wan.address` | string | да | IPv4 с префиксом 8–30 |
| `sections.network.routing.backup_wan.gateway` | string | да | другой адрес той же подсети IPv4 |
| `sections.network.routing.paths` | array | да | до 8 политик по приоритету |
| `sections.network.routing.paths[].priority` | integer | да | 1–9999, уникальный |
| `sections.network.routing.paths[].segment` | string | да | внутренняя зона |
| `sections.network.routing.paths[].mac` | string | нет | MAC источника вместо IP |
| `sections.network.routing.paths[].ip` | string | нет | IP источника вместо MAC |
| `sections.network.routing.paths[].destination` | string | да | префикс назначения |
| `sections.network.routing.paths[].protocol` | string | да | any, tcp, udp или icmp |
| `sections.network.routing.paths[].path` | string | да | direct или alternate |
| `sections.network.routing.paths[].gateway` | string | нет | шлюз alternate |
| `sections.network.routing.paths[].fallback` | string | нет | direct или block для alternate |
| `sections.network.routing.ipv6_ula` | boolean | да | локальный адрес при автоматическом IPv6 |
| `sections.network.routing.ipv6_auto` | boolean | да | автоматическое делегирование префикса |
| `sections.network.routing.routes` | array | да | до 24 статических маршрутов |
| `sections.network.routing.routes[].metric` | integer | нет | 0–65535 без зарезервированных значений |
| `sections.network.routing.routes[].interface` | string | нет | wan, ethernet, wan-vlan или pppoe |
| `sections.network.routing.routes[].comment` | string | нет | до 96 байт |
| `sections.network.routing.routes[].destination` | string | да | префикс назначения |
| `sections.network.routing.routes[].gateway` | string | да | шлюз того же семейства |
| `sections.network.routing.ipv6` | object | нет | статический IPv6 вместо автоматического |
| `sections.network.routing.ipv6.wan_address` | string | да | глобальный IPv6 с длиной префикса |
| `sections.network.routing.ipv6.wan_gateway` | string | да | шлюз IPv6 |
| `sections.network.routing.ipv6.lan_prefix` | string | да | отдельная подсеть IPv6 /64 |
| `sections.wan` | object | нет | профиль внешней роли |
| `sections.wan.port_ref` | string | да | wan, логическая роль |
| `sections.wan.mode` | string | да | dhcp, static или pppoe |
| `sections.wan.static` | object | нет | только для static, обязательно |
| `sections.wan.static.address` | string | да | IPv4 с префиксом 1–30 |
| `sections.wan.static.gateway` | string | да | другой узел той же подсети IPv4 |
| `sections.wan.static.dns` | array | да | 1–4 различных IPv4 в порядке приоритета |
| `sections.wan.credentials_ref` | string | нет | только для pppoe, обязательно pppoe-credentials |
| `sections.lan` | object | нет | профиль внутренней роли |
| `sections.lan.port_ref` | string | да | lan, логическая роль |
| `sections.lan.uplink_ref` | string | да | wan, логическая роль |
| `sections.lan.address` | string | да | IPv4 с префиксом 1–30 |
| `sections.lan.pool_start` | string | да | первый адрес DHCP в подсети IPv4 |
| `sections.lan.pool_end` | string | да | последний адрес DHCP включительно, без адреса маршрутизатора |
| `sections.lan.dhcp` | object | нет | явные параметры сервера |
| `sections.lan.dhcp.enabled` | boolean | да | false выключает, параметры остаются |
| `sections.lan.dhcp.lease_seconds` | integer | да | 120–604800 секунд |
| `sections.lan.dhcp.gateway` | string | нет | шлюз IPv4 вне пула, пустая строка означает адрес LAN |
| `sections.lan.dhcp.dns` | array | нет | 0–3 различных IPv4, в порядке приоритета |
| `sections.lan.dhcp.domain` | string | нет | 0–253 байта, метки DNS, пустая строка выключает объявление домена |
| `sections.lan.dhcp.ntp` | array | нет | 0–3 различных IPv4, в порядке приоритета |
| `sections.proxy` | object | нет | ссылка на существующую подписку |
| `sections.proxy.subscription_ref` | string | да | только proxy-subscription, не адрес и не ключ |
| `sections.devices` | object | нет | множество по id, до 2048 профилей |
| `sections.devices.mode` | string | да | merge либо replace |
| `sections.devices.destructive` | boolean | нет | true требуется именно при replace или непустом delete |
| `sections.devices.items` | array | да | массив объектов, лимит раздела |
| `sections.devices.items[].id` | string | да | устойчивый ID |
| `sections.devices.items[].zone` | string | да | 1–15 латинских букв, цифр, точек, дефисов и подчёркиваний |
| `sections.devices.items[].mac` | string | да | канонический MAC клиента |
| `sections.devices.items[].name` | string | да | 0–64 символа, без управляющих |
| `sections.devices.items[].comment` | string | да | 0–512 символов, без управляющих |
| `sections.devices.items[].offline_after_minutes` | integer | да | 0–10080 минут, 0 выключает оценку |
| `sections.devices.delete` | array | нет | множество id, только merge, лимит раздела |
| `sections.rules` | object | нет | до 32 правил, порядок значим |
| `sections.rules.mode` | string | да | merge либо replace |
| `sections.rules.destructive` | boolean | нет | true требуется именно при replace или непустом delete |
| `sections.rules.items` | array | да | массив объектов, лимит раздела |
| `sections.rules.items[].id` | string | да | устойчивый ID |
| `sections.rules.items[].source_zone` | string | да | lan или vlan-2…vlan-4094 |
| `sections.rules.items[].destination_zone` | string | да | wan или другая внутренняя зона, IPv6 только lan → wan |
| `sections.rules.items[].family` | string | да | ipv4 или ipv6 |
| `sections.rules.items[].source_cidr` | string | нет | префикс выбранного семейства |
| `sections.rules.items[].destination_cidr` | string | нет | префикс выбранного семейства |
| `sections.rules.items[].source_mac` | string | нет | MAC клиента |
| `sections.rules.items[].protocol` | string | да | tcp, udp, icmp либо any |
| `sections.rules.items[].first_port` | integer | да | 1–65535 для tcp и udp, иначе 0 |
| `sections.rules.items[].last_port` | integer | да | не меньше first_port, иначе 0 для icmp и any |
| `sections.rules.items[].action` | string | да | allow либо drop |
| `sections.rules.items[].enabled` | boolean | да | false сохраняет выключенное правило |
| `sections.rules.items[].comment` | string | нет | 0–160 байт без управляющих символов |
| `sections.rules.delete` | array | нет | множество id, только merge, лимит раздела |
