# Поля b5.configuration · схема 1

Сформировано командой `router-api config-document reference`. [Правила и примеры](portable.md).

| Поле | Тип | Обязательно при наличии родителя | Назначение, единицы и пределы |
|---|---|---|---|
| `format` | string | да | b5.configuration |
| `schema` | integer | да | 1, версия контракта |
| `sections` | object | да | только настройки, без состояния и ревизии |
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
