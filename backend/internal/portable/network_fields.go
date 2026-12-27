package portable

import (
	"reflect"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/resolver"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/sqm"
)

// These owner types contain only settings. Each wire field is pinned by
// name; the reference test requires an explicit decision on owner changes.
var ownerSpecs = map[reflect.Type]map[string]string{
	reflect.TypeFor[sqm.Profile](): {"mode": "cake или fq_codel", "clients": "ограничения клиентов", "up_kbit": "256–2500000 кбит/с", "down_kbit": "256–2500000 кбит/с", "overhead": "0–128 байт"},
	reflect.TypeFor[sqm.Client]():  {"mac": "MAC клиента", "priority": "приоритет", "up_kbit": "исходящий предел в кбит/с", "down_kbit": "входящий предел в кбит/с"},
	reflect.TypeFor[network.WANProviderConfig](): {
		"client_id": "mac, duid или duid-only", "hostname": "имя DHCP до 63 байт", "route_metric": "0–4294967295, 0 сохраняет исходную метрику", "dns_mode": "auto или manual", "dns": "1–3 IPv4 при manual, в порядке приоритета",
	},
	reflect.TypeFor[network.LANBridge]():          {"members": "lan и до семи lan-1…lan-7", "stp": "протокол связующего дерева", "vlan": "профиль VLAN"},
	reflect.TypeFor[network.LANVLANPlan]():        {"segments": "1–8 сегментов", "ports": "один профиль на каждый порт моста"},
	reflect.TypeFor[network.LANVLANSegment]():     {"vid": "2–4094", "role": "guest или iot", "address": "IPv4 с префиксом 1–30", "pool_start": "первый IPv4 DHCP", "pool_end": "последний IPv4 DHCP"},
	reflect.TypeFor[network.LANVLANPort]():        {"name": "ссылка на участника моста", "pvid": "0, 1 либо VID сегмента", "tagged": "список VID с тегами"},
	reflect.TypeFor[network.DNSRecord]():          {"name": "доменное имя до 253 байт", "address": "IP узла"},
	reflect.TypeFor[resolver.Profile]():           {"transport": "udp, tcp, dot или doh", "hostname": "имя сервера TLS", "fallback": "closed, secondary или plaintext", "dnssec": "проверять DNSSEC", "rules": "до 16 суффиксов", "filter": "фильтр доменов"},
	reflect.TypeFor[resolver.Rule]():              {"suffix": "доменный суффикс", "server": "числовой IP сервера", "segment": "префикс клиента", "hostname": "имя сервера TLS"},
	reflect.TypeFor[resolver.Filter]():            {"allow": "до 4096 исключений", "block": "1–4096 доменов", "scopes": "до 32 префиксов клиентов"},
	reflect.TypeFor[network.DeviceInternetRule](): {"zone": "внутренняя зона", "mac": "MAC клиента", "action": "block или allow", "schedule": "еженедельное расписание"},
	reflect.TypeFor[network.InternetSchedule]():   {"timezone": "часовой пояс IANA до 64 байт", "days": "1–7 дней ISO", "start": "начало ЧЧ:ММ", "end": "конец ЧЧ:ММ", "clock_failure": "block или allow при сбое часов"},
	reflect.TypeFor[network.PortForward]():        {"name": "имя правила", "enabled": "без значения включено в старом формате", "wan_end": "последний внешний порт, до 65535", "sources": "ограничение по IPv4 источника", "hairpin": "разрешить доступ изнутри по внешнему адресу", "protocol": "протокол транспорта", "wan_port": "первый внешний порт 1–65535", "lan_address": "IPv4 получателя LAN", "lan_port": "первый внутренний порт 1–65535"},
	reflect.TypeFor[network.StaticRoute]():        {"metric": "0–65535 без зарезервированных значений", "interface": "wan, ethernet, wan-vlan или pppoe", "comment": "до 96 байт", "destination": "префикс назначения", "gateway": "шлюз того же семейства"},
	reflect.TypeFor[network.PathPolicy]():         {"priority": "1–9999, уникальный", "segment": "внутренняя зона", "mac": "MAC источника вместо IP", "ip": "IP источника вместо MAC", "destination": "префикс назначения", "protocol": "any, tcp, udp или icmp", "path": "direct или alternate", "gateway": "шлюз alternate", "fallback": "direct или block для alternate"},
}
