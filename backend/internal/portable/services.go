package portable

import "github.com/ASSever/debian-router-b5-2840/backend/internal/sqm"

// Service adapters are an allowlist. Keep keys, hidden object names, URLs,
// revisions, observations and raw owner files out of the editable shape.
type Services struct {
	System       SystemSettings   `json:"system" spec:"Имя устройства и часы"`
	Panel        PanelPolicy      `json:"panel" spec:"Ограничения сеансов и источники TLS"`
	Schedule     BackupPolicy     `json:"schedule" spec:"Расписание защищённых копий"`
	Units        []UnitPolicy     `json:"units" spec:"Политика запуска по ID службы"`
	Dependencies []Dependency     `json:"dependencies" spec:"Обращение с закрытыми зависимостями по ID"`
	Zapret       ZapretPolicy     `json:"zapret" spec:"Сохранённый профиль или встроенный"`
	Transport    Transport        `json:"transport" spec:"Источники и политика прокси"`
	VPN          Tunnels          `json:"vpn" spec:"Заданные профили WireGuard, включая остановленные"`
	DDNS         []DDNSProfile    `json:"ddns" spec:"Динамический DNS, в том числе выключенные профили"`
	MQTT         []MQTTProfile    `json:"mqtt" spec:"Настройки панели и ручной файл независимо"`
	Monitoring   []MonitorProfile `json:"monitoring" spec:"Настройки панели, файла или встроенные проверки"`
	Failover     *FailoverProbe   `json:"failover,omitempty" spec:"Параметры резервирования"`
	Recovery     *RecoveryProbe   `json:"recovery,omitempty" spec:"Проверка доступности группы"`
	WiFi         *AccessPoint     `json:"wifi,omitempty" spec:"Сохранённые в работе параметры точки"`
	SQMPreset    *sqm.Profile     `json:"sqm_preset,omitempty" spec:"Сохранённая очередь без автоматического запуска"`
	SQM          *sqm.Profile     `json:"sqm,omitempty" spec:"Сохранённая в работе очередь"`
}

type SystemSettings struct {
	Hostname string `json:"hostname" spec:"Имя узла, 1–64 байта"`
	Timezone string `json:"timezone" spec:"Идентификатор часового пояса"`
	NTP      bool   `json:"ntp" spec:"Автоматическая синхронизация"`
}

type PanelPolicy struct {
	Idle     int    `json:"idle_minutes" spec:"Простой от 1 минуты до общего предела"`
	Absolute int    `json:"absolute_minutes" spec:"Общий предел от 1 до 720 минут"`
	TLS      string `json:"tls" spec:"absent либо local, installed, external с суффиксом -reissue"`
	LAN      string `json:"tls_lan" spec:"То же для LAN"`
}

type BackupPolicy struct {
	Enabled   bool   `json:"enabled" spec:"Активность планировщика"`
	Recipient string `json:"recipient_ref" spec:"Пусто или backup-recipient, подтвердить отдельно"`
	Hours     int    `json:"hours" spec:"Период 1–720 часов"`
	Keep      int    `json:"keep" spec:"Количество 1–64"`
	MiB       int    `json:"mib" spec:"Лимит 1–4096 МиБ"`
}

type UnitPolicy struct {
	ID   string `json:"id" spec:"ID из реестра служб"`
	Mode string `json:"mode" spec:"Автозапуск systemd или missing"`
}

type Dependency struct {
	ID     string `json:"id" spec:"Класс, без имени секрета"`
	Policy string `json:"policy" spec:"never, local-only, reissue, reenter, separate или confirm-recipient"`
}

type ZapretPolicy struct {
	Profile string   `json:"profile" spec:"builtin, alt11 или alt11-tcp"`
	Exclude []string `json:"exclude" spec:"Исключения доменов по строкам"`
}

type AccessPoint struct {
	Identity string `json:"identity_ref" spec:"wifi, повторный ввод SSID и пароля"`
	Channel  int    `json:"channel" spec:"Канал 1–233"`
	Security string `json:"security" spec:"wpa2 или wpa3"`
	Wired    bool   `json:"wired" spec:"Проводное подключение"`
}

type DDNSProfile struct {
	ID           string `json:"id" spec:"manual либо профиль панели"`
	Enabled      bool   `json:"enabled" spec:"Для ручного профиля см. также автозапуск"`
	Provider     string `json:"provider" spec:"manual, dyndns2 или dual"`
	Record       string `json:"record" spec:"Имя записи DNS"`
	Type         string `json:"type" spec:"A или AAAA"`
	Port         string `json:"port_ref" spec:"Логическая роль или external"`
	Account      string `json:"account_ref" spec:"Ссылка на конечную точку и учётную запись по ID"`
	Address      string `json:"address_source" spec:"interface или url-ref, адрес задаётся отдельно"`
	AllowPrivate bool   `json:"allow_private" spec:"Разрешение частных адресов"`
	Interval     int    `json:"interval_seconds" spec:"Период 5–3600 секунд"`
}

type MQTTProfile struct {
	ID        string `json:"id" spec:"manual или panel"`
	Enabled   bool   `json:"enabled" spec:"Для ручного профиля см. также автозапуск"`
	Account   string `json:"account_ref" spec:"Ссылка на узел, имя клиента, топик и данные входа"`
	Protocol  string `json:"protocol" spec:"mqtt или mqtts"`
	Port      uint16 `json:"port" spec:"Порт 1–65535"`
	CA        bool   `json:"ca_required" spec:"Требуется отдельный корневой сертификат"`
	Plain     bool   `json:"plain_lan" spec:"Разрешение MQTT в локальной сети"`
	Interval  int    `json:"interval_seconds" spec:"Период 5–3600 секунд"`
	Discovery bool   `json:"discovery" spec:"Обнаружение Home Assistant"`
}

type MonitorProfile struct {
	ID       string          `json:"id" spec:"manual, builtin или panel"`
	Interval int             `json:"interval_seconds" spec:"Период 1–3600 секунд"`
	Timeout  int             `json:"timeout_seconds" spec:"Тайм-аут 1–30 секунд"`
	DNS      string          `json:"dns_server" spec:"IP с портом или пусто"`
	Targets  []MonitorTarget `json:"targets" spec:"1–16 целей в исходном порядке"`
}

type MonitorTarget struct {
	ID      string `json:"id" spec:"Локальный идентификатор цели"`
	Kind    string `json:"kind" spec:"tcp, icmp, dns или https"`
	Path    string `json:"path" spec:"Путь трафика по схеме наблюдения"`
	Address string `json:"address" spec:"Адрес цели, без URL"`
	TLS     string `json:"tls_name" spec:"Имя для HTTPS или пусто"`
	Query   string `json:"query" spec:"Имя для DNS или пусто"`
}

type FailoverProbe struct {
	Endpoint string `json:"endpoint_ref" spec:"failover, адрес проверки отдельно"`
	CA       bool   `json:"ca_required" spec:"Требуется CA"`
	Interval int    `json:"interval_seconds" spec:"Интервал проверки в секундах"`
	LAN      string `json:"lan_ref" spec:"Роль LAN"`
	WAN      string `json:"wan_ref" spec:"Роль WAN"`
	Prefix   string `json:"lan_prefix" spec:"Префикс LAN"`
	Address  string `json:"lan_address" spec:"Адрес LAN"`
	Target   string `json:"target_ip" spec:"Адрес назначения"`
}

type RecoveryProbe struct {
	Endpoint string `json:"endpoint_ref" spec:"recovery, адрес проверки отдельно"`
	CA       bool   `json:"ca_required" spec:"Требуется CA"`
	Interval int    `json:"interval_seconds" spec:"Интервал проверки в секундах"`
	Group    string `json:"group_ref" spec:"Ссылка на группу или external"`
	Status   int    `json:"expected_status" spec:"Ожидаемый код HTTP"`
}

type Transport struct {
	Base    string            `json:"base" spec:"absent, direct или external"`
	Active  string            `json:"active" spec:"absent, direct, external или derived"`
	Sources []Feed            `json:"sources" spec:"Источники по порядку владельца"`
	Servers []TransportServer `json:"servers" spec:"До 4096 ссылок по ID"`
	Routing *ProxyPolicy      `json:"routing,omitempty" spec:"Действующая политика"`
}

type Feed struct {
	ID       string `json:"id" spec:"Локальная ссылка на источник"`
	Managed  bool   `json:"managed" spec:"Управляемое обновление"`
	Internal bool   `json:"internal" spec:"Внутренний источник"`
	Interval int    `json:"interval_minutes" spec:"Период обновления в минутах, 0 без расписания"`
}

type TransportServer struct {
	ID       int    `json:"id" spec:"ID каталога 1–9007199254740991, адрес и параметры передаются отдельно"`
	Protocol string `json:"protocol" spec:"vless или hysteria2"`
	Port     uint16 `json:"port" spec:"Порт 1–65535"`
}

type ProxyPolicy struct {
	Default string       `json:"default" spec:"direct, block или ID группы"`
	Groups  []ProxyGroup `json:"groups" spec:"До 8 групп"`
	Rules   []ProxyRule  `json:"rules" spec:"До 32 правил в порядке обработки"`
}

type ProxyGroup struct {
	ID       string `json:"id" spec:"Ссылка внутри документа"`
	Members  []int  `json:"members" spec:"1–16 ID серверов по порядку"`
	Selected int    `json:"selected" spec:"Выбранный ID из списка"`
}

type ProxyRule struct {
	Source  string `json:"source" spec:"Сеть источника или пусто"`
	Network string `json:"network" spec:"Сеть назначения или пусто"`
	Match   string `json:"match" spec:"Вид сопоставления"`
	Domain  string `json:"domain" spec:"Условие домена"`
	Target  string `json:"target" spec:"direct, block или ID группы"`
}

type Tunnels struct {
	Server *VPNServer `json:"server,omitempty" spec:"Сервер и назначенные узлы"`
	Client *VPNClient `json:"client,omitempty" spec:"Исходящий профиль"`
}

type VPNServer struct {
	Account  string    `json:"account_ref" spec:"wg-server, ключи отдельно"`
	Address  string    `json:"address" spec:"Префикс туннеля"`
	Endpoint string    `json:"endpoint" spec:"IP с портом"`
	Peers    []VPNPeer `json:"peers" spec:"Узлы в порядке владельца"`
}

type VPNPeer struct {
	ID      string `json:"id" spec:"Ссылка на локальную запись без имени и ключей"`
	Allowed string `json:"allowed_ip" spec:"Разрешённый префикс"`
	Zone    string `json:"zone" spec:"Зона назначения"`
	Target  string `json:"target" spec:"IP назначения"`
}

type VPNClient struct {
	Account   string `json:"account_ref" spec:"wg-client, ключи отдельно"`
	Mode      string `json:"mode" spec:"Режим выбора клиента"`
	MAC       string `json:"mac" spec:"MAC клиента"`
	IPv4      string `json:"ipv4" spec:"Выбранный IPv4 или пусто"`
	IPv6      string `json:"ipv6" spec:"Выбранный IPv6 или пусто"`
	Tunnel4   string `json:"tunnel4" spec:"IPv4 в туннеле или пусто"`
	Tunnel6   string `json:"tunnel6" spec:"IPv6 в туннеле или пусто"`
	Endpoint  string `json:"endpoint" spec:"IP с портом"`
	DNS       string `json:"dns" spec:"IP сервера или пусто"`
	Keepalive int    `json:"keepalive" spec:"Период в секундах"`
	Allowed   string `json:"allowed_ips" spec:"Разрешённые маршруты"`
}
