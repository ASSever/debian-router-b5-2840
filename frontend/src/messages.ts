// English source messages and their Russian equivalents. API values stay in their wire format.
export const russian: Readonly<Record<string, string>> = {
  "Subscription sources": "Источники подписок",
  Servers: "Серверы",
  Rejected: "Отклонено",
  "Servers and HTTPS checks": "Серверы и проверки HTTPS",
  "Filter by source or line": "Поиск по источнику или строке",
  "All protocols": "Все протоколы",
  "Selected for testing": "Выбрано для проверки",
  "Completed checks": "Завершено проверок",
  "No matching servers.": "Подходящих серверов нет.",
  "Reload sources": "Перечитать источники",
  "HTTPS checks test a server. They do not select a route or prove which path a client uses.":
    "Проверка HTTPS показывает доступность сервера. Маршрут клиента проверяется отдельно и не меняется при тестировании.",
  "Close the profile editor before changing sources.":
    "Закройте редактор профиля перед изменением источников.",
  "Result unknown. Reload sources before another change.":
    "Результат неизвестен. Перечитайте источники перед следующим изменением.",
  "Clear form": "Очистить форму",
  "No servers imported.": "Нет добавленных серверов.",
  "Saved profile": "Сохранённый профиль",
  "Only clients using this explicit proxy follow these rules. Verify their exit separately.":
    "Правила действуют для клиентов, подключённых к этому прокси. Фактический выход проверьте отдельно.",
  "Review proxy profile": "Проверить профиль прокси",
  "HTTPS passed": "HTTPS доступен",
  "HTTPS failed": "Ошибка HTTPS",
  "The entire profile will be replaced. Existing proxy connections may drop.":
    "Профиль будет заменён целиком. Действующие соединения через прокси могут прерваться.",
  "Back to editing": "Вернуться к редактированию",
  "Result unknown. Close and reopen the profile to verify the saved path.":
    "Результат неизвестен. Закройте и заново откройте профиль для сверки сохранённого маршрута.",
  "Routing sections": "Разделы маршрутизации",
  "Table and lookup": "Таблица и поиск",
  "IPv6 status": "Состояние IPv6",
  "WAN paths": "Каналы WAN",
  "Static routes": "Статические маршруты",
  "Spare port": "Резервный порт",
  "Policy rules": "Правила выбора пути",
  "IPv6 settings": "Настройки IPv6",
  "Kernel entries": "Маршруты ядра",
  Automatic: "Автоматически",
  Static: "Вручную",
  "Apply the entire profile temporarily. Confirm or restore it in Firewall and NAT.":
    "Весь профиль применяется временно. Подтвердите его или верните прежний в разделе «Межсетевой экран и NAT».",
  "Routing revisions": "Ревизии маршрутизации",
  "Discard draft and reload routing": "Сбросить черновик и загрузить маршруты",
  "Refresh routing data and verify any configured static IPv6 or backup path before confirming.":
    "Обновите данные маршрутизации. Перед подтверждением проверьте настроенный статический IPv6 или резервный канал.",
  "Displayed routes · {shown} of {total}":
    "Показано маршрутов · {shown} из {total}",
  "Kernel selection without a policy mark. This query sends no test traffic.":
    "Ядро выбирает путь без метки политики. Запрос не отправляет пробный трафик.",
  "Backup WAN requires IPv6 routing, static routes and path rules to be off.":
    "Для резерва WAN выключите маршрутизацию IPv6, удалите статические маршруты и правила выбора пути.",
  "The selected spare port is no longer available. Review its identity.":
    "Выбранный порт больше недоступен. Проверьте его идентификатор.",
  "Route {number} uses a reserved metric.":
    "В маршруте №{number} указана зарезервированная метрика.",
  "Route {number} exceeds 96 UTF-8 bytes in the comment.":
    "Комментарий маршрута №{number} превышает 96 байт в UTF-8.",
  "Route {number} needs a next hop of the same address family.":
    "В маршруте №{number} укажите шлюз того же семейства адресов.",
  "Route {number} requires a static IPv6 profile.":
    "Маршруту №{number} нужен статический профиль IPv6.",
  "Choose a different priority for each policy.":
    "Задайте уникальный приоритет для каждого правила.",
  "To change the port or address, disable failover and confirm the restored port first.":
    "Для смены порта или адреса сначала отключите резерв и подтвердите возврат порта.",
  "Rule workflow": "Этапы работы с правилами",
  Read: "Чтение",
  Copy: "Копия",
  Forecast: "Прогноз",
  Apply: "Применить",
  "Impact of this copy": "Кого затронет эта копия",
  Groups: "Группы",
  Rules: "Правила",
  "Direct profiles": "Прямые профили",
  "Review valid for {count} s": "До истечения прогноза · {count} с",
  "Replace session settings": "Замена настроек сеанса",
  "Affected sources": "Затронутые источники",
  "Available servers": "Доступные серверы",
  Rule: "Правило",
  "Allow {allow} · Block {block}": "Разрешено {allow} · Заблокировано {block}",
  "Forward {number} exceeds LAN port 65535.":
    "Диапазон проброса №{number} выходит за пределы порта LAN 65535.",
  "Forward {number} exceeds the limit of 128 port and protocol pairs.":
    "Проброс №{number} превышает общий лимит в 128 пар порта и протокола.",
  "{port} is reserved by forwards {earlier} and {number}.":
    "Порт {port} занят пробросами №{earlier} и №{number}.",
  "Rules changed. Compare revisions before discarding this draft.":
    "Правила изменились. Сравните ревизии перед сбросом черновика.",
  "Server revision": "Ревизия на сервере",
  "Draft revision": "Исходная ревизия черновика",
  "Discard draft and reload rules": "Сбросить черновик и загрузить правила",
  "Back to selected rule": "Вернуться к выбранной строке",
  "Use client address {address}": "Подставить адрес клиента {address}",
  "This target does not match the selected client.":
    "Адрес назначения не совпадает с адресом выбранного клиента.",
  "Zone set detected in nftables": "Набор зон найден в nftables",
  "The zone set alone cannot verify all rules. Test permitted and blocked traffic with new connections.":
    "Наличие набора зон не гарантирует работу всех правил. Проверьте разрешённый и запрещённый трафик на новых соединениях.",
  "Local services": "Локальные службы",
  "Replies, DHCP and ICMPv6. No management.":
    "Ответы, DHCP и ICMPv6. Управление закрыто.",
  "DHCP and DNS": "DHCP и DNS",
  "Local policy. LAN gateway protected.":
    "Локальная политика. Шлюз LAN защищён.",
  "WAN with IPv4 NAT": "Выход в WAN с IPv4 NAT",
  "WAN only by default": "По умолчанию только WAN",
  "Replies and allowed forwards": "Ответы и разрешённые пробросы",
  "Forwarding blocked": "Пересылка запрещена",
  "No forwarding through LAN or WAN": "Пересылка через LAN и WAN запрещена",
  "Unknown policy": "Неизвестная политика",
  "Input to router": "Вход на роутер",
  "Forwarding policy": "Пересылка",
  "Base policy by interface. Device rules, inter-zone rules and forwarding exceptions can change the result.":
    "Базовая политика по интерфейсам. Учитывайте правила устройств, обмена между зонами и пробросы.",
  "Client routes": "Маршруты клиентов",
  "Kernel snapshot of LAN table 24224 and main default routes. A default route may belong to management.":
    "Снимок таблицы ядра 24224 для LAN и маршрутов по умолчанию из main. Один из выходов может обслуживать управление.",
  "Reading client routes…": "Чтение маршрутов клиентов…",
  "Client routes are unavailable.": "Не удалось получить маршруты клиентов.",
  "Refresh client routes": "Обновить маршруты клиентов",
  "The kernel route list was truncated.":
    "Показана только часть маршрутов ядра.",
  "No matching routes in this snapshot.": "В снимке нет подходящих маршрутов.",
  "Hide client routes": "Скрыть маршруты клиентов",
  "Show client routes": "Показать маршруты клиентов",
  "Firewall profile off": "Профиль выключен",
  "Temporary settings": "Временные настройки",
  "Profile configured": "Профиль настроен",
  "Firewall and IPv4 NAT": "Межсетевой экран и IPv4 NAT",
  "Selected WAN": "Выбранный WAN",
  "Zone revision": "Ревизия зон",
  "No WAN route selected. Check the IPv4 gateway and the backup link.":
    "Маршрут WAN не выбран. Проверьте шлюз IPv4 и резервный канал.",
  "First use requires a confirmed LAN, a WAN default route and a free policy table. Management protection remains separate.":
    "Для включения подтвердите LAN, проверьте маршрут по умолчанию через WAN и доступность таблицы 24224. Защита управления работает отдельно.",
  "Zone defaults are not confirmed in the kernel. Check LAN, WAN and installed rules.":
    "Зональная политика в ядре не подтверждена. Проверьте LAN, WAN и установленные правила.",
  "Check the operation and reload the firewall status before retrying.":
    "Перед повтором сверьте операцию и обновите состояние экрана.",
  "Test a new LAN connection and a separate SSH login. Check that management is blocked from WAN.":
    "Проверьте новое соединение из LAN и отдельный вход по SSH. Убедитесь, что управление со стороны WAN закрыто.",
  "MTU and MRU must fit the current line. Maximum {max} bytes.":
    "MTU и MRU ограничены параметрами линии. Максимум {max} байт.",
  "Reconnect interrupts the current session and uses only the saved account.":
    "Переподключение прервёт текущий сеанс и использует сохранённую учётную запись.",
  "Check the link and traffic before confirming. The timer restores the previous line settings.":
    "Перед подтверждением проверьте соединение и передачу данных. По таймеру вернутся прежние настройки линии.",
  "Line and PPPoE changes are unavailable. Check the managed WAN profile and routed IPv6.":
    "Изменения линии и PPPoE недоступны. Проверьте управление профилем WAN и маршрутизацию IPv6.",
  "PPPoE account": "Учётная запись PPPoE",
  "Discard account edits": "Отменить правки учётной записи",
  "Discard line edits": "Отменить правки линии",
  "Refresh PPPoE": "Обновить сеанс PPPoE",
  "Refresh WAN line": "Обновить состояние линии",
  "Peer address": "Адрес второй стороны",
  "Apply Static IPv4 temporarily": "Временно применить Static IPv4",
  "Refresh WAN profile": "Обновить профиль WAN",
  "The result is unknown. Check the network operation and the WAN profile before retrying.":
    "Результат неизвестен. Перед повтором проверьте сетевую операцию и профиль WAN.",
  "Confirm DHCP only after the router receives a lease and a default route. Otherwise the previous profile returns when the timer expires.":
    "Подтвердите DHCP после получения аренды и маршрута по умолчанию. Без подтверждения таймер вернёт прежний профиль.",
  "Use DHCP to check the selected profile or renew the lease to request an address. Both actions require management access over SSH.":
    "«Использовать DHCP» проверяет текущий профиль. Обновление запрашивает аренду у провайдера. Эти действия доступны через панель управления по SSH.",
  "WAN will disconnect for 25 seconds. The router then restarts the link. A new lease depends on the DHCP server.":
    "WAN отключится на 25 секунд. Затем роутер включит интерфейс. Новая аренда зависит от ответа DHCP-сервера.",
  "WAN profiles and provider settings": "Профили WAN и настройки провайдера",
  "Confirm only after checking the lease, route metric and DNS policy. The timer restores the previous provider settings.":
    "Перед подтверждением проверьте аренду, метрику маршрута и политику DNS. По таймеру вернутся прежние настройки провайдера.",
  "Discard provider edits": "Отменить правки провайдера",
  "Saved WAN configuration": "Сохранённые настройки WAN",
  "Cannot read the saved configuration.":
    "Не удалось прочитать сохранённые настройки.",
  "Read saved WAN settings again": "Повторить чтение настроек WAN",
  "Saving a draft does not change the connection. Temporary application uses the fields below.":
    "Сохранение черновика не меняет подключение. Для временного применения используются поля ниже.",
  "Confirm Static IPv4 only after the address and gateway are active. Check DNS and outbound traffic first.":
    "Подтвердите Static IPv4 после активации адреса и шлюза. Сначала проверьте DNS и исходящий трафик.",
  "Discard address edits": "Отменить правки адреса",
  "Search ports": "Поиск по портам",
  "Physical port": "Физический порт",
  "Hardware path": "Путь устройства",
  "Network driver": "Сетевой драйвер",
  "All port roles": "Все роли портов",
  "Review Ethernet assignment": "Назначение Ethernet-портов",
  "Port roles are unavailable. Review the assignment again.":
    "Роли портов недоступны. Проверьте назначение заново.",
  "Refresh roles": "Обновить роли",
  "Reading port roles\u2026": "Чтение ролей портов…",
  "The result is unknown. Check the network operation and roles before trying again.":
    "Результат неизвестен. Перед повтором проверьте состояние сетевой операции и роли портов.",
  "Clear port selection": "Сбросить выбор портов",
  "Client registry": "Реестр клиентов",
  "Address sources": "Источники адресов",
  "Find {mac} in registry": "Найти {mac} в реестре",
  "Values for {chart}": "Значения графика «{chart}»",
  "Sample time": "Время замера",
  "Required field": "Заполните поле",
  "Outside limits": "Вне диапазона",
  "Check format": "Проверьте формат",
  "Cancel and review network change": "Отменить и перейти к изменению сети",
  "Actions for {mac}": "Действия для {mac}",
  Actions: "Действия",
  "Other confirmed LAN clients in scope":
    "Другие подтверждённые клиенты этой LAN",
  "Selected client": "Выбранный клиент",
  "Back to device card": "Вернуться в карточку устройства",
  "Cannot confirm this client. Reopen its card.":
    "Клиент не подтверждён. Откройте его карточку заново.",
  "This is a shared editor. Check all entries before applying.":
    "Общий редактор. Перед применением проверьте все записи.",
  "Client actions": "Действия с клиентом",
  "The active LAN zone could not be matched.":
    "Не удалось сопоставить устройство с активной зоной LAN.",
  "Temporary IGD openings belong to isolated clients. Check them in the separate IGD panel.":
    "Временные пробросы IGD относятся к изолированным клиентам. Проверяйте их на отдельной панели IGD.",
  "Check access, limits, VPN and rules":
    "Проверить доступ, лимиты, VPN и правила",
  "Snapshot at last check. Shared rules can also affect this client.":
    "Данные на момент проверки. На клиента могут влиять и общие правила.",
  "Firewall disabled. Access and forwarding cannot be confirmed.":
    "Межсетевой экран выключен. Проверить доступ и пробросы невозможно.",
  "Enabled forwards to confirmed addresses":
    "Включённые пробросы на подтверждённые адреса",
  "No matching entries.": "Подходящих записей нет.",
  "Device rules require an active zone policy.":
    "Для правил устройств нужна действующая политика зон.",
  "Review firewall and forwards": "Открыть правила экрана и пробросы",
  "A pending change or missing revision prevents editing.":
    "Изменение ожидает подтверждения или неизвестна редакция настроек. Правка недоступна.",
  "Review shared routing policies": "Открыть общие политики маршрутизации",
  "Upload {up} · Download {down} kbit/s": "Отправка {up} · Приём {down} кбит/с",
  "No individual limit.": "Индивидуальный лимит не задан.",
  "Review the active shared queue before changing limits.":
    "Перед сменой лимитов проверьте действующую общую очередь.",
  "Configured queue is inactive.": "Настроенная очередь не активна.",
  "Review client limits": "Открыть лимиты клиентов",
  "VPN status unavailable.": "Состояние VPN недоступно.",
  "No client profile selected.": "Нет выбранного профиля клиента.",
  "Selected VPN profile does not match this MAC and its confirmed addresses.":
    "Профиль VPN не соответствует этому MAC и подтверждённым адресам.",
  "Client tunnel active": "Туннель клиента активен",
  "Client tunnel inactive": "Туннель клиента не активен",
  "Review VPN selection": "Проверить выбор клиента VPN",
  "Isolated path clients": "Изолированные клиенты маршрутизации",
  "Check isolated path clients":
    "Проверить изолированных клиентов маршрутизации",
  "Isolated session only. LAN names, leases, VPN and limits are unavailable here.":
    "Только изолированный сеанс. Здесь недоступны имена и аренды LAN, VPN и лимиты.",
  "Isolated client card": "Карточка изолированного клиента",
  "Other group members": "Другие участники групп",
  "Edit rules for this client": "Изменить правила для этого клиента",
  "Other affected clients": "Другие затронутые клиенты",
  "Affected clients": "Затронутые клиенты",
  "Device traffic": "Трафик устройства",
  "Addresses and current rates": "Адреса и текущая скорость",
  "No current address observation.": "Сейчас нет данных об адресах.",
  "Conflicting sources: {sources}":
    "Расхождение между источниками данных · {sources}",
  "Sent {up} B/s · Received {down} B/s": "Передача {up} Б/с · Приём {down} Б/с",
  "Counter reset. Waiting for two samples.":
    "Счётчик сброшен. Ожидаем два замера.",
  "Rate unavailable without two confirmed samples.":
    "Для расчёта скорости нужны два подтверждённых замера.",
  "Reload device traffic": "Обновить трафик устройства",
  "Sent by device": "Отправлено устройством",
  "Received by device": "Получено устройством",
  "Latest continuous window: {start} – {end}":
    "Последний непрерывный интервал · {start} – {end}",
  "Exact sample times unavailable.": "Точное время замеров неизвестно.",
  "Attribution is stale or its time is unknown.":
    "Данные об учёте трафика устарели или время замера неизвестно.",
  "A LAN counter reset during this period.":
    "За этот период был сброс счётчика LAN.",
  "WAN target reachable": "Цель через WAN доступна",
  Off: "Выключено",
  "Client active": "Клиент активен",
  "Server active": "Сервер активен",
  "Client and server active": "Сервер и клиент активны",
  "Traffic blocked": "Трафик заблокирован",
  "Primary exit": "Основной выход",
  "Backup exit active": "Активен резервный выход",
  "WireGuard status": "Состояние WireGuard",
  "Group controller": "Контроллер группы",
  "Group reserve": "Резерв группы",
  "On {device} · operator report": "На {device} · со слов оператора",
  "Connection unconfirmed": "Подключение не подтверждено",
  "Clear marker": "Убрать отметку",
  "Mark AP on {device}": "Отметить точку на {device}",
  "Service active": "Служба активна",
  "Service failed": "Сбой службы",
  "Service inactive": "Служба выключена",
  "No link on {port}": "Нет линка на {port}",
  "Check cable and port": "Проверить кабель и порт",
  "WAN name resolution failed": "Сбой разрешения имён через WAN",
  "Review DNS checks": "Открыть проверки DNS",
  "WAN target unreachable": "Цель через WAN недоступна",
  "Check connection history": "Открыть историю проверок",
  "Service stopped · {unit}": "Служба остановлена · {unit}",
  "Review services": "Проверить службы",
  "Kill Switch is blocking selected traffic":
    "Kill Switch блокирует выбранный трафик",
  "Review VPN protection": "Проверить защиту VPN",
  "No confirmed group exit": "У группы нет подтверждённого выхода",
  "Review group routing": "Открыть маршрутизацию группы",
  "Metrics collector unavailable": "Сборщик метрик недоступен",
  "Link · {speed}": "Линк · {speed}",
  Clients: "Клиенты",
  "AP markers last up to two minutes on this page. B5 cannot tell which clients use the AP or Wi-Fi.":
    "Отметка точки действует до двух минут на этой странице. B5 не определяет, какие клиенты подключены к точке или используют Wi-Fi.",
  "Inactive services · {count}": "Выключенные службы · {count}",
  "Optional services may be off by design.":
    "Некоторые службы отключены в настройках.",
  "RX and TX are sampled bytes per second. Link speed is negotiated capacity. Proxy reports the service state. Reserve applies only to the monitored group.":
    "RX и TX показывают измеренный поток в байтах в секунду. Скорость линка согласована портами. Индикатор прокси показывает состояние службы. Резерв относится только к наблюдаемой группе.",
  "Network observations": "Состояние сети",
  "WAN DNS check": "Проверка DNS через WAN",
  "WAN target": "Цель проверки WAN",
  "Sampled services": "Службы по последнему замеру",
  "Check disabled": "Проверка отключена",
  "Awaiting observation": "Ожидание результата",
  "Incomplete data": "Неполные данные",
  "Kernel link": "Линк по данным ядра",
  "Installed roles": "Установленные роли",
  "Metrics collector": "Сборщик метрик",
  "WAN profile": "Профиль WAN",
  "Port assignments": "Назначение портов",
  "System resources": "Системные ресурсы",
  "{up} of {total} active": "Работают {up} из {total}",
  "Sources and freshness": "Источники и свежесть данных",
  "DNS and WAN show the most recent configured WAN probe for each check. They do not measure every site or the client’s DNS path.":
    "Для DNS и WAN показаны последние результаты настроенных проверок через WAN. По ним нельзя судить обо всех сайтах или о пути DNS от клиента.",
  "Valid for {seconds} s": "Срок действия {seconds} с",
  "Only the most recent part of the traffic chart fits in this overview.":
    "В обзор вошла только последняя часть графика трафика.",
  "Measurements unavailable. Other observations are shown separately.":
    "Замеры недоступны. Остальные наблюдения показаны отдельно.",
  "Verified leases · {count}": "Подтверждённые аренды · {count}",
  "Saved permissions · {count} of 2": "Сохранённые разрешения · {count} из 2",
  "Expires at {time} UTC": "До {time} UTC",
  "Enable UPnP": "Включить UPnP",
  "Disable UPnP": "Выключить UPnP",
  "Allow requests": "Разрешить заявки",
  "Block new requests": "Запретить новые заявки",
  "Revoke lease": "Отозвать аренду",
  "Clear permissions": "Сбросить разрешения",
  "No isolated segment": "Изолированный сегмент недоступен",
  "UPnP is off": "UPnP выключен",
  "UPnP is on": "UPnP включён",
  "UPnP is paused": "UPnP приостановлен",
  "Change accepted. Checking the firewall…":
    "Изменение принято. Сверяем правила с ядром…",
  "This record changed. Review the current list.":
    "Запись изменилась. Проверьте обновлённый список.",
  "Change not confirmed. Check the current permissions.":
    "Изменение не подтверждено. Проверьте действующие разрешения.",
  "Firewall status refreshed.": "Правила межсетевого экрана проверены.",
  "UPnP port leases": "Временные пробросы UPnP",
  "UPnP devices": "Устройства UPnP",
  "Refresh UPnP": "Обновить UPnP",
  "Checking port leases…": "Проверяем временные пробросы…",
  "UPnP status unknown. The agent could not verify the firewall.":
    "Состояние UPnP неизвестно. Агент не смог проверить правила межсетевого экрана.",
  "Last known data. Only shutdown can be attempted.":
    "Данные устарели. Можно только попытаться остановить службу.",
  "Verification unavailable": "Нет подтверждения от ядра",
  "Isolated LAN": "Изолированная LAN",
  "Start the isolated segment locally before enabling UPnP. Physical LAN and WAN are excluded.":
    "Перед включением UPnP запустите изолированный сегмент на самом маршрутизаторе. Физические LAN и WAN в него не входят.",
  "Only TCP and UDP ports 40000–40009 are eligible. Reserved ports stay unavailable. Up to 2 leases per device, 8 per segment, for 30–600 seconds.":
    "Доступны свободные порты TCP и UDP с 40000 по 40009. Зарезервированные порты исключены. До 2 аренд на устройство и 8 на сегмент, срок от 30 до 600 секунд.",
  "These temporary openings are separate from static forwards. An upstream NAT can still prevent access from outside.":
    "Временные пробросы не меняют статические правила. Внешний NAT может помешать подключению извне.",
  "Allow a device before enabling UPnP.":
    "Перед включением UPnP разрешите заявки хотя бы одному устройству.",
  "Confirm UPnP change": "Подтверждение изменения UPnP",
  "Allowed clients will be able to open temporary ports to the test WAN until you disable UPnP or the segment stops.":
    "Устройства с разрешением смогут открывать временные порты со стороны тестового WAN до выключения UPnP или остановки сегмента.",
  "All temporary connections will close. Device permissions will remain saved.":
    "Временные соединения закроются. Разрешения устройств сохранятся.",
  "This device may request a temporary opening for its own address when UPnP is on.":
    "При включённом UPnP устройство сможет запрашивать временные пробросы на свой адрес.",
  "This closes the device’s leases and prevents new requests.":
    "Все аренды устройства будут отозваны. Новые заявки будут отклоняться.",
  "Existing traffic will stop. The client can request another lease unless you block it.":
    "Передача данных прекратится. Устройство сможет снова запросить порт, пока его заявки разрешены.",
  "All saved UPnP permissions for this segment will be removed.":
    "Все сохранённые разрешения UPnP этого сегмента будут удалены.",
  "Confirm change": "Подтвердить изменение",
  "Test device {name}": "Тестовое устройство {name}",
  "Permission saved": "Разрешение сохранено",
  "No permission saved": "Нет сохранённого разрешения",
  "Requests allowed": "Заявки разрешены",
  "New requests blocked": "Новые заявки запрещены",
  "Open device": "Карточка устройства",
  "UPnP settings": "Настройки UPnP",
  "No temporary ports open.": "Открытых временных портов нет.",
  "Requested by {ip}": "Источник заявки — {ip}",
  "Kernel verified · {seconds} s left":
    "Сверено с ядром · осталось {seconds} с",
  "Server failover": "Резервирование серверов",
  "Read the isolated group": "Прочитать изолированную группу",
  "Watch this group only while the panel is open. Session settings are temporary.":
    "Наблюдение работает, пока раздел открыт. Настройки действуют в пределах сеанса.",
  "No isolated group is available. The current exit is unknown.":
    "Изолированная группа недоступна. Текущий выход неизвестен.",
  "Group changed. Reload before editing.":
    "Группа изменилась. Перед правкой обновите сведения.",
  "Check thresholds and the available servers.":
    "Проверьте пороги и доступные серверы.",
  "Read group again": "Прочитать группу повторно",
  "Stop watching": "Остановить наблюдение",
  "Loading group…": "Получение группы…",
  "Current exit": "Текущий выход",
  "Awaiting fresh checks": "Ожидание свежих проверок",
  "Observation expired": "Срок действия наблюдения истёк",
  "No eligible server. New connections are blocked.":
    "Нет подходящего сервера. Новые соединения заблокированы.",
  "Latest transition": "Последний переход",
  "Session history": "История сеанса",
  "No transitions yet": "Переходов пока нет",
  "Only new connections use the selected server. Reconnect existing TCP sessions to change their exit.":
    "Выбор действует на новые соединения. Чтобы сменить выход открытого TCP-соединения, подключитесь заново.",
  "Sources for this group": "Источники правил группы",
  "Any source": "Любой источник",
  "Last probe at {time} s from start":
    "Последняя проверка на {time} с от начала сеанса",
  "Pause before preferred return · {n} s":
    "Пауза до возврата на основной · {n} с",
  "First confirmed server": "Первый подтверждённый сервер",
  "Previous server failed": "Предыдущий сервер недоступен",
  "Preferred server recovered": "Основной сервер восстановился",
  "No confirmed exit": "Нет подтверждённого выхода",
  "Probe expired": "Срок проверки истёк",
  "Pending check": "Ожидается проверка",
  "Server removed or stopped": "Сервер удалён или остановлен",
  "Local probe failure": "Локальный сбой проверки",
  "Certificate rejected": "Сертификат отклонён",
  "Handshake failed": "Сбой при согласовании соединения",
  "Send failed": "Ошибка отправки",
  "No reply": "Нет ответа",
  "Invalid reply": "Некорректный ответ",
  "Wrong exit": "Другой адрес выхода",
  "Target refused": "Цель отказала",
  Confirmed: "Подтверждено",
  "Failover policy": "Правила резервирования",
  "Priority order": "Приоритет серверов",
  "Failures before switching": "Ошибок до переключения",
  "Successes before admission": "Успехов до допуска",
  "Return delay in seconds": "Пауза перед возвратом в секундах",
  "Return rule": "Правило возврата",
  "Prefer the first server": "Возврат на основной",
  "Keep a working backup": "Оставаться на исправном резерве",
  "Preview failure": "Смоделировать отказ",
  "Discard policy edits": "Отменить правки резервирования",
  "Example · loss, recovery, loss of both":
    "Пример · отказ, восстановление, отказ обоих",
  "If both fail, traffic is blocked. Direct access is forbidden.":
    "При отказе обоих серверов трафик блокируется. Прямой выход запрещён.",
  "Apply to all listed sources": "Применить ко всем указанным источникам",
  "Save session policy": "Сохранить правила сеанса",
  "Preview expired. Run it again.":
    "Срок просмотра истёк. Повторите моделирование.",
  "Temporary selection": "Временный выбор",
  "Choose an allowed server": "Разрешённый сервер",
  "Duration in seconds": "Срок в секундах",
  "If the pinned server fails, new connections are blocked. When the pin ends, automatic selection starts with fresh probes.":
    "При отказе закреплённого сервера новые соединения блокируются. После снятия фиксации автоматический выбор начнётся с новых проверок.",
  "Confirm temporary selection": "Подтверждаю временный выбор",
  "Pin server": "Закрепить сервер",
  "Automatic selection": "Автоматический выбор",
  "Release and check again": "Снять фиксацию и проверить заново",
  "Pinned until {end} s from start · {n} s left":
    "Фиксация до {end} с от начала сеанса · осталось {n} с",
  "Pin ended. Checking again.": "Срок фиксации истёк. Идёт новая проверка.",
  "Automatic selection resumed": "Автоматический выбор возобновлён",
  "Policy saved for this session": "Правила сохранены в этом сеансе",
  "Check failed": "Проверка не прошла",
  "From session start, seconds": "Секунды от начала сеанса",
  "Server probes": "Проверки серверов",
  "Polling paused. Refresh to see the current exit.":
    "Наблюдение приостановлено. Обновите сведения о текущем выходе.",
  "No rule for this source.": "Для этого источника нет правил.",
  "Find isolated rules for this device":
    "Найти правила устройства в изолированном сегменте",
  "Reading path rules…": "Чтение правил маршрутизации…",
  "Source groups": "Группы источников",
  "Available actions": "Доступные действия",
  "Direct and block are available in this scope. VPN, Proxy and Zapret require other executors.":
    "Здесь доступны прямой выход и блокировка. Для VPN, Proxy и Zapret нужны другие обработчики.",
  "Named profiles below use the same direct exit. Remove their rules before deleting them.":
    "Именованные профили используют один прямой выход. Перед удалением профиля удалите связанные правила.",
  "Delete profile": "Удалить профиль",
  "Add direct profile": "Добавить профиль прямого выхода",
  "Rule order": "Порядок правил",
  "Block always wins. Otherwise the first matching rule wins. Unmatched traffic is blocked.":
    "Запрет имеет высший приоритет. В остальных случаях действует первое совпадение. Без совпадения трафик блокируется.",
  "Sort by destination for viewing only":
    "Сортировать по назначению только для просмотра",
  "Turn off sorting to move rules. Priorities have not changed.":
    "Для перемещения отключите сортировку. Приоритеты не изменились.",
  Source: "Источник",
  "All observed targets": "Все наблюдаемые назначения",
  "Add rule": "Добавить правило",
  "Explicit block": "Явный запрет",
  "First applicable rule": "Первое подходящее правило",
  "No matching rule": "Нет подходящего правила",
  "DNS unknown or expired": "Нет действующего ответа DNS",
  "Source unknown or expired": "Нет свежего подтверждения источника",
  "Shared IP address": "Общий IP-адрес",
  "Forecast for a new flow": "Прогноз для нового потока",
  "Device and destination": "Устройство и назначение",
  "Unknown. Refresh the source and DNS observations.":
    "Результат неизвестен. Обновите наблюдения источника и DNS.",
  "Overlap. These rules are shadowed for this flow":
    "Для этого потока перекрыты правила",
  "Some flows match multiple rules. Check precedence before applying.":
    "Для части потоков подходят несколько правил. Проверьте приоритет до применения.",
  "Path rule editor": "Редактор правил маршрутизации",
  "Only the isolated agent session is editable. Closing the session drops its permissions. Device settings stay unchanged.":
    "Редактируется только изолированный сеанс агента. После его закрытия разрешения снимаются. Постоянные настройки устройства сохраняются.",
  "Read path rules": "Прочитать правила",
  "Discard copy": "Отменить правки",
  "Discard the copy to reload.": "Для повторного чтения отмените правки.",
  "Start the isolated path editor on the router before reading rules.":
    "Перед чтением запустите на роутере изолированный сеанс редактора.",
  "Last read only. The current generation is unknown.":
    "Показана последняя копия. Текущее поколение неизвестно.",
  "Applied generation": "Применённое поколение",
  "Scope counters at the last read": "Счётчики сегмента при последнем чтении",
  Allowed: "Разрешено",
  Blocked: "Заблокировано",
  "Counters include all clients and do not prove delivery.":
    "Счётчики суммируют пакеты всех клиентов. Доставку нужно проверять отдельно.",
  "First permission expires": "Первое разрешение истекает",
  "Expired. Verify traffic again.": "Срок истёк. Проверьте трафик повторно.",
  "The kernel generation was read back. Verify the receiver separately.":
    "Поколение проверено в ядре. Отдельно проверьте получение трафика.",
  "Device cards": "Карточки устройств",
  "Editable copy": "Редактируемая копия",
  "Clear the copy": "Очистить копию",
  "Forecast and compare": "Показать прогноз и изменения",
  "Review the edited copy to refresh the forecast.":
    "Для обновления прогноза проверьте изменённую копию.",
  "Proposed value": "Предлагаемое значение",
  "Expired or missing evidence. Read the observations and review again.":
    "Данные отсутствуют или устарели. Обновите наблюдения и повторите проверку.",
  "I checked the impact on all group members.":
    "Я проверил влияние на всех участников групп.",
  "Replace this session’s rules and profiles with the reviewed copy.":
    "Заменить правила и профили сеанса проверенной копией.",
  "Apply reviewed rules": "Применить проверенные правила",
  "Isolated agent unavailable. No route has been verified.":
    "Агент изолированного сегмента недоступен. Маршрут не подтверждён.",
  "The session changed. Read the rules again before editing.":
    "Сеанс изменился. Перед редактированием заново прочитайте правила.",
  "Check the groups, source, destination and action profile.":
    "Проверьте группы, источник, назначение и профиль действия.",
  "Rule link expired. Read the current rules.":
    "Ссылка на правило устарела. Прочитайте текущие правила.",
  "The check expired. Review the current settings again.":
    "Проверка устарела. Снова сравните файл с настройками роутера.",
  "Check the administrator password and sign in again.":
    "Проверьте пароль администратора и войдите снова.",
  "Check the latest operation and your LAN connection before trying again.":
    "Перед повтором проверьте последнюю операцию и подключение к LAN.",
  "This change cannot be applied. Check the file and the management connection.":
    "Изменение неприменимо. Проверьте файл и подключение для управления.",
  "Too many attempts. Wait and try again.":
    "Слишком много попыток. Подождите и повторите.",
  "Preparing the settings…": "Подготовка настроек…",
  "Ready to start the change.": "Подготовка завершена.",
  "Setting up automatic rollback…": "Настройка автоматического возврата…",
  "Applying the settings…": "Применение настроек…",
  "Check the router before confirming.":
    "Перед подтверждением проверьте работу роутера.",
  "Restoring the previous settings…": "Возврат к прежним настройкам…",
  "Checking the final state…": "Проверка итогового состояния…",
  "The router confirmed the file settings.":
    "Роутер подтвердил настройки из файла.",
  "The router restored the previous settings.":
    "Роутер восстановил прежние настройки.",
  "The operation was cancelled before applying the settings.":
    "Операция отменена до применения настроек.",
  "The response was lost. Check the latest operation ID and export the settings before trying again.":
    "Ответ потерян. Перед повтором сверьте ID последней операции и выгрузите настройки.",
  "The latest ID differs from the saved ID. Verify the result before continuing.":
    "Последний ID отличается от сохранённого. Сверьте результат перед продолжением.",
  "Settings file operation": "Операция с файлом настроек",
  "Active operations": "Активные операции",
  "Check status": "Проверить состояние",
  "Awaiting result": "Ждём результата",
  "Cancel and review file operation":
    "Отменить действие и проверить операцию с файлом",
  "Sending one request. Wait for the router to report the result.":
    "Запрос отправляется один раз. Дождитесь ответа роутера.",
  "Cannot read the operation. Check your connection and sign in again if needed.":
    "Не удалось получить состояние операции. Проверьте подключение и при необходимости войдите снова.",
  "No settings file operation was found.":
    "Операций с файлом настроек не найдено.",
  "Refresh operation": "Обновить состояние операции",
  "The confirmation period expired.": "Время подтверждения истекло.",
  "An administrator requested rollback.": "Администратор запросил возврат.",
  "The operation was interrupted.": "Операция прервалась.",
  "Preparation failed.": "Подготовка не удалась.",
  "The settings could not be applied.": "Не удалось применить настройки.",
  "The router could not verify the settings.":
    "Роутер не смог проверить настройки.",
  "Saved operation": "Сохранённая операция",
  "Latest operation": "Последняя операция",
  "LAN gateway": "Шлюз LAN",
  "Gateway after rollback": "Шлюз после возврата",
  "Renew the lease if the address changed. Check DNS and the certificate, then sign in again over LAN.":
    "Если адрес изменился, обновите аренду. Проверьте DNS и сертификат, затем войдите снова через LAN.",
  "Open the trusted panel": "Открыть панель по доверенному адресу",
  "If access fails, use the independent connection to cancel or wait for rollback. Reconnect at the previous gateway and check the result.":
    "При потере доступа отмените изменения через резервное подключение или дождитесь возврата. Подключитесь через прежний шлюз и проверьте результат.",
  "Confirmation requires a verified new LAN connection. You can still cancel.":
    "Для подтверждения нужно новое проверенное подключение через LAN. Отмена доступна.",
  "I checked access, DHCP, DNS and permitted and blocked traffic.":
    "Я проверил доступ, DHCP, DNS, разрешённый и запрещённый трафик.",
  "Password for this decision": "Пароль для подтверждения или отмены",
  "Confirm file settings": "Подтвердить настройки из файла",
  "Cancel and restore settings": "Отменить и вернуть настройки",
  "Items to remove": "Будут удалены",
  "Services that may stop or lose automatic startup":
    "Службы, которые могут остановиться или потерять автозапуск",
  "The router cannot apply this plan. Check service dependencies and independent access.":
    "Роутер не может применить план. Проверьте зависимости служб и резервный доступ.",
  "Recheck the comparison before applying these changes.":
    "Перед применением повторите сравнение.",
  "Apply this comparison": "Применение проверенных изменений",
  "Save the current export and keep independent access. You have up to 120 seconds to verify and confirm. Without confirmation the router restores the previous settings.":
    "Сохраните исходный файл и оставьте резервный доступ. На проверку и подтверждение отводится до 120 секунд. Без подтверждения роутер вернёт прежние настройки.",
  "Prepare the new LAN connection and check the certificate before sending.":
    "До отправки подготовьте новое подключение к LAN и проверьте сертификат.",
  "Check the operation and network status before applying.":
    "Перед применением проверьте состояние операции и сети.",
  "I reviewed all changes, including removals and possible interruptions.":
    "Я проверил все изменения, включая удаления и возможные перерывы в работе.",
  "Password to apply the file": "Пароль для применения файла",
  "Apply settings file": "Применить файл настроек",
  "Reloading or leaving this page clears the operation ID. Keep it until the result is known.":
    "При обновлении страницы или переходе в другой раздел ID операции исчезнет. Сохраните его до проверки результата.",
  "Add row": "Добавить строку",
  "All saved entries missing from the draft will be removed.":
    "Все сохранённые назначения, которых нет в черновике, будут удалены.",
  "Apply changes ({count})": "Применить изменения ({count})",
  "Check full list": "Проверить весь список",
  "Check original result": "Проверить результат операции",
  "Checking the router…": "Идёт проверка на роутере…",
  "Clear selection": "Снять выделение",
  "Close editor": "Закрыть редактор",
  "Correct the marked rows and check the whole list again.":
    "Исправьте отмеченные строки и снова проверьте весь список.",
  "Draft rows ({count})": "Строки черновика ({count})",
  "Edit multiple reservations": "Массовое редактирование DHCP",
  "Edit selected ({count})": "Изменить выбранные ({count})",
  "Exclude row {n}": "Исключить строку {n}",
  "Filter addresses": "Фильтр по адресам",
  "Hidden draft rows ({count})": "Скрыто строк черновика ({count})",
  "I confirm the address changes and removals shown above.":
    "Подтверждаю указанные изменения адресов и удаления.",
  "ID · row {n}": "ID · строка {n}",
  "IPv4 · row {n}": "IPv4 · строка {n}",
  "Import B5 JSON or YAML": "Импорт файла B5 в JSON или YAML",
  "Import pasted rows": "Добавить из текста",
  "Imported rows are ready to edit. Nothing was saved.":
    "Строки добавлены в черновик. На роутере ничего не изменилось.",
  "Keep reservation": "Оставить назначение",
  "MAC · row {n}": "MAC · строка {n}",
  "Mark for removal ({count})": "Отметить для удаления ({count})",
  "Merge keeps unlisted reservations. Filtering only changes what you see.":
    "При объединении остальные назначения сохраняются. Фильтр влияет только на отображение.",
  "No decision was found. Refresh and check the full list.":
    "Результат не найден. Обновите и проверьте весь список.",
  "Paste a reservation list": "Вставьте список назначений",
  "Prepare rows": "Подготовка строк",
  "Import or add rows": "Импорт и добавление строк",
  "Apply reviewed batch": "Применение проверенной партии",
  "Keep this ID in case the connection drops.":
    "Сохраните ID на случай обрыва связи.",
  "Batch result by ID": "Результат партии по ID",
  "Batch ID (48 characters, 0–9 and a–f)": "ID партии (48 символов, 0–9 и a–f)",
  "This checks one past operation. Refresh and compare the current reservations separately.":
    "Здесь показан исход одной операции. Отдельно обновите и сверьте текущие назначения.",
  "Look up batch": "Проверить по ID",
  "Write confirmed for this batch.": "Запись подтверждена для этой партии.",
  "The batch did not change the list.": "Партия не изменила список.",
  "Still applying. Check this ID again.":
    "Применение продолжается. Проверьте этот ID ещё раз.",
  "Could not verify this batch. Check this ID again.":
    "Не удалось установить результат. Проверьте этот ID ещё раз.",
  "The router rolled back this batch.":
    "Маршрутизатор отменил изменения этой партии.",
  "Row and action": "Строка и действие",
  "MAC or ID": "MAC или ID",
  "Review notes": "Замечания",
  "Reservation comparison": "Сравнение назначений",
  "Replace the entire list": "Заменить весь список",
  "Reservations verified. Renew the DHCP leases on the affected clients.":
    "Назначения проверены. Обновите аренды DHCP на затронутых клиентах.",
  "Review the complete comparison.":
    "Проверьте все изменения перед применением.",
  "Row {n}": "Строка {n}",
  "Rows imported in merge mode. Choose full replacement separately.":
    "Строки добавлены в режиме объединения. Полную замену нужно выбрать отдельно.",
  "Saved reservations": "Сохранённые назначения",
  "Sort by MAC": "Сортировать по MAC",
  "The LAN zone changed. Close this draft and reopen the editor.":
    "Зона LAN изменилась. Закройте черновик и откройте редактор заново.",
  "The batch was not applied. Check the full list again.":
    "Набор не применён. Проверьте весь список ещё раз.",
  "The list changed. Your edits are here. Review the new comparison.":
    "Список изменился. Ваши правки остались в черновике. Проверьте новое сравнение.",
  "The result is unknown. Check the original operation before applying again.":
    "Результат неизвестен. До повторного применения проверьте исходную операцию.",
  "This file belongs to another LAN zone.": "Файл относится к другой зоне LAN.",
  "Choose a B5 JSON or YAML file or paste a reservation list.":
    "Выберите файл B5 в JSON или YAML либо вставьте список назначений.",
  "Could not check the full list. Your draft is still here.":
    "Не удалось проверить весь список. Черновик сохранён в редакторе.",
  "Use up to 256 input rows and 32 KiB per batch.":
    "Допустимо до 256 входных строк и 32 КиБ на пакет.",
  "A row cannot be edited and removed together.":
    "Одну строку нельзя одновременно изменить и удалить.",
  "Add {adds} · Change {changes} · Remove {deletes}":
    "Добавить {adds} · Изменить {changes} · Удалить {deletes}",
  After: "После",
  "Another reservation holds this address.": "Адрес занят другим назначением.",
  Before: "До",
  "Changed address": "Изменение адреса",
  "Check this row.": "Проверьте эту строку.",
  "Choose a usable address in the current LAN.":
    "Выберите доступный адрес из действующей подсети LAN.",
  Conflict: "Конфликт",
  "Correct row {n}": "Исправить строку {n}",
  "Correct the row ID or clear it to use the MAC.":
    "Исправьте ID строки или очистите его для привязки по MAC.",
  "Enter a unicast MAC address.": "Укажите индивидуальный MAC-адрес.",
  "Enter an IPv4 address without leading zeros.":
    "Введите адрес IPv4 без ведущих нулей.",
  "Full replacement removes {count} saved reservations.":
    "При полной замене будет удалено назначений — {count}.",
  "Keep no more than 128 reservations.": "Оставьте не более 128 назначений.",
  "New reservation": "Новое назначение",
  "Ready for review": "Можно проверить изменения",
  "Refresh the device to verify its current address.":
    "Обновите данные устройства для проверки текущего адреса.",
  Removal: "Удаление",
  "Renew the lease on this client.": "Обновите аренду на этом клиенте.",
  "Resolve all conflicts before applying.":
    "Устраните все конфликты перед применением.",
  "Saved entry": "Сохранённая строка",
  "The current lease will remain active.":
    "Текущая аренда продолжит действовать.",
  "This IPv4 address appears twice.": "Этот IPv4-адрес повторяется.",
  "This MAC appears twice.": "Этот MAC-адрес повторяется.",
  "This address belongs to the router or gateway.":
    "Этот адрес принадлежит роутеру или шлюзу.",
  "This reservation no longer exists.": "Такого назначения больше нет.",
  "This row ID appears twice.": "ID строки повторяется.",
  Unchanged: "Без изменений",
  "Unchanged ({count})": "Без изменений ({count})",
  "Settings file": "Файл настроек",
  "Comparison valid until": "Сравнение действительно до",
  "The operation changed. Compare the file again before applying.":
    "Операция изменилась. Перед применением сравните файл заново.",
  "Expand the remaining changes before applying · {count}":
    "Перед применением раскройте оставшиеся изменения · {count}",
  "Editable settings": "Настройки для редактирования",
  "Edit a copy without passwords or private keys. Keep device names and addresses private.":
    "В копии нет паролей и закрытых ключей. Храните имена и адреса устройств в защищённом месте.",
  "File format": "Формат файла",
  "Download settings": "Скачать настройки",
  "Preparing file…": "Подготовка файла…",
  "{format} · schema 1 · {size} bytes. Check your downloads.":
    "{format} · схема 1 · {size} байт. Проверьте папку загрузок.",
  "B5 settings · schema 1": "Настройки B5 · схема 1",
  "Compare with this router": "Сравнение с этим роутером",
  "Choose JSON or YAML up to 2 MiB. The router checks the file without saving or applying it.":
    "Выберите JSON или YAML до 2 МиБ. Роутер проверит файл без сохранения и применения настроек.",
  "Replace file": "Заменить файл",
  "Choose settings file": "Выбрать файл настроек",
  "Clear file": "Очистить выбор",
  "Unknown format": "Неизвестный формат",
  "{size} bytes": "{size} байт",
  "Recheck comparison": "Сверить ещё раз",
  "Check file": "Проверить файл",
  "Checking against the router…": "Сравнение с настройками роутера…",
  "Line {line}, column {column}": "Строка {line}, столбец {column}",
  "Only the first issues are shown. Check again after correcting them.":
    "Показаны только первые ошибки. После исправления повторите проверку.",
  "The previous comparison is out of date. Review the new result below.":
    "Прежнее сравнение устарело. Ниже показан новый результат.",
  "Schema 1 verified. No settings were changed. Supply private credentials separately for a transfer.":
    "Схема 1 проверена. Настройки не изменены. Для переноса подготовьте учётные данные отдельно.",
  "The preview expired. Check the file again.":
    "Срок просмотра истёк. Проверьте файл ещё раз.",
  "Choose a JSON or YAML settings file. Use archive recovery for ZIP and age files.":
    "Выберите файл настроек JSON или YAML. Для ZIP и age используйте «Восстановить архив».",
  "The settings file exceeds 2 MiB.": "Размер файла настроек превышает 2 МиБ.",
  "Could not read the settings. Check the connection and try again.":
    "Не удалось прочитать настройки. Проверьте соединение и повторите попытку.",
  "Sign in as administrator and try again.":
    "Войдите как администратор и повторите попытку.",
  "Settings are busy or have changed. Wait a moment and try again.":
    "Настройки заняты или изменились. Подождите немного и повторите попытку.",
  "The current settings cannot be represented in this format.":
    "Текущие настройки нельзя представить в выбранном формате.",
  "The selected file is empty.": "Выбран пустой файл.",
  "Correct the file and select it again.":
    "Исправьте файл и выберите его снова.",
  "For device recovery, use a backup archive. Check its contents and prepare credentials separately. JSON and YAML only describe settings.":
    "Для восстановления устройства используйте архив резервной копии. Проверьте его состав и отдельно подготовьте учётные данные. JSON и YAML содержат только настройки.",
  "Restore archive": "Восстановить архив",
  "Change value": "Изменение значения",
  "Create item": "Добавление",
  "Delete item": "Удаление",
  "Change order": "Изменение порядка",
  Failover: "Резервирование",
  Recovery: "Восстановление",
  "Web panel": "Веб-панель",
  "Backup schedule": "Расписание копирования",
  "Private dependencies": "Закрытые данные",
  Deletion: "Удаление",
  "Possible loss of access": "Возможна потеря доступа",
  "Traffic may be interrupted": "Возможен перерыв связи",
  "Startup change": "Изменение автозапуска",
  "New sign-in address": "Новый адрес входа",
  "Port mapping": "Сопоставление портов",
  Credentials: "Учётные данные",
  Provider: "Провайдер",
  "Backup recipient": "Получатель копии",
  Certificate: "Сертификат",
  Uplink: "Внешнее подключение",
  Clock: "Часы",
  "Export settings again": "Скачайте настройки повторно",
  "Check the WAN route": "Проверьте маршрут WAN",
  "Sign in from LAN": "Войдите из LAN",
  "Check a lease and DNS": "Проверьте аренду и DNS",
  "Check permitted and blocked traffic":
    "Проверьте разрешённый и запрещённый трафик",
  "Sign in again": "Повторите вход",
  "Check service status": "Проверьте состояние службы",
  "Check the backup": "Проверьте резервную копию",
  "Review credential policies": "Проверьте правила переноса учётных данных",
  "Read the device profile again": "Перечитайте профиль устройства",
  "Not set": "Не задано",
  "Empty string": "Пустая строка",
  "Current value": "Сейчас",
  "File value": "В файле",
  Requires: "Потребуется",
  "Expected restarts": "Ожидаемые перезапуски",
  "Verify afterwards": "Проверка результата",
  "Read the system settings again": "Перечитайте настройки системы",
  "Show more changes": "Показать ещё изменения",
  "No differences found.": "Различий нет.",
  "Changes · {count}   Deletions · {deleted}":
    "Изменений · {count}   Удалений · {deleted}",
  "Unsaved changes": "Несохранённые изменения",
  "Forms with unsaved changes: {count}.": "Изменено форм — {count}.",
  "Stay to review your changes or discard them and continue.":
    "Останьтесь, чтобы проверить и сохранить правки, или отбросьте их и продолжите переход.",
  "Stay on this page": "Остаться на странице",
  "Discard changes and continue": "Отбросить изменения и перейти",
  "Save device profile and continue": "Сохранить профиль устройства и перейти",
  "Serial ports (RS232)": "Последовательные порты (RS232)",
  "Inventory only": "Только просмотр",
  "Busy or reserved": "Занят или зарезервирован",
  "Available for loopback": "Доступен для проверки петли",
  "No hardware UARTs detected.": "Аппаратные UART не обнаружены.",
  "Unable to read serial ports.": "Не удалось получить список портов.",
  "External loopback": "Внешняя петля",
  "Verify the connector and RS232 mode first. Opening a port may change control lines. One fixed 4-byte frame, 9600 8N1, no flow control, one second.":
    "Сначала проверьте разъём и режим RS232. При открытии порта могут переключиться линии управления. Один фиксированный кадр из 4 байт, 9600 8N1, без управления потоком, одна секунда.",
  "Select a UART": "Выберите UART",
  "I verified the selected port has only a safe external loopback attached.":
    "Я проверил, что к выбранному порту подключена только безопасная внешняя петля.",
  "Test loopback": "Проверить петлю",
  "Checking loopback…": "Проверка петли…",
  "All four bytes matched.": "Все четыре байта совпали.",
  "No complete reply within one second.": "За секунду полный ответ не получен.",
  "Reply did not match.": "Ответ не совпал.",
  "Port unavailable or check rate exceeded. Refresh the list and try later.":
    "Порт недоступен или проверки слишком частые. Обновите список и повторите позже.",
  "Check cancelled. The frame may already have been sent.":
    "Проверка отменена. Кадр мог быть уже отправлен.",
  "Serial check unavailable. Verify the port before trying again.":
    "Проверка недоступна. Перед повтором проверьте порт.",
  "Skip to page content": "Перейти к содержимому страницы",
  Classic: "Классический",
  "Panel layout": "Вид панели",
  "B5 Router OS home": "Главная B5 Router OS",
  Observation: "Наблюдение",
  Network: "Сеть",
  "Traffic and protection": "Трафик и защита",
  Administration: "Администрирование",
  "Workstation (preview)": "Рабочая станция (тест)",
  "The panel could not be displayed": "Не удалось показать панель",
  "Check any operation in progress before trying again.":
    "Перед повтором проверьте состояние текущей операции.",
  "Open the classic panel": "Открыть классическую панель",
  "Enter the temporary password again and choose a different password (12–1024 bytes). Then sign in with the new password.":
    "Повторно введите временный пароль и задайте другой пароль длиной от 12 до 1024 байт. Затем войдите с новым паролем.",
  "Invalid update status. Read the installed version again.":
    "Ответ об обновлении некорректен. Заново проверьте установленную версию.",
  "The release differs from the one you approved. Check the console.":
    "Выпуск отличается от подтверждённого. Проверьте состояние с локальной консоли.",
  "Package, API and agent versions differ. Check the console.":
    "Версии пакета, API и агента различаются. Проверьте состояние с локальной консоли.",
  "Cannot verify the update status. Refresh to retry.":
    "Не удалось проверить состояние обновления. Повторите проверку версии.",
  "Automatic checks stopped. Read the status before continuing.":
    "Автопроверка остановлена. Перед продолжением проверьте версию.",
  "Submitting a single request…": "Отправляем запрос…",
  "Stable channel": "Стабильный канал",
  "Only newer stable releases from the project on GitHub can be installed here. RC builds require the installer.":
    "Здесь доступны только более новые стабильные выпуски проекта с GitHub. Для версий RC нужен установщик.",
  "Installed package": "Установленный пакет",
  "Running API and agent": "API и агент",
  "Verify running version": "Сверить работающую версию",
  "Checking replaces the prepared package. Installation is always manual.":
    "При проверке подготовленный пакет заменяется. Установка запускается вручную.",
  "Closing this page will not cancel the router job. Only status reads are repeated.":
    "Закрытие страницы не остановит задание на роутере. Повторяется только чтение состояния.",
  "Package details": "Сведения о пакете",
  "The router checks the one-hour limit and verifies the files again. Sign in again if the session expires.":
    "Роутер проверит часовой срок подготовки и заново сверит файлы. Если сеанс истёк, войдите снова.",
  "I confirm installation of this release": "Подтверждаю установку выпуска",
  "Application updates": "Обновления приложения",
  "Installation is manual. Checking downloads a signed release from GitHub.":
    "Установка только вручную. При проверке загружается подписанный выпуск с GitHub.",
  "No update check yet.": "Проверка ещё не выполнялась.",
  "Checking GitHub Releases…": "Проверяем выпуски GitHub…",
  "Downloading release files…": "Загружаем файлы выпуска…",
  "Checking signatures and compatibility…":
    "Проверяем подписи и совместимость…",
  "This release is up to date.": "Установлена актуальная версия.",
  "Signature and compatibility checks passed.":
    "Подпись и совместимость проверены.",
  "Installing. The panel will reconnect automatically.":
    "Идёт установка. Панель подключится автоматически.",
  "Installation verified. Reload the page for the new interface.":
    "Установка проверена. Перезагрузите страницу для обновления интерфейса.",
  "Recovery pending. Check the console before continuing.":
    "Восстановление не завершено. Проверьте консоль перед продолжением.",
  "Update interrupted. Confirm the running version before retrying.":
    "Обновление прервано. Проверьте работающую версию перед повтором.",
  "Staged release expired. Check again.":
    "Истёк срок проверки выпуска. Запустите проверку снова.",
  "Installation failed. Verify the running version.":
    "Ошибка установки. Проверьте работающую версию.",
  "Release source unavailable or invalid.":
    "Источник выпусков недоступен или вернул некорректный ответ.",
  "Could not download the complete release.":
    "Не удалось загрузить все файлы выпуска.",
  "Release authenticity or compatibility check failed.":
    "Подлинность или совместимость выпуска не подтверждена.",
  "Please wait before retrying.": "Подождите перед повторной попыткой.",
  "Authentication failed.": "Ошибка аутентификации.",
  "Update state changed. Review it again.":
    "Состояние изменилось. Повторно проверьте данные.",
  "Panel unavailable. Reconnecting…":
    "Панель недоступна. Восстанавливаем соединение…",
  "Unknown status": "Неизвестное состояние",
  "Running release": "Установленный выпуск",
  "Release on GitHub": "Выпуск на GitHub",
  "Last change": "Последнее изменение",
  "Signed release details": "Сведения о подписанном выпуске",
  "Check for updates": "Проверить обновления",
  "Install verified release": "Установить проверенный выпуск",
  "Save a backup and verify SSH access first. The panel will stop briefly. Database migrations may prevent downgrades.":
    "Сохраните резервную копию и проверьте доступ по SSH. Панель ненадолго отключится. После миграции базы данных установка старой версии может быть невозможна.",
  "Device names, notes and offline thresholds":
    "Имена, комментарии и пороги отключения устройств",
  "Monitor configuration": "Конфигурация мониторинга",
  "LAN DHCP address pool": "Пул адресов DHCP в LAN",
  "Preview expired or configuration changed. Preview again.":
    "Срок просмотра истёк или настройки изменились. Повторите просмотр.",
  "Verified manifest": "Манифест проверен",
  entries: "записей",
  "Only selected differences will be applied. Credentials, keys and certificates stay local.":
    "Применятся только выбранные отличия. Действующие пароли, ключи и сертификаты останутся на устройстве.",
  differences: "отличий",
  "Blocked by restore policy": "Заблокировано политикой восстановления",
  "Authorize this plan at the local console before applying. Reboot under supervision.":
    "Перед применением разрешите план через локальную консоль. Для перезагрузки нужен контроль на месте.",
  "Re-enter the passwords within five minutes.":
    "Повторно введите пароли в течение пяти минут.",
  "Apply selection and sign out all sessions":
    "Применить выбранное и завершить все сеансы",
  "Discard preview": "Отменить просмотр",
  "Please wait…": "Подождите…",
  "Preview changes": "Предпросмотр изменений",
  "Use 14 or more characters, up to 512 bytes.": "От 14 символов до 512 байт.",
  "Keep this passphrase separately. It cannot be recovered.":
    "Храните этот пароль отдельно. Восстановить его невозможно.",
  "New backup passphrase": "Новый пароль резервной копии",
  "Legacy ZIP without encryption": "Старый формат ZIP без шифрования",
  "Backup passphrase or age identity": "Пароль копии или закрытый ключ age",
  "Check the archive and decryption key.":
    "Проверьте архив и ключ расшифровки.",
  "Interval in hours": "Интервал в часах",
  "Copies to keep": "Количество копий",
  "Storage limit (MiB)": "Лимит хранения (МиБ)",
  "Backup schedule unavailable.": "Расписание недоступно.",
  "Backup schedule verified.": "Расписание сохранено и проверено.",
  "Schedule not confirmed. Check the recipient and refresh.":
    "Расписание не подтверждено. Проверьте ключ получателя и обновите данные.",
  "Credentials require separate transfer.":
    "Для учётных данных нужен отдельный перенос.",
  "Review credentials in this older format.":
    "Проверьте учётные данные в копии старого формата.",
  "Manifest and checksums verified.": "Манифест и контрольные суммы проверены.",
  "Integrity unknown.": "Целостность не подтверждена.",
  "Decryption verified.": "Расшифровка проверена.",
  "Decryption not confirmed.": "Расшифровка не подтверждена.",
  "Activation has not been tested.": "Запуск конфигурации не проверен.",
  "Dependencies to supply or confirm": "Нужно предоставить или подтвердить",
  "Contents and exclusions": "Состав и исключения",
  "Included classes": "Включено",
  "Excluded classes": "Исключено",
  "Rotation failed. Check the directory and receipts.":
    "Не удалось удалить старые копии. Проверьте каталог и записи о проверке.",
  "Protect a readable copy and reserve room for another.":
    "Защитите читаемую копию и оставьте место для следующей.",
  "Storage is full.": "Место закончилось.",
  "Check storage and copy limits.":
    "Проверьте лимиты места и количества копий.",
  "Configuration busy.": "Конфигурация занята.",
  "Encryption required.": "Необходимо шифрование.",
  "Download interrupted.": "Скачивание прервано.",
  "No record": "Нет записи",
  "Some history could not be saved or read.":
    "Не удалось сохранить или прочитать часть истории.",
  "Protected copy unavailable. Rotation stopped.":
    "Защищённая копия недоступна. Удаление старых копий остановлено.",
  "Last completed restore": "Последнее завершённое восстановление",
  "Manual downloads": "Ручное скачивание",
  "Scheduled writes": "Запись по расписанию",
  "Last success": "Последняя успешная попытка",
  "Last failure": "Последняя неудачная попытка",
  "View verification": "Результаты проверки",
  "A manual success records delivery by the server. Check your saved file separately.":
    "При ручном скачивании сервер отмечает успешную отправку. Проверьте сохранённый файл отдельно.",
  "Protected from rotation": "Защищена от удаления",
  "Write verified": "Запись проверена",
  "Unverified file": "Файл не проверен",
  "Recipient fingerprint": "Отпечаток ключа получателя",
  "Recipient verified on": "Дата проверки ключом получателя",
  "Showing the newest 64 copies and the protected copy.":
    "Показаны 64 последние копии и защищённая копия.",
  "Estimating backup…": "Оцениваем размер и состав копии…",
  "Estimated contents for both backup methods":
    "Ожидаемый состав ручной и плановой копий",
  "Backup estimate unavailable.": "Не удалось оценить размер и состав.",
  "Estimated encrypted size": "Оценка размера после шифрования",
  "Free on router": "Свободно на маршрутизаторе",
  "Manual copies go to this browser. Anyone with the passphrase can open the encrypted file.":
    "Браузер получит ручную копию. Расшифровать её сможет любой, кто знает пароль копии.",
  "Refresh estimate": "Обновить оценку",
  "File check failed. Download cancelled.":
    "Файл не прошёл проверку. Скачивание отменено.",
  "Received bytes verified. Check that the file was saved.":
    "Полученные данные проверены. Убедитесь, что файл сохранился.",
  "Schedule changed. Refresh before enabling.":
    "Расписание изменилось. Обновите данные перед включением.",
  "Estimated size exceeds available space or quota.":
    "Ожидаемый размер превышает объём свободного места или квоту.",
  "Keep the private key offline. Confirm a readable copy with snapshot-protect before rotation. Reserve room for two copies.":
    "Храните закрытый ключ отдельно. До удаления старых файлов подтвердите читаемую копию командой snapshot-protect. Оставьте место для двух копий.",
  "Automatic encrypted backups": "Автоматические зашифрованные копии",
  "Latest backup": "Последняя копия",
  "Automatic backup failed.": "Ошибка автоматического копирования.",
  "Enable local schedule": "Включить локальное расписание",
  "Public age recipient": "Открытый ключ получателя age",
  "Use the account controls to change your password or sign out here. Changing the password ends every session.":
    "Для смены пароля или выхода из текущего сеанса используйте меню учётной записи. Смена пароля завершит все сеансы.",
  "Other sessions": "Другие сеансы",
  "No other active sessions.": "Других активных сеансов нет.",
  "Active certificate": "Действующий сертификат",
  "Certificate trial started.": "Началась проверка временного сертификата.",
  "LAN certificate confirmed.": "Сертификат локальной сети подтверждён.",
  "Certificate trial canceled.": "Прежний сертификат возвращён.",
  "Confirm from a new trusted HTTPS connection using the LAN name. Refresh the trial status first.":
    "Обновите данные и подтвердите замену через новое доверенное HTTPS-соединение по имени маршрутизатора в LAN.",
  "Administrator sessions": "Сеансы администратора",
  "Session list unavailable.": "Не удалось получить список сеансов.",
  "Sessions changed. Refresh the list.":
    "Состав сеансов изменился. Обновите список.",
  "Operation denied. Check the password and refresh.":
    "Операция отклонена. Проверьте пароль и обновите данные.",
  "Session settings verified.": "Проверка сеансов выполнена.",
  Session: "Сеанс",
  "This session": "Текущий сеанс",
  "Signed in": "Вход",
  "Last activity": "Последняя активность",
  Expires: "Истекает",
  "Absolute deadline": "Предельное время окончания",
  "Session operation": "Действие с сеансами",
  "Set limits for new logins": "Задать сроки для новых сеансов",
  "End session": "Завершить сеанс",
  "End other sessions": "Завершить другие сеансы",
  "Sign out everywhere, including here":
    "Выйти на всех устройствах, включая это",
  "New logins only. Choose 1 to 720 minutes. Idle time cannot exceed the absolute limit.":
    "Только для новых сеансов. Выберите от 1 до 720 минут. Срок бездействия не должен превышать общий срок.",
  "Idle limit (minutes)": "Допустимое бездействие (мин)",
  "Absolute limit (minutes)": "Максимальная длительность (мин)",
  "Affected browsers must sign in again.":
    "В выбранных браузерах потребуется войти заново.",
  "Check both time limits.": "Проверьте оба срока.",
  "For confirmation only, enter the SHA-256 verified independently via SSH.":
    "Только для подтверждения введите SHA-256, независимо сверенный через SSH.",
  "LAN certificate": "Сертификат локальной сети",
  "LAN certificate unavailable.":
    "Не удалось получить сведения о сертификате LAN.",
  "Change not confirmed. Refresh via the trusted address or SSH tunnel.":
    "Изменение не подтверждено. Обновите данные по доверенному адресу или через SSH-туннель.",
  "Compare SHA-256 with the console before trusting the public certificate. Never enter a password after a browser warning.":
    "Перед добавлением сертификата в доверенные сверьте SHA-256 с консолью. При предупреждении браузера не вводите пароль.",
  "Valid until": "Действует до",
  "Download public certificate": "Скачать публичный сертификат",
  "Certificate validation failed. Check the active fingerprint.":
    "Ошибка проверки сертификата. Сверьте действующий отпечаток.",
  "Staged certificate": "Подготовленный сертификат",
  "Open a new trusted LAN connection and confirm before automatic rollback at":
    "Подтвердите замену через новое доверенное подключение по LAN. Автовозврат в",
  "Changing the certificate can interrupt access. Keep the SSH tunnel open.":
    "При замене сертификата возможна потеря доступа. Оставьте SSH-туннель открытым.",
  "Certificate operation": "Операция с сертификатом",
  "Cancel trial": "Отменить пробную замену",
  "Confirm new certificate": "Подтвердить новый сертификат",
  "Try staged certificate": "Проверить подготовленный сертификат",
  "Try original certificate": "Проверить исходный сертификат",
  "Expired certificate": "Срок действия сертификата истёк",
  "Loading…": "Загрузка…",
  "Boot ID": "Идентификатор загрузки",
  "Read resource sample": "Получить показатели",
  "Read the latest monitoring sample on demand.":
    "Показатели последнего измерения загружаются по запросу.",
  "No current resource sample. Check monitoring and try again.":
    "Нет свежего измерения. Проверьте мониторинг и повторите запрос.",
  "Local authorization": "Локальное разрешение",
  "One action is permitted for five minutes from local authorization. The router checks the permit on submission.":
    "Разрешено одно действие в течение пяти минут с момента выдачи разрешения. Маршрутизатор проверит его при отправке.",
  "Permit expired or settings changed. Refresh and check local authorization.":
    "Разрешение истекло или настройки изменились. Обновите данные и проверьте локальное разрешение.",
  "Waiting for confirmation that no operation is active.":
    "Ожидание подтверждения, что активных операций нет.",
  "Changing the host name leaves DNS and the certificate unchanged.":
    "Смена имени устройства не изменит DNS и сертификат.",
  "An incorrect clock can interrupt HTTPS access.":
    "Неверное время может нарушить доступ по HTTPS.",
  Locked: "Заблокировано",
  Permitted: "Разрешено",
  "System status": "Состояние системы",
  "Host name": "Имя устройства",
  "Time zone": "Часовой пояс",
  Reboot: "Перезагрузить",
  "Reconnected after reboot.": "Соединение восстановлено после перезагрузки.",
  "Reboot was canceled or failed.": "Перезагрузка отменена или не удалась.",
  "Unable to read system status.": "Не удалось получить состояние системы.",
  "Could not confirm a new boot. Check the console.":
    "Не удалось подтвердить новую загрузку. Проверьте консоль.",
  "Restore failed. Check the console.":
    "Восстановление не удалось. Проверьте консоль.",
  "Previous setting restored.": "Восстановлено предыдущее значение.",
  "System busy or state changed. Reload before retrying.":
    "Система занята или состояние изменилось. Обновите данные.",
  "Invalid system setting.": "Недопустимый параметр системы.",
  "Request denied or unavailable. Check authorization and refresh.":
    "Запрос отклонён или недоступен. Проверьте разрешение и обновите данные.",
  "Waiting for the router to restart…": "Ожидание перезагрузки маршрутизатора…",
  "Setting verified.": "Новое значение подтверждено.",
  "Outcome unknown. Refresh before retrying.":
    "Результат неизвестен. Обновите данные перед повтором.",
  Agent: "Агент",
  Kernel: "Ядро",
  "Debian maintenance": "Обслуживание Debian",
  "Security updates available": "Доступно обновлений безопасности",
  "Installed at latest indexed security version":
    "Установлена последняя версия из индекса безопасности",
  "Security index age (hours)": "Возраст индекса безопасности (ч)",
  "APT or dpkg lock held": "APT или dpkg удерживает блокировку",
  "Incomplete package state": "Есть незавершённые операции с пакетами",
  "Under 256 MiB free on /, /var or /boot":
    "На /, /var или /boot свободно меньше 256 МиБ",
  "Reboot requested by packages": "Пакеты запросили перезагрузку",
  "Local indexes only. Check Debian updates in a terminal. Updating the router app does not upgrade Debian.":
    "Только локальные индексы. Проверяйте обновления Debian в терминале. Обновление приложения не обновляет Debian.",
  "Updates in local APT index": "Обновления по локальным данным APT",
  "Router time": "Время маршрутизатора",
  "Clock synchronized": "Время синхронизировано",
  "Clock not synchronized": "Время не синхронизировано",
  "Pending operation. System changes and reboot are blocked.":
    "Есть незавершённая операция. Изменения системы и перезагрузка заблокированы.",
  "Read only. Each change requires a local one-time permit and the administrator password.":
    "Только просмотр. Для каждого изменения нужны локальное разовое разрешение и пароль администратора.",
  "All connections including SSH will drop. Check console access before rebooting.":
    "Все соединения, включая SSH, прервутся. Перед перезагрузкой проверьте доступ к консоли.",
  "I confirm this operation": "Подтверждаю операцию",
  "Service journal": "Журнал служб",
  "Current boot, newest first. Up to 150 events. Only time, priority and a general reason are shown. Follow refreshes the latest page every five seconds, up to 60 times.":
    "До 150 событий с момента загрузки, начиная с последних. Показаны время, приоритет и общая причина. Автообновление запрашивает первую страницу каждые пять секунд, до 60 раз.",
  "Service or process failed": "Сбой службы или процесса",
  "Authentication or permission error": "Ошибка авторизации или прав доступа",
  "TLS or certificate error": "Ошибка TLS или сертификата",
  "Other event": "Прочее событие",
  "Journal unavailable. Try again.": "Журнал недоступен. Повторите запрос.",
  "Diagnostic tools": "Инструменты диагностики",
  "Failure report": "Отчёт о сбое",
  "Service states and up to 80 warnings or errors from the last 24 hours of this boot. The JSON file contains categories and revision numbers. Keep the download private.":
    "Состояние служб и до 80 предупреждений и ошибок за последние сутки с момента запуска. Файл JSON содержит категории событий и номера ревизий. Храните его в закрытом месте.",
  "Journal changed. Read the newest events again.":
    "Журнал изменился. Откройте свежие записи заново.",
  "Wait two seconds before reading again.":
    "Подождите две секунды перед повторным запросом.",
  "Errors and above": "Ошибки и более важные",
  "Warnings and above": "Предупреждения и более важные",
  "Info and above": "Информационные и более важные",
  "Events per page": "Записей на странице",
  "Stop following": "Остановить обновление",
  "Read latest": "Последние записи",
  "Follow journal": "Включить автообновление",
  "Save this page": "Скачать страницу",
  "Following journal": "Журнал обновляется",
  "Current configuration revision": "Текущая ревизия конфигурации",
  "Partial report. Some events or context are missing.":
    "Неполный отчёт. Часть событий или сведений недоступна.",
  "Recent revision changes for comparison":
    "Недавние изменения ревизии для сравнения",
  "15 minutes": "15 минут",
  "1 hour": "1 час",
  Service: "Служба",
  Timeout: "Тайм-аут",
  "Lab unavailable. Reload to check again.":
    "Стенд недоступен. Обновите страницу для повторной проверки.",
  "Capture expired.": "Файл удалён или срок скачивания истёк.",
  "Capture downloaded. Delete the local copy after use.":
    "Файл скачан. Удалите локальную копию после проверки.",
  "Confirmation failed.": "Подтвердить операцию не удалось.",
  "Measurement canceled.": "Измерение отменено.",
  "Isolated measurements": "Изолированные измерения",
  "Only isolated loopback (lo). This measures the local stack and adds CPU load. It does not measure internet speed.":
    "Тест идёт на изолированном интерфейсе lo. Он показывает скорость локального стека и увеличивает нагрузку на процессор. Скорость интернета здесь не измеряется.",
  "The optional lab is off. Start it locally and reload.":
    "Стенд выключен. Запустите службу локально и обновите страницу.",
  "Test address": "Тестовый адрес",
  Direction: "Направление",
  "Client to server": "От клиента к серверу",
  "Server to client": "От сервера к клиенту",
  "Eight synthetic packets, up to 920 bytes. Private download once within 30 seconds. Do not share the file.":
    "Восемь синтетических пакетов, до 920 байт. Файл можно скачать один раз за 30 секунд. Не передавайте его другим.",
  "One temporary server on port 5201. Target 2 Mbit/s for 2 seconds. Result is receiver throughput.":
    "Временный сервер на порту 5201. Задан поток 2 Мбит/с на 2 секунды. Результат измеряется на приёмнике.",
  "Confirm capture": "Подтвердить захват",
  "Start test": "Запустить тест",
  "Download PCAP": "Скачать PCAP",
  "Network checks": "Проверки сети",
  "WAN observation": "Состояние WAN",
  "Manual WAN check": "Ручная проверка WAN",
  "Refresh WAN observation": "Обновить состояние WAN",
  "Connection checks": "Диагностика подключения",
  "Back to Internet settings": "К настройкам интернета",
  "Back to checks": "К выбору проверки",
  "Received in this browser": "Получено в браузере",
  "Refresh targets": "Обновить цели",
  "The router reads its WAN interface every 30 seconds. A link alone does not confirm internet access.":
    "Панель читает состояние WAN на роутере каждые 30 секунд. Наличие линка ещё не подтверждает доступ в интернет.",
  "This checks the router’s path. Client connectivity must be checked separately.":
    "Проверяется путь с роутера. Связь с клиента нужно проверить отдельно.",
  "Check the listed resolvers. A DNS failure alone does not establish a link failure.":
    "Проверьте указанные DNS-серверы. Ошибка DNS сама по себе не доказывает обрыв линии.",
  "Checks run on the router using the selected path. They do not measure traffic forwarded from a client.":
    "Роутер выполняет проверку по выбранному пути. Пересылка трафика клиента здесь не проверяется.",
  "The selected resolver did not return a usable DNS answer. Verify the name and record type.":
    "Выбранный сервер не дал подходящего ответа DNS. Проверьте имя и тип записи.",
  "The TCP connection to this address and port failed. Check the service and its path.":
    "Не удалось подключиться по TCP к этому адресу и порту. Проверьте службу и путь к ней.",
  "The target did not answer ICMP. It may filter these packets.":
    "Цель не ответила на ICMP. Возможна фильтрация этих пакетов.",
  "The check expired before the result could be confirmed.":
    "Время проверки истекло. Подтвердить результат не удалось.",
  "This check could not run. Verify the selected path and tool on the router.":
    "Проверку выполнить не удалось. Проверьте выбранный путь и наличие утилиты на роутере.",
  "The router lists local UARTs. Reading the list does not open a port or test the cable.":
    "Список UART получен от роутера. При чтении списка порты не открываются, кабель не проверяется.",
  canceled: "Отменено",
  invalid: "Некорректная проверка",
  Operation: "Операция",
  "Path and destination": "Путь и адрес",
  "Run check": "Запустить проверку",
  "Route lookup": "Поиск маршрута",
  "TCP connection": "Подключение TCP",
  "Connection tracking": "Таблица соединений",
  Packets: "Пакеты",
  "One check at a time. Only approved endpoints are available. Maximum duration is eight seconds.":
    "Одновременно выполняется одна проверка по разрешённому адресу. Максимальное время — восемь секунд.",
  "No matching endpoint in the server allowlist.":
    "В списке разрешённых целей нет подходящего адреса.",
  "Another check is running or the rate limit was reached.":
    "Проверка уже выполняется или сработало ограничение частоты.",
  "Check the selected target and reload.":
    "Проверьте выбранный адрес и обновите страницу.",
  "Results are shown for the current selection only.":
    "Здесь появится результат выбранной проверки.",
  Canceled: "Отменено",
  "Diagnostic unavailable": "Проверка недоступна",
  "Running…": "Выполняется…",
  "Unable to load allowed targets.":
    "Не удалось получить список разрешённых целей.",
  icmp_failed: "Нет ответов ICMP",
  dns_failed: "Ошибка DNS",
  transport_failed: "Нет соединения",
  timeout: "Истекло время ожидания",
  incomplete: "Маршрут не подтверждён",
  partial: "Часть ответов потеряна",
  local: "На роутере",
  ok: "Успешно",
  "wan-vlan": "WAN VLAN",
  management: "Управление",
  Containers: "Контейнеры",
  Refresh: "Обновить",
  "Refresh container status": "Обновить статус контейнеров",
  "Separate sign-in": "Отдельный вход",
  "Open Portainer": "Открыть Portainer",
  "On this device, forward the port over SSH. Replace user and router with your SSH account and address. Verify the Portainer certificate before signing in.":
    "На этом устройстве откройте туннель. Замените user и router на имя пользователя и адрес SSH. Перед входом сверьте сертификат Portainer.",
  "Only this device can use the tunnel. Keep it open while working in Portainer.":
    "Туннель доступен только на этом устройстве. Оставьте его открытым на время работы.",
  "Current status required. Check Docker, the socket, the network profile and local ports.":
    "Для перехода нужны свежие данные. Проверьте Docker, сокет, сетевой профиль и локальные порты.",
  "Last known state": "Последние известные данные",
  "Read only. Installation and management require a separate administrator session.":
    "Только просмотр. Для установки и управления нужен отдельный сеанс администратора.",
  "Check manually": "Нужна ручная проверка",
  "Not detected": "Нет",
  "Local listener": "Слушает на локальном адресе",
  "Matches installer": "Совпадает с установщиком",
  "Unit not found": "Служба не найдена",
  "Network profile": "Сетевой профиль",
  "Unix socket": "Сокет Unix",
  "The installer leaves NAT and forwarding to the router. File checks cannot verify runtime overrides.":
    "Маршрутизатор управляет NAT и пересылкой пакетов. Проверка файла не учитывает отдельные параметры запуска.",
  "Forward local port 19443 over SSH to 127.0.0.1 port 9443 on the router. Verify the certificate before signing in.":
    "Перенаправьте локальный порт 19443 через SSH на адрес 127.0.0.1 и порт 9443 маршрутизатора. Перед входом проверьте сертификат.",
  "Open via SSH tunnel": "Открыть через SSH-туннель",
  "The link requires a local Portainer listener and the project profile. Check ports 8000, 9000 and 9443 for conflicts.":
    "Для ссылки нужны локальный Portainer и профиль проекта. Проверьте конфликты портов 8000, 9000 и 9443.",
  "Connection failed. Check the broker, certificate and account.":
    "Не удалось подключиться. Проверьте брокер, сертификат и учётную запись.",
  "Connection verified. No settings saved.":
    "Подключение проверено. Настройки не сохранены.",
  "Refresh MQTT": "Обновить статус MQTT",
  "Profile saved. Check publication separately.":
    "Профиль сохранён. Проверьте результат публикации отдельно.",
  "Status publication": "Публикация состояния",
  "No publication confirmed": "Нет подтверждённых публикаций",
  "Status unavailable": "Статус недоступен",
  "Status topic": "Тема состояния",
  "Availability topic": "Тема доступности",
  "A broker acknowledgement does not confirm processing by Home Assistant.":
    "Брокер подтверждает приём сообщения. Обработку в Home Assistant проверьте отдельно.",
  "Use 1–23 letters A–Z, digits, hyphens or underscores for the client ID.":
    "Для ID клиента используйте от 1 до 23 символов из латинских букв, цифр, дефисов и подчёркиваний.",
  "Use a topic prefix without wildcards or the reserved homeassistant root.":
    "Исключите подстановочные знаки и зарезервированный корень homeassistant из префикса тем.",
  "Use a private IP on port 1883 without a CA, or choose TLS.":
    "Укажите частный IP с портом 1883 без сертификата или выберите TLS.",
  "Enter one CA certificate in PEM format without a private key.":
    "Укажите один сертификат CA в формате PEM без закрытого ключа.",
  "Enter both broker credentials for this endpoint.":
    "Для этого адреса нужны логин и пароль брокера.",
  restore_failed: "Не удалось восстановить профиль",
  "No broker configured": "Брокер не настроен",
  "Last publication": "Последняя публикация",
  "Broker settings": "Настройки брокера",
  "Broker URI": "Адрес брокера",
  "Client ID": "Идентификатор клиента",
  "Topic prefix": "Префикс тем",
  "Broker username": "Логин брокера",
  "Broker password": "Пароль брокера",
  "Trusted CA certificate (PEM, optional)":
    "Доверенный корневой сертификат (PEM, необязательно)",
  "Use TLS on port 8883 or 8884. A new broker or CA requires fresh credentials.":
    "Используйте TLS на порту 8883 или 8884. При смене брокера или сертификата заново укажите логин и пароль.",
  "Allow unencrypted MQTT to a private IP on port 1883. Anyone monitoring this link can read the password.":
    "Разрешить MQTT без шифрования на частный IP, порт 1883. При перехвате трафика будет виден пароль.",
  "Keep the client ID stable to preserve the same five entities.":
    "Сохраните идентификатор клиента, чтобы сохранить те же пять сущностей.",
  "Publish router status": "Публиковать состояние роутера",
  "The connection test uses a temporary client ID and publishes nothing. Re-enter passwords before saving.":
    "Проверка использует временный идентификатор без публикаций. Перед сохранением снова введите пароли.",
  "Test connection": "Проверить подключение",
  connection_failed: "Ошибка подключения",
  publish_failed: "Ошибка публикации",
  discovery_failed: "Ошибка отправки Discovery",
  online: "В сети",
  "Settings changed. Reopen the editor.":
    "Настройки изменились. Откройте редактор заново.",
  "Check the settings and try again.":
    "Проверьте параметры и повторите попытку.",
  "This record already exists.": "Такая запись уже существует.",
  "Enter new credentials for this endpoint.":
    "Введите данные доступа для нового адреса.",
  "Profile limit reached.": "Достигнут лимит профилей.",
  "Settings saved.": "Настройки сохранены.",
  "Manual configuration is read-only.":
    "Действует ручная конфигурация. Редактирование в панели отключено.",
  "Publish up to six DNS records. Only enabled profiles send requests.":
    "Можно добавить до шести записей DNS. Запросы отправляют только включённые профили.",
  "Check the profile ID and the full DNS name.":
    "Проверьте идентификатор профиля и полное доменное имя.",
  "Use HTTPS without credentials or a port. Use /nic/update for updates and / or /ip for address checks.":
    "Укажите HTTPS без данных доступа и порта. Путь обновления /nic/update, проверки адреса / или /ip.",
  "Check the outgoing interface.": "Проверьте исходящий интерфейс.",
  "DynDNS2 needs A and at least 300 seconds.":
    "Для DynDNS2 нужна запись A и интервал от 300 секунд.",
  "Enter both provider credentials for this endpoint.":
    "Для этого адреса нужны логин и пароль провайдера.",
  "Refresh DDNS": "Обновить статус DDNS",
  "Checking saved settings…": "Сверяем сохранённые настройки…",
  "Profile removed. The provider record remains.":
    "Профиль удалён. Запись у провайдера сохранена.",
  "Profile saved. Check the provider result separately.":
    "Профиль сохранён. Проверьте результат у провайдера отдельно.",
  "Deleting the profile leaves the DNS record at the provider.":
    "После удаления профиля DNS-запись останется у провайдера.",
  "The first save starts the service and enables it on boot. Only enabled records are sent.":
    "Первое сохранение запускает службу и включает её автозапуск. Отправляются только включённые записи.",
  "Automatic updates paused. Check the provider response and credentials.":
    "Автоматические обновления приостановлены. Проверьте ответ провайдера и данные доступа.",
  seconds: "с",
  "Provider result": "Результат у провайдера",
  "Observed address": "Обнаруженный адрес",
  state_write_failed: "Не удалось сохранить результат проверки",
  "Published address": "Опубликованный адрес",
  "Last update": "Последнее обновление",
  "Next retry": "Следующий повтор",
  "Add record": "Добавить запись",
  "Delete record": "Удалить запись",
  "DNS record": "Запись DNS",
  "Profile ID": "Идентификатор профиля",
  "Provider protocol": "Протокол провайдера",
  "Record type": "Тип записи",
  "Update URL": "Адрес обновления",
  "External IP check URL (optional)":
    "Сервис проверки внешнего IP (необязательно)",
  "Interval (seconds)": "Интервал в секундах",
  "Provider login": "Логин провайдера",
  "Provider password": "Пароль провайдера",
  "Use dual stack only if supported. Leave the IP check URL empty to use the interface address.":
    "Выбирайте A / AAAA только при поддержке провайдером. Для адреса интерфейса оставьте поле проверки IP пустым.",
  "Leave both credential fields empty to keep them for the same endpoint.":
    "Чтобы сохранить данные доступа для прежнего адреса, оставьте оба поля пустыми.",
  "Allow publication of private addresses":
    "Разрешить публикацию частных адресов",
  "Enable updates": "Включить обновления",
  address_source_error: "Ошибка проверки внешнего адреса",
  provider_rejected: "Провайдер отклонил обновление",
  provider_http_error: "Ошибка HTTP у провайдера",
  provider_transport_error: "Сбой соединения с провайдером",
  rate_limited: "Достигнут лимит запросов",
  authentication_failed: "Ошибка входа",
  provider_unavailable: "Провайдер недоступен",
  invalid_provider_response: "Недопустимый ответ провайдера",
  no_interface_address: "Нет подходящего адреса",
  multiple_interface_addresses: "Обнаружено несколько адресов",
  interface_unavailable: "Интерфейс недоступен",
  updated: "Обновлено",
  unchanged: "Без изменений",
  pending: "Ожидание",
  error: "Ошибка",
  "Last sampled service status": "Последний снимок служб",
  Status: "Состояние",
  Journal: "Журнал",
  "Select a service": "Выберите службу",
  "The selected service is not available in this journal.":
    "Выбранная служба недоступна в этом журнале.",
  "Refresh services": "Обновить службы",
  "Last service reading": "Последний ответ systemd",
  "Applying service operation…": "Выполняется действие со службой…",
  "Filter services": "Поиск по службам и связям",
  "No matching services.": "Подходящих служб нет.",
  "Service control": "Управление службами",
  "Only the connectivity monitor can be changed here. Network and management services are protected.":
    "Здесь можно управлять только монитором доступности. Сетевые службы и службы управления защищены.",
  "Service status unavailable. Retrying…":
    "Состояние служб недоступно. Повторяем запрос…",
  "Reading service state…": "Чтение состояния служб…",
  "Connectivity monitor": "Монитор доступности",
  Start: "Запустить",
  Stop: "Остановить",
  Restart: "Перезапустить",
  "Enable on boot": "Включить автозапуск",
  "Disable on boot": "Отключить автозапуск",
  "Check the administrator password.": "Проверьте пароль администратора.",
  "Service operation in progress.": "Уже выполняется операция со службой.",
  "Service state changed. Select the operation again.":
    "Состояние службы изменилось. Выберите действие заново.",
  "This service is protected.": "Эта служба защищена.",
  "Operation failed. Previous state restored.":
    "Операция не удалась. Прежнее состояние восстановлено.",
  "Could not restore the service. Check its state before retrying.":
    "Не удалось восстановить службу. Проверьте её перед повтором.",
  "Service result unknown. Check the current state.":
    "Результат операции неизвестен. Проверьте текущее состояние.",
  "Service state changed since the last action.":
    "После операции состояние службы изменилось.",
  "Service state verified.": "Состояние службы проверено.",
  Yes: "Да",
  No: "Нет",
  Installed: "Установлена",
  "On boot": "Автозапуск",
  Active: "Работает",
  "Related services": "Связанные службы",
  "Read only": "Только просмотр",
  "This changes the next boot only.":
    "Настройка действует со следующей загрузки.",
  "Configured checks will resume.": "Запланированные проверки возобновятся.",
  "Checks will pause. Saved history will remain available on disk.":
    "Проверки приостановятся. История сохранится на диске.",
  "Confirm operation": "Подтвердить действие",
  disabled: "отключён",
  enabled: "включён",
  transient: "временная",
  masked: "заблокирован",
  static: "статический",
  generated: "создан автоматически",
  indirect: "косвенный",
  "Connectivity checks": "Проверки доступности",
  "Edit targets": "Изменить цели",
  "LAN history": "История LAN",
  "Resources and rates": "Ресурсы и скорости",
  "Start, UTC": "Начало, UTC",
  "End, UTC (exclusive)": "Конец, UTC (не включая)",
  "Bucket width": "Интервал",
  "{seconds} s": "{seconds} с",
  "Measured volume": "Измеренный объём за период",
  "Mean rate in the selected interval":
    "Средняя скорость в выбранном интервале",
  "Saving monitor settings…": "Сохраняем настройки мониторинга…",
  "Checking saved targets…": "Проверяем сохранённые цели…",
  "Save not confirmed. Check the current targets before editing again.":
    "Сохранение не подтверждено. Перед повторным редактированием проверьте текущие цели.",
  "Monitor settings saved.": "Настройки мониторинга сохранены.",
  "Configuration changed. Cancel and reopen the editor.":
    "Настройки уже изменились. Отмените правки и откройте редактор снова.",
  "Check target names, destinations, paths and allowed ports.":
    "Проверьте имена целей, адреса, пути и разрешённые порты.",
  "Could not save monitor settings.":
    "Не удалось сохранить настройки мониторинга.",
  "Monitor unavailable. Retrying…": "Монитор недоступен. Повторяем запрос…",
  "Loading checks…": "Загрузка проверок…",
  "Managed by the local configuration file.":
    "Настройки заданы локальным файлом.",
  "Interval (s)": "Интервал (с)",
  "Timeout (s)": "Тайм-аут (с)",
  "Timed out": "Истёк тайм-аут",
  Latency: "Задержка",
  Jitter: "Джиттер",
  "Failed checks": "Доля ошибок",
  Timeouts: "Тайм-ауты",
  "Monitor settings": "Настройки мониторинга",
  "Apply settings": "Применить настройки",
  "Outages and path changes": "Отказы и переключения путей",
  "Some switch records are unavailable.":
    "Часть истории переключений недоступна.",
  "Event type": "Тип события",
  "All events": "Все события",
  "Target, path or ID": "Цель, путь или ID",
  "Export events": "Экспорт событий",
  "No matching events.": "Подходящих событий нет.",
  "WAN ports 80, 443, 853 or 8443. DNS uses port 53. LAN allows private IP echo only. Local allows TCP 127.0.0.1:11080.":
    "Порты WAN — 80, 443, 853 и 8443. Для DNS используйте порт 53. В LAN доступен только ICMP по частному IP, локально только TCP 127.0.0.1:11080.",
  "Target name": "Имя цели",
  Path: "Путь",
  Probe: "Проба",
  "Host or IP": "Узел или IP",
  "Host and port": "Узел и порт",
  "TLS name": "Имя TLS",
  "DNS query": "Запрос DNS",
  "Remove target": "Удалить цель",
  "Add target": "Добавить цель",
  Available: "Доступно",
  "DNS failure": "Ошибка DNS",
  "Connection failed": "Ошибка подключения",
  "Echo failed": "Нет ответа ICMP",
  "TLS verification failed": "Ошибка проверки TLS",
  "HTTP failure": "Ошибка HTTP",
  "Path denied": "Путь запрещён",
  "Path unavailable": "Путь недоступен",
  "Backup activated": "Включён резерв",
  "Preferred path restored": "Основной путь восстановлен",
  "No confirmed path": "Нет проверенного пути",
  "Path confirmed": "Путь подтверждён",
  Outage: "Отказ",
  Recovered: "Восстановление",
  "Path change": "Переключение",
  "Last hour": "Последний час",
  "24 hours": "24 часа",
  "7 days": "7 дней",
  "90 days": "90 дней",
  "365 days": "365 дней",
  "LAN traffic history": "История трафика LAN",
  Period: "Период",
  "History ends at the last saved sample.":
    "История заканчивается последним сохранённым измерением.",
  "History unavailable. Try a shorter period.":
    "История недоступна. Выберите более короткий период.",
  GB: "ГБ",
  MB: "МБ",
  kB: "кБ",
  B: "Б",
  "Partial coverage. Totals include measured bytes only. Gaps are not zero.":
    "Есть пропуски. В итогах учтены только измеренные байты. Пропуски не означают нулевой трафик.",
  "Some sources are omitted. Use a shorter period.":
    "Часть источников скрыта. Сократите период.",
  Segments: "Сегменты",
  "Devices and addresses": "Устройства и адреса",
  "LAN prefix": "Префикс LAN",
  "Device or IP": "Устройство или IP",
  "No attributed traffic in this period.":
    "За этот период нет данных по адресам.",
  "Only confirmed addresses share a device ID. One device may have several IPs.":
    "По ID объединены только подтверждённые адреса. У одного устройства может быть несколько IP.",
  "Mbit/s": "Мбит/с",
  "kbit/s": "кбит/с",
  "bit/s": "бит/с",
  "LAN download and upload in bits per second":
    "Загрузка и отправка в LAN, бит/с",
  "Inspect interval": "Выбрать интервал",
  "Observed WAN link uptime": "Непрерывная связь WAN по наблюдениям",
  "At least {seconds} s": "Не менее {seconds} с",
  Duplex: "Дуплекс",
  "Full duplex": "Полный дуплекс",
  "Half duplex": "Полудуплекс",
  "Errors RX / TX": "Ошибки RX / TX",
  "Drops RX / TX": "Потери RX / TX",
  "Rules changed. Reopen the profile before applying.":
    "Правила изменились. Перед применением откройте профиль заново.",
  "The local proxy sees the connecting IP and the name supplied by the client. IP-only requests use CIDR rules or the default. Choose block to deny unknown destinations.":
    "Локальный прокси видит IP подключившегося клиента и переданное им имя. Для запросов по IP действуют правила CIDR и маршрут по умолчанию. Выберите block, чтобы запретить неизвестные назначения.",
  "Device IP or zone CIDR (optional)":
    "IP устройства или CIDR зоны (необязательно)",
  Domains: "Домены",
  "Use a domain name in ASCII.": "Введите доменное имя в ASCII.",
  "This domain is repeated.": "Домен указан повторно.",
  "Use up to 128 domains.": "Допускается до 128 доменов.",
  "The list exceeds 8192 bytes.": "Список превышает 8192 байта.",
  "Change not confirmed. Check Zapret status before trying again.":
    "Изменение не подтверждено. Перед новой попыткой проверьте состояние Zapret.",
  "The current Zapret settings differ from the reply.":
    "Текущие настройки Zapret отличаются от ответа на запись.",
  "Stopping removes interception and automatic startup.":
    "При остановке прекратится перехват трафика и отключится автозапуск.",
  "Starting changes forwarded traffic and enables automatic startup.":
    "Запуск изменит обработку транзитного трафика и включит автозапуск.",
  "Applying restarts Zapret and may interrupt traffic. Automatic startup stays unchanged.":
    "Применение перезапустит Zapret и может прервать передачу трафика. Настройка автозапуска сохранится.",
  "Saved settings take effect next time Zapret starts. Automatic startup stays unchanged.":
    "Настройки вступят в силу при следующем запуске Zapret. Настройка автозапуска сохранится.",
  "Check the last reading before editing.": "Перед изменением обновите данные.",
  "The counter resets on restart. A queued packet may pass unchanged.":
    "При перезапуске счётчик обнуляется. Пакет может пройти очередь без изменений.",
  "Last observed revision": "Последняя полученная ревизия",
  "Saved exclusions": "Сохранено исключений",
  "TCP only leaves UDP traffic unprocessed.":
    "В режиме «Только TCP» служба не обрабатывает UDP.",
  "Review traffic profile": "Проверить профиль",
  "Review exclusions": "Проверить исключения",
  "Finish the current edit before changing other settings.":
    "Завершите правку, чтобы изменить другие настройки.",
  "Discard Zapret edits": "Отменить правки Zapret",
  "This clears all saved exclusions.":
    "Все сохранённые исключения будут удалены.",
  "Confirm start": "Подтвердить запуск",
  "Confirm stop": "Подтвердить остановку",
  "Zapret changed. Reload before editing.":
    "Настройки Zapret изменились. Обновите состояние.",
  "Another configuration change is running.":
    "Уже выполняется другое изменение настроек.",
  "Check the profile and the list of unique domains.":
    "Проверьте профиль и список доменов без повторов.",
  "Check the managed interfaces and forwarding rules.":
    "Проверьте назначение интерфейсов и правила пересылки.",
  "Change failed. The previous Zapret state was restored.":
    "Изменение не удалось. Предыдущее состояние Zapret восстановлено.",
  "Recovery failed. Check the service from the console.":
    "Восстановление не удалось. Проверьте службу через консоль.",
  "If status remains unavailable, check the service and rules from the console.":
    "Если данные остаются недоступны, проверьте службу и правила с локальной консоли.",
  "Zapret status unavailable.": "Не удалось получить состояние Zapret.",
  "Reload Zapret status": "Обновить состояние Zapret",
  "Checking Zapret…": "Проверка Zapret…",
  "Zapret change verified.": "Изменение Zapret проверено.",
  Running: "Работает",
  Stopped: "Остановлена",
  "Starts at boot": "Автозапуск включён",
  "Boot start disabled": "Автозапуск выключен",
  "Queue 62232": "Очередь 62232",
  "queued packets": "пакетов направлено в очередь",
  "Zapret settings": "Настройки Zapret",
  "Traffic profile": "Профиль трафика",
  "Apply traffic profile": "Применить профиль трафика",
  "Excluded domains, one per line. Prefix ^ for an exact name.":
    "Исключения по одному домену в строке. Знак ^ в начале задаёт точное совпадение.",
  "Save exclusions": "Сохранить исключения",
  "Enabling changes forwarded traffic and starts Zapret at boot. Editing active settings restarts the service.":
    "Включение меняет обработку транзитного трафика и добавляет Zapret в автозапуск. Изменение активных настроек перезапускает службу.",
  "Disable Zapret": "Отключить Zapret",
  "I approve interception on this LAN and WAN.":
    "Разрешаю перехват для указанных LAN и WAN.",
  "Enable Zapret": "Включить Zapret",
  Transport: "Транспорт",
  "Preview source IP": "IP источника для проверки",
  "Preview transport": "Протокол для проверки",
  "No rule matched.": "Ни одно правило не подошло.",
  "No DNS lookup": "Без запроса DNS",
  "Local DNS for names": "Локальный DNS для имён",
  "Name sent to the proxy": "Имя передаётся прокси",
  "Batch HTTPS checks": "Групповая проверка HTTPS",
  "Select up to 32 servers. Two checks run at a time.":
    "Выберите до 32 серверов. Одновременно проверяются два.",
  "Cancel checks": "Отменить проверки",
  "Check selected servers": "Проверить выбранные серверы",
  Queued: "В очереди",
  "Unable to read check results.": "Не удалось получить результаты проверок.",
  "Passed in batch": "Успешно в группе проверок",
  "Failed in batch": "Безуспешно в группе проверок",
  "Selected member": "Выбранный участник",
  "Save schedule": "Сохранить расписание",
  "Interval in minutes (0 disables scheduling)":
    "Интервал в минутах (0 отключает расписание)",
  "Save the HTTPS URL privately for refreshes":
    "Сохранить HTTPS-адрес в закрытом хранилище для обновлений",
  "Use the operator-pinned internal HTTPS source":
    "Использовать внутренний HTTPS-источник, заданный администратором ОС",
  "Refresh subscription now": "Обновить подписку сейчас",
  "Next attempt": "Следующая попытка",
  "Last attempt": "Последняя попытка",
  "Current interval in minutes": "Текущий интервал в минутах",
  "Public HTTPS": "Публичный HTTPS",
  "Pinned internal HTTPS": "Внутренний HTTPS с привязкой к адресу",
  "Subscription updates": "Обновления подписки",
  "Wait ten seconds between refreshes.":
    "Подождите десять секунд между обновлениями.",
  "Cannot check active profile dependencies.":
    "Не удалось проверить зависимости активного профиля.",
  "Remove this server from the active profile before replacing or deleting it.":
    "Перед заменой или удалением исключите сервер из активного профиля.",
  "Paste one VLESS or Hysteria2 link, a list, Base64 or a public HTTPS URL. Only the selected source is replaced.":
    "Вставьте ссылку VLESS или Hysteria2, список, Base64 или публичный HTTPS-адрес. Заменяется только выбранный источник.",
  "Replace selected source": "Заменить выбранный источник",
  "Remove this entry from the saved list?":
    "Удалить запись из сохранённого списка?",
  "Remove server": "Удалить сервер",
  "Remove source": "Удалить источник",
  "Source label (optional)": "Метка источника (необязательно)",
  "Add a new source": "Добавить источник",
  "Subscription source": "Источник подписки",
  "Start a new draft": "Создать новый черновик",
  "Discard JSON": "Отменить ввод JSON",
  "Import into form": "Загрузить в форму",
  "Advanced JSON": "Расширенный режим JSON",
  "Use unique lowercase group names, 1\u201316 members per group and up to 16 different servers.":
    "Используйте уникальные имена из строчных латинских букв, цифр и дефиса. Первый символ — буква. В каждой группе от 1 до 16 участников. Всего до 16 разных серверов.",
  "Invalid domain": "Некорректный домен",
  "Preview domain": "Проверить домен без подключения",
  "Add domain rule": "Добавить правило домена",
  "Remove rule": "Удалить правило",
  "Rule destination": "Действие правила",
  "Domain name": "Домен",
  "Match type": "Тип совпадения",
  "Domain rule": "Правило домена",
  "First match wins. Exact matches one domain. Suffix also includes subdomains.":
    "Срабатывает первое совпадение. exact учитывает только указанный домен, suffix включает и поддомены.",
  "Default destination": "Действие по умолчанию",
  "Add group": "Добавить группу",
  "Remove group": "Удалить группу",
  "Active member": "Активный сервер",
  "Group name": "Имя группы",
  "Server group": "Группа серверов",
  "Import servers to create groups.":
    "Для создания групп импортируйте серверы.",
  "Server groups": "Группы серверов",
  "Last observed state. Use Refresh counters to check the current time window and addresses.":
    "Показано последнее полученное состояние. Нажмите «Обновить счётчики», чтобы проверить текущий интервал и адреса.",
  "Routing policies": "Политики маршрутизации",
  "Observed routing policies": "Фактические пути, метки, таблицы и счётчики",
  "Could not verify routing policies.":
    "Не удалось проверить политики маршрутизации.",
  "Refresh paths": "Обновить пути",
  "New flow matches": "Совпадений для новых соединений",
  "No routing policies configured.": "Политики маршрутизации не заданы.",
  "The lowest priority number wins. Use one alternate gateway per IP family on the active WAN. Fallback follows local neighbor failure.":
    "Меньший номер означает более высокий приоритет. Для IPv4 и IPv6 можно задать по одному дополнительному шлюзу на активном WAN. Резервное действие срабатывает при потере связи с самим шлюзом.",
  "Changes or gateway failure can redirect or interrupt existing connections. Local networks are excluded.":
    "Изменение правил или отказ шлюза могут перенаправить или прервать текущие соединения. Локальные сети исключены.",
  "Path rule": "Правило выбора пути",
  "Rule priority": "Приоритет правила",
  "Source segment": "Сегмент источника",
  "Source IP (optional)": "IP источника (необязательно)",
  "Device MAC (optional)": "MAC устройства (необязательно)",
  "Traffic protocol": "Протокол трафика",
  "Outbound path": "Исходящий путь",
  "Alternate next hop": "Адрес дополнительного шлюза",
  "Alternate gateway": "Дополнительный шлюз",
  "Block traffic": "Блокировать трафик",
  "On gateway failure": "При отказе шлюза",
  "Remove path rule": "Удалить правило выбора пути",
  "Add path rule": "Добавить правило выбора пути",
  "Primary WAN": "Основной WAN",
  "Backup WAN": "Резервный WAN",
  "Client Internet access blocked": "Клиентский доступ в интернет заблокирован",
  "No carrier": "Нет сигнала на линии",
  "Healthy path": "Канал доступен",
  "DNS check failed": "Проверка DNS не прошла",
  "DHCP or route unavailable": "Нет аренды DHCP или маршрута",
  "Port unavailable": "Порт недоступен",
  "Address missing": "Адрес отсутствует",
  "WAN failover": "Резервирование WAN",
  "Ethernet and USB Ethernet only. Modems are not supported.":
    "Поддерживаются Ethernet и USB Ethernet. Модемы не поддерживаются.",
  "No spare Ethernet port detected. Only unused ports that are down and unmanaged can be selected.":
    "Нет свободного Ethernet-порта. Можно выбрать только выключенный порт без адресов и внешнего управления.",
  "Recovery checks": "Успешных проверок подряд",
  "Could not verify the active WAN path.":
    "Не удалось проверить активный канал WAN.",
  "Refresh WAN paths": "Обновить состояние каналов",
  "Requires primary Ethernet DHCPv4, automatic LAN DNS and a separate static IPv4 network. Remove routed IPv6, static routes and routing policies first.":
    "Нужны основной Ethernet с DHCPv4, автоматический DNS для LAN и отдельная сеть со статическим IPv4. Сначала отключите маршрутизируемый IPv6, статические маршруты и политики выбора пути.",
  "Clients switch after a failed check and return after three successful checks. Both paths down blocks client Internet access. Existing sessions may break.":
    "При сбое клиенты переходят на резерв и возвращаются после трёх успешных проверок подряд. При отказе обоих каналов доступ в интернет блокируется. Текущие соединения могут прерваться.",
  "Spare Ethernet port": "Свободный порт Ethernet",
  "Failover disabled": "Резервирование выключено",
  "Backup IPv4 address / prefix": "Резервный IPv4-адрес с префиксом",
  "Backup gateway and DNS server": "Резервный шлюз и DNS-сервер",
  "Manual setting": "Ручная настройка",
  "Inside scheduled hours": "Сейчас действует расписание",
  "Outside scheduled hours": "Сейчас вне выбранного интервала",
  "Clock not synchronized or invalid":
    "Время не синхронизировано или недостоверно",
  "Effective rule unavailable": "Действие правила не подтверждено",
  "Device internet access": "Доступ устройств в интернет",
  "Internet only. LAN access and other firewall rules stay in effect. A different MAC or a router between devices can change who matches.":
    "Только интернет. Доступ к локальной сети и остальные правила сохраняются. Смена MAC или промежуточный роутер могут изменить круг устройств, к которым применяется правило.",
  "No device restrictions configured.": "Правил для устройств пока нет.",
  "Apply changes to check the effective rule.":
    "Примените изменения для проверки правила.",
  "Internet blocked": "Интернет заблокирован",
  "Subject to normal firewall rules":
    "Действуют общие правила межсетевого экрана",
  "Device zone": "Зона устройства",
  "Device MAC address": "MAC-адрес устройства",
  "During scheduled hours": "В выбранные часы",
  "Internet access": "Доступ в интернет",
  "Use a weekly schedule": "По расписанию",
  "The opposite action applies outside these hours. Overnight periods start on the selected days.":
    "Вне интервала действует противоположное правило. Для ночного интервала выберите дни его начала.",
  "Start days": "Дни начала интервала",
  "IANA time zone": "Часовой пояс IANA",
  "Start time": "Время начала",
  "End time": "Время окончания",
  "If the clock is unreliable": "При недостоверном времени",
  "Remove device rule": "Удалить правило устройства",
  "Add device rule": "Добавить правило устройства",
  Monday: "Понедельник",
  Tuesday: "Вторник",
  Wednesday: "Среда",
  Thursday: "Четверг",
  Friday: "Пятница",
  Saturday: "Суббота",
  Sunday: "Воскресенье",
  "WAN and LAN assignment": "Назначение WAN и LAN",
  "Current assignment": "Текущее назначение",
  Management: "Управление",
  "Review port change": "Проверить план смены портов",
  "Apply port assignment temporarily": "Временно применить назначение",
  "Check both Ethernet connections over management before confirming.":
    "Проверьте обе Ethernet-линии через канал управления перед подтверждением.",
  "Keep management connected. Before applying, disconnect both Ethernet cables.":
    "Сохраните подключение управления. Перед применением отсоедините оба Ethernet-кабеля.",
  "When the new assignment is active, connect the uplink to the new WAN and the client to the new LAN.":
    "Когда новое назначение станет активным, подключите внешнюю линию к новому WAN, а клиента к новому LAN.",
  "Only the two assigned Ethernet ports can exchange roles.":
    "Поменять ролями можно два уже назначенных Ethernet-порта.",
  "The management connection is unavailable.": "Канал управления недоступен.",
  "Open the panel through the management SSH tunnel.":
    "Откройте панель через SSH-туннель управления.",
  "A selected Ethernet device changed. Refresh the ports.":
    "Выбранное устройство изменилось. Обновите список портов.",
  "The network revision changed. Review the assignment again.":
    "Ревизия сети изменилась. Откройте план назначения заново.",
  "The Ethernet profiles cannot be changed by this wizard.":
    "Эти профили Ethernet нельзя изменить через мастер.",
  "Disconnect both Ethernet cables before applying the assignment.":
    "Отсоедините оба Ethernet-кабеля перед применением назначения.",
  "Unable to change the Ethernet assignment.":
    "Не удалось изменить назначение Ethernet.",
  "An assigned interface is missing. The assignment is retained.":
    "Назначенный интерфейс отсутствует. Назначение сохранено.",
  "The restored LAN is isolated. Disconnect its cable before resuming LAN.":
    "Восстановленный LAN изолирован. Отсоедините его кабель перед возобновлением работы.",
  "Resume LAN": "Возобновить работу LAN",
  "Draft restore unconfirmed. Read the newest events before deciding what to do next.":
    "Возврат черновика не подтверждён. Сначала проверьте последние события.",
  "Could not read the WAN profile. Try again.":
    "Не удалось прочитать профиль WAN. Повторите запрос.",
  "Not read yet": "Ещё не запрошено",
  "Page {page} · {count} events": "Страница {page} · событий {count}",
  "Restoring a draft creates a revision. The running network and services stay unchanged.":
    "Возврат создаёт новую ревизию черновика. Действующая сеть и службы останутся без изменений.",
  "Applied WAN profile": "Применённый профиль WAN",
  "Observed WAN state": "Наблюдаемое состояние WAN",
  "Link signal unknown": "Состояние линии неизвестно",
  "Link signal detected": "Есть сигнал на линии",
  "Read WAN profile": "Прочитать профиль WAN",
  "Export includes up to 1,000 events from the last 30 days across all pages.":
    "В файл войдёт до 1 000 событий со всех страниц за последние 30 дней.",
  "Draft unavailable. Refresh the newest events to enable revision selection.":
    "Черновик недоступен. Обновите последние события для выбора ревизии.",
  "Preparing a draft revision…": "Готовим ревизию черновика…",
  "Prepared {count} events for download.":
    "Подготовлено к выгрузке событий — {count}.",
  "Back to audit controls": "К управлению журналом",
  "Newer events": "Более новые события",
  "Review draft revision {revision}": "Проверить ревизию черновика {revision}",
  "Copy draft {source} into new revision {next}?":
    "Скопировать черновик {source} в новую ревизию {next}?",
  "Current revision is {current}. Only the draft will change. Up to 256 snapshots are kept for 30 days.":
    "Текущая ревизия — {current}. Изменится только черновик. Хранится до 256 снимков за 30 дней.",
  "Configuration audit": "Аудит конфигурации",
  "Current draft revision": "Текущая ревизия черновика",
  "Newest events": "Последние события",
  "Older events": "Более ранние события",
  "Export audit JSON": "Скачать журнал JSON",
  "Reading audit…": "Читаем журнал…",
  "No configuration changes recorded.":
    "Изменения конфигурации пока не записаны.",
  "Could not refresh the configuration audit.":
    "Не удалось обновить журнал конфигурации.",
  "Could not export the configuration audit.":
    "Не удалось выгрузить журнал конфигурации.",
  "Could not restore the draft revision.":
    "Не удалось восстановить ревизию черновика.",
  "The draft changed. Review the current revision before retrying.":
    "Черновик изменился. Перед повтором проверьте текущую ревизию.",
  "That draft revision is no longer available.":
    "Эта ревизия черновика больше недоступна.",
  "The draft was restored as a new revision.":
    "Черновик восстановлен как новая ревизия.",
  "Restore draft revision {revision}":
    "Восстановить ревизию черновика {revision}",
  Revision: "Ревизия",
  "Source revision": "Исходная ревизия",
  "Correlation ID": "ID запроса",
  "Session ID": "ID сеанса",
  "Network transaction": "Сетевая транзакция",
  "WAN line": "Линия WAN",
  "LAN settings": "Настройки LAN",
  "Firewall rules": "Правила межсетевого экрана",
  "Checking for a network transaction…":
    "Проверяем состояние сетевой транзакции…",
  "Preparing the network change…": "Подготовка сетевых настроек…",
  "Applying the network change…": "Применение сетевых настроек…",
  "The network change is awaiting confirmation.":
    "Сетевые настройки ожидают подтверждения.",
  "The router confirmed the network settings.":
    "Маршрутизатор подтвердил сетевые настройки.",
  "The router is restoring the previous network settings…":
    "Маршрутизатор восстанавливает прежние сетевые настройки…",
  "The router restored the previous network settings.":
    "Маршрутизатор восстановил прежние сетевые настройки.",
  "The router could not restore the previous network settings.":
    "Маршрутизатор не смог восстановить прежние сетевые настройки.",
  "The confirmation deadline passed. Waiting for the router to report the outcome.":
    "Срок подтверждения истёк. Ожидаем результат от маршрутизатора.",
  "Unable to refresh the network transaction. Retrying…":
    "Не удалось обновить состояние сетевой транзакции. Повторяем запрос…",
  "Confirm PPPoE after the session connects.":
    "Подтвердите PPPoE после подключения сеанса.",
  "Check the WAN connection before confirming.":
    "Проверьте подключение WAN перед подтверждением.",
  "This change conflicts with the active network settings or transaction.":
    "Изменение конфликтует с действующими сетевыми настройками или транзакцией.",
  "The apply response was lost. Check the router's transaction state.":
    "Ответ на применение потерян. Проверьте состояние транзакции на маршрутизаторе.",
  "The request did not complete. Check the router's reported state.":
    "Запрос не завершён. Проверьте состояние, которое сообщает маршрутизатор.",
  "Router availability": "Доступность маршрутизатора",
  "API readiness": "Готовность API",
  "WAN carrier": "Физическое соединение WAN",
  "PPPoE session": "Сеанс PPPoE",
  "Internet check": "Проверка интернета",
  "External TCP check passed": "Проверка внешнего TCP пройдена",
  "External TCP check failed": "Проверка внешнего TCP завершилась ошибкой",
  "External TCP was not verified": "Внешнее соединение TCP не проверено",
  "Not checked": "Проверка не запускалась",
  "HTTPS management": "Управление по HTTPS",
  "Current session reachable": "Текущий сеанс доступен",
  "Installed version": "Установленная версия",
  "{value} · stale sample": "{value} · устаревшие данные",
  up: "работает",
  down: "выключен",
  ", or": " или",
  ". A 120-second rollback timer restores the previous WAN settings unless you confirm a connected session.":
    ". Если не подтвердить подключение в течение 120 секунд, прежние настройки WAN восстановятся.",
  ". Confirm from the new LAN before automatic rollback in":
    ". Подтвердите из новой LAN до автоматического отката через",
  "{imported} imported · {rejected} rejected":
    "Импортировано: {imported} · Отклонено: {rejected}",
  "{packets} packets · {bytes} bytes": "Пакеты: {packets} · Байты: {bytes}",
  "{title} saved samples": "Сохранённые измерения — {title}",
  "A group references a server line that is unavailable.":
    "Группа ссылается на недоступную строку сервера.",
  "A WAN check is already running. Try again when it finishes.":
    "Проверка WAN уже выполняется. Дождитесь её завершения.",
  activating: "запускается",
  active: "активна",
  "Active addresses:": "Активные адреса:",
  "Add port forward": "Добавить проброс порта",
  "Add reservation": "Добавить резервирование",
  "Add static route": "Добавить статический маршрут",
  "Address:": "Адрес:",
  "Administrator password": "Пароль администратора",
  "Search sections": "Поиск раздела",
  "No matching sections": "Разделы не найдены",
  "Collapse menu": "Свернуть меню",
  "Expand menu": "Развернуть меню",
  Inspector: "Инспектор",
  "Close panel": "Закрыть панель",
  "Active session": "Сеанс активен",
  "Current section": "Текущий раздел",
  "Section address": "Адрес раздела",
  "Keyboard shortcuts": "Клавиши",
  "Section group": "Группа разделов",
  "Close search": "Закрыть поиск",
  "Open section": "Открыть раздел",
  "Choose a section": "Выбрать раздел",
  "Last API check": "Проверка API",
  "Check the overview for current API status.":
    "Текущее состояние API доступно на обзоре.",
  "Connections, services and current traffic":
    "Подключения, службы и текущий трафик",
  "Resource usage and history": "Нагрузка на систему и история измерений",
  "Connectivity tests, packet capture and service logs":
    "Проверка связи, захват пакетов и журналы служб",
  "WAN, port roles and bandwidth limits":
    "WAN, роли портов и ограничения скорости",
  "Local addresses, DHCP, DNS and network segments":
    "Локальные адреса, DHCP, DNS и сегменты сети",
  "Clients, addresses and reservations": "Клиенты, адреса и резервации",
  "Access rules, zones and port forwarding":
    "Правила доступа, зоны и проброс портов",
  "Traffic policies and path selection": "Политики трафика и выбор маршрута",
  "Proxy profiles, subscriptions and Zapret":
    "Профили прокси, подписки и Zapret",
  "WireGuard tunnels and VPN protection": "Туннели WireGuard и защита VPN",
  "Service status and available actions":
    "Состояние служб и доступные действия",
  "Dynamic DNS updates": "Обновление динамического DNS",
  "Broker connection and telemetry": "Подключение к брокеру и телеметрия",
  "Container status and Portainer availability":
    "Состояние контейнеров и доступность Portainer",
  "Settings, certificates, sessions, backups and updates":
    "Настройки, сертификаты, сеансы, копии и обновления",
  "Review pending network change": "Перейти к изменению сети",
  "Quick access": "Быстрый доступ",
  Back: "Назад",
  Opened: "Открытые",
  "Open sections": "Открытые разделы",
  "Open section {name}": "Открыть раздел «{name}»",
  "Close section {name}": "Закрыть раздел «{name}»",
  "Router access": "Вход в панель",
  "Administrator session": "Сеанс администратора",
  Allow: "Разрешить",
  "Another change is in progress. Wait for it to finish.":
    "Выполняется другое изменение. Дождитесь его завершения.",
  "Another proxy operation is in progress.":
    "Выполняется другая операция прокси.",
  "Another reservation already uses this MAC or IPv4 address.":
    "Этот MAC-адрес или IPv4-адрес уже зарезервирован.",
  "Another subscription import is running.":
    "Выполняется другой импорт подписки.",
  "API online": "API доступен",
  "Apply and confirm a LAN profile before managing reservations.":
    "Примените и подтвердите профиль LAN, прежде чем менять резервирования.",
  "Apply and confirm a LAN profile first.":
    "Сначала примените и подтвердите профиль LAN.",
  "Apply firewall and NAT temporarily":
    "Временно применить настройки экрана и NAT",
  "Apply firewall rules temporarily": "Временно применить правила экрана",
  "Apply firewall zones temporarily": "Временно применить зоны firewall",
  "Firewall zones": "Зоны firewall",
  "Firewall zone policy active": "Зональная политика firewall активна",
  "Legacy firewall policy": "Действует прежняя политика firewall",
  "Firewall zone policy unavailable": "Зональная политика firewall недоступна",
  "Management zone": "Зона управления",
  "Unknown zone": "Неуправляемые интерфейсы",
  "Refresh the firewall status and try again.":
    "Обновите состояние firewall и повторите попытку.",
  "Apply LAN temporarily": "Временно применить настройки LAN",
  "Apply line settings temporarily": "Временно применить настройки линии",
  "Apply proxy profile": "Применить профиль прокси",
  "Apply routing temporarily": "Временно применить маршрутизацию",
  "Apply temporarily": "Применить временно",
  "Applying changes the LAN gateway and DHCP pool. Open":
    "Применение меняет шлюз LAN и диапазон DHCP. Откройте",
  "Applying…": "Применение…",
  "as a target. A group selects one member by its subscription line number.":
    ". Группа выбирает участника по номеру строки подписки.",
  at: "по адресу",
  "Authentication failed. Check the PPPoE login and password.":
    "Не удалось войти. Проверьте логин и пароль PPPoE.",
  "Authentication is unavailable. Try again.":
    "Вход временно недоступен. Повторите попытку.",
  "Automatic rollback in": "Автоматический откат через",
  "Automatic rollback in {seconds}.": "Автоматический откат через {seconds}.",
  "Available network interfaces": "Доступные сетевые интерфейсы",
  "B/s": "Б/с",
  "Backup restored. Sign in with the current administrator password.":
    "Резервная копия восстановлена. Войдите с текущим паролем администратора.",
  "Backup upstream IP": "IP резервного сервера DNS",
  "Backup ZIP": "Резервная копия ZIP",
  Block: "Блокировать",
  Cancel: "Отмена",
  "Cancel edit": "Отменить редактирование",
  carrier: "есть соединение",
  "Change password": "Изменить пароль",
  "Change the initial administrator password, then sign in again to view network details.":
    "Измените начальный пароль администратора и войдите снова, чтобы просмотреть сетевые данные.",
  "Change the initial password before continuing.":
    "Измените начальный пароль перед продолжением.",
  Check: "Проверка",
  "Check DNS names, addresses and upstreams. Use distinct upstreams and a primary before adding a backup.":
    "Проверьте имена DNS и адреса. Укажите разные DNS-серверы и задайте основной сервер перед резервным.",
  "Check now": "Проверить сейчас",
  "Check server": "Проверить сервер",
  "Check server on line {line}": "Проверить сервер в строке {line}",
  "Check session": "Проверить сеанс",
  "Check that LAN settings are confirmed and WAN has an IPv4 route.":
    "Проверьте, что настройки LAN подтверждены, а на WAN есть маршрут IPv4.",
  "Check the destination prefixes and gateways. Use a separate /64 for LAN IPv6.":
    "Проверьте префиксы назначения и шлюзы. Используйте отдельный /64 для IPv6 в LAN.",
  "Checking administrator session…": "Проверка сеанса администратора…",
  "Checking connection": "Проверка соединения",
  "Checking WAN…": "Проверка WAN…",
  "Checking…": "Проверка…",
  "Checks the configured IPv4 Ethernet WAN.":
    "Проверяет настроенное соединение Ethernet WAN по IPv4.",
  "Choose a different password that meets the length requirements.":
    "Выберите другой пароль нужной длины.",
  "Choose WAN and LAN ports": "Выбор портов WAN и LAN",
  "Clear DNS cache": "Очистить кэш DNS",
  "Client MAC address": "MAC-адрес клиента",
  "Configure the WAN port with an address, gateway, and DNS servers.":
    "Укажите адрес, шлюз и серверы DNS для порта WAN.",
  configured: "настроен",
  Confirm: "Подтвердить",
  "Confirm firewall": "Подтвердить настройки экрана",
  "Confirm from the new LAN before automatic rollback in {seconds}.":
    "Подтвердите из новой сети LAN до автоматического отката через {seconds}.",
  "Confirm LAN settings": "Подтвердить настройки LAN",
  "Confirm selection": "Подтвердить выбор",
  "Confirm settings": "Подтвердить настройки",
  "Confirmation expired. The previous WAN configuration should be restored.":
    "Срок подтверждения истёк. Должна восстановиться прежняя конфигурация WAN.",
  "Confirmation time expired. Reconnect to the previous LAN to check the restored settings.":
    "Срок подтверждения истёк. Подключитесь к прежней LAN, чтобы проверить восстановленные настройки.",
  "Connect the WAN port using your provider's PPPoE account.":
    "Подключите WAN с учётной записью PPPoE вашего провайдера.",
  connected: "подключено",
  Connected: "Подключено",
  connecting: "подключение",
  Connecting: "Подключение",
  "Connecting to the router API…": "Подключение к API маршрутизатора…",
  "Connecting…": "Подключение…",
  "Connection lost": "Связь потеряна",
  "Connectivity unchecked.": "Подключение не проверено.",
  "Could not apply routing settings.":
    "Не удалось применить настройки маршрутизации.",
  "Could not apply rules.": "Не удалось применить правила.",
  "Could not apply the DNS operation.": "Не удалось выполнить операцию DNS.",
  "Could not apply the line settings. Check that IPv4 DHCP is active on the WAN port and no other WAN change is pending.":
    "Не удалось применить настройки линии. Проверьте, что на порту WAN работает DHCP для IPv4 и нет другого незавершённого изменения WAN.",
  "Could not confirm PPPoE. Automatic rollback remains armed.":
    "Не удалось подтвердить PPPoE. Таймер автоматического отката активен.",
  "Could not load DHCP reservations.":
    "Не удалось загрузить резервирования DHCP.",
  "Could not load firewall rules.":
    "Не удалось загрузить правила межсетевого экрана.",
  "Could not load LAN DNS settings.":
    "Не удалось загрузить настройки DNS для LAN.",
  "Could not load routing settings.":
    "Не удалось загрузить настройки маршрутизации.",
  "Could not refresh rule counters.": "Не удалось обновить счётчики правил.",
  "Could not restore WAN yet.": "Восстановление WAN пока не завершено.",
  "Could not update DHCP reservations.":
    "Не удалось обновить резервирования DHCP.",
  "Could not update firewall settings.":
    "Не удалось обновить настройки межсетевого экрана.",
  "Could not update LAN DNS.": "Не удалось обновить DNS для LAN.",
  "Counters reset when the firewall table is reloaded.":
    "Счётчики сбрасываются при перезагрузке таблицы межсетевого экрана.",
  CPU: "Процессор",
  "CPU temperature": "Температура процессора",
  "Current administrator password": "Текущий пароль администратора",
  "Current traffic counters are unavailable.":
    "Текущие счётчики трафика недоступны.",
  Dashboard: "Панель состояния",
  "System monitor": "Системный монитор",
  "IPs with counters": "IP со счётчиками",
  "Network map": "Топология",
  "Network ports": "Сетевые порты",
  "Port role": "Роль",
  "Link state": "Состояние",
  "Link speed": "Скорость",
  "An IP with traffic counters does not identify a unique device.":
    "У одного устройства может быть несколько IP со счётчиками трафика.",
  "Link speed is negotiated capacity. RX and TX are sampled bytes per second.":
    "Скорость соединения согласована портами. RX и TX показывают измеренные байты в секунду.",
  "Dashboard data is unavailable. Retrying…":
    "Данные панели недоступны. Повторяем запрос…",
  deactivating: "останавливается",
  "Debian Router home": "Главная страница Debian Router",
  Default: "По умолчанию",
  degraded: "ограниченное подключение",
  "degraded-carrier": "ограниченное соединение",
  Delete: "Удалить",
  "Delete {mac}": "Удалить {mac}",
  "Destination prefix": "Префикс назначения",
  Devices: "Устройства",
  "DHCP lease acquired": "Аренда DHCP получена",
  "DHCP pool end": "Конец диапазона DHCP",
  "DHCP pool start": "Начало диапазона DHCP",
  "LAN DHCP server": "Сервер DHCP для LAN",
  "Offer DHCP leases": "Выдавать адреса по DHCP",
  "DHCP lease time in seconds": "Срок аренды DHCP в секундах",
  "DHCP advertised gateway": "Шлюз для клиентов DHCP",
  "DHCP advertised DNS (comma separated)":
    "DNS для клиентов DHCP (через запятую)",
  "DHCP domain name": "Доменное имя для клиентов DHCP",
  "DHCP NTP servers (comma separated)":
    "Серверы NTP для клиентов DHCP (через запятую)",
  "Stop DHCP offers on this LAN. A static IP or another DHCP server is needed to reconnect. Router DNS stays available.":
    "Прекратить выдачу адресов по DHCP в этой LAN. Для подключения потребуется статический IP или другой сервер DHCP. DNS маршрутизатора останется доступен.",
  "Check the DHCP lease time, gateway, DNS addresses, domain and NTP addresses.":
    "Проверьте срок аренды DHCP, шлюз, адреса DNS, домен и адреса NTP.",
  "Acknowledge the loss of DHCP before applying this LAN profile.":
    "Перед применением профиля подтвердите отключение DHCP.",
  "Reconnect the LAN client using a static address or another DHCP server, then open":
    "Переподключите клиент LAN со статическим адресом или через другой сервер DHCP, затем откройте",
  "Sign in again after reconnecting. If the page stays unreachable, wait for rollback and reconnect to the previous LAN, or use the management tunnel to restore it.":
    "Войдите после переподключения. Если страница недоступна, дождитесь отката и подключитесь к прежней LAN или восстановите её через туннель управления.",
  "After applying the LAN profile, open":
    "После применения профиля LAN откройте",
  "DHCP reservations": "Резервирования DHCP",
  "External access point": "Внешняя точка доступа",
  "Use AP or bridge mode. Disable NAT and the AP DHCP server to prevent double NAT and competing leases.":
    "Выберите режим точки доступа или моста. Отключите NAT и DHCP-сервер на точке, чтобы избежать двойного NAT и конфликтов адресов.",
  "Use one uplink to avoid a loop. A trunk requires 802.1Q support on the AP and every switch. Map each SSID to its VLAN.":
    "Подключите один кабель к роутеру, чтобы избежать петли. Для trunk точка и все коммутаторы должны поддерживать 802.1Q. Привяжите каждый SSID к своей VLAN.",
  "Only the saved router profile is checked. The external AP is neither configured nor detected. Refresh after changes.":
    "Проверяется сохранённый профиль роутера. Панель не обнаруживает и не настраивает внешнюю точку. Повторите проверку после изменений.",
  "Check router ports": "Проверить порты роутера",
  "No confirmed port plan. Check the managed LAN profile and bridge membership.":
    "План портов не подтверждён. Проверьте управляемый профиль LAN и состав моста.",
  "Router port": "Порт роутера",
  "Router side ready for DHCP and DNS": "На стороне роутера готовы DHCP и DNS",
  "No carrier or bridge forwarding":
    "Нет связи или порт моста не пересылает кадры",
  "Check LAN confirmation, DHCP, DNS and VLAN readiness.":
    "Проверьте подтверждение LAN, службы DHCP и DNS и состояние VLAN.",
  "Tagged only": "только с тегами",
  "Unfiltered LAN. Do not rely on this port to isolate tagged clients.":
    "LAN без фильтрации VLAN. Этот порт не обеспечивает изоляцию клиентов по тегам.",
  "Compare the AP uplink locally":
    "Сверить параметры порта точки доступа в браузере",
  "Uplink mode": "Режим порта точки доступа",
  "The entered values match the plan. Test each SSID with a client.":
    "Введённые параметры совпадают с планом. Проверьте каждый SSID с клиентом.",
  "Mismatch. Check access/trunk, PVID and the exact list of tags.":
    "Параметры не совпадают. Проверьте режим access/trunk, PVID и точный список тегов.",
  "A bridge cannot be a member of itself. Remove the loop.":
    "Мост нельзя добавить в его собственный состав. Уберите петлю.",
  "Use one to eight distinct Ethernet ports. Keep WAN and management separate.":
    "Укажите от одного до восьми разных портов Ethernet. Оставьте WAN и управление вне моста.",
  "Add a VLAN or turn off VLAN filtering.":
    "Добавьте VLAN или выключите фильтрацию VLAN.",
  "Use a unique VLAN ID from 2 to 4094. VLAN 1 is reserved for LAN.":
    "Укажите уникальный ID VLAN от 2 до 4094. VLAN 1 занят основной LAN.",
  "Use a configured VID, 1 for LAN or 0 for tagged only.":
    "Введите ID сегмента, 1 для основной LAN или 0 для порта только с тегами.",
  "List unique configured tags. Exclude VLAN 1 and the PVID. A tagged-only port needs a tag.":
    "Укажите теги настроенных VLAN без повторов, VLAN 1 и PVID. Для порта только с тегами нужен хотя бы один тег.",
  "Keep at least one untagged LAN port with PVID 1.":
    "Оставьте хотя бы один порт LAN без тега с PVID 1.",
  "Assign every segment to a port before previewing.":
    "Назначьте каждому сегменту порт до предпросмотра.",
  "Keep PVID 1 on a LAN port. Assign each isolated network to a port. A trunk carries multiple networks on one cable.":
    "Сохраните PVID 1 на порту LAN. Назначьте порт каждой изолированной сети. Порт trunk передаёт несколько сетей по одному кабелю.",
  "Clear port assignments before removal.":
    "Перед удалением измените назначения портов.",
  "No assigned ports": "Нет назначенных портов",
  "Port membership": "Назначение портов",
  "Allow STP to start forwarding, then renew the lease and verify LAN access.":
    "Дождитесь, пока STP разрешит передачу, затем обновите аренду и проверьте доступ через LAN.",
  "STP is off. Check for loops before connecting more than one port.":
    "STP выключен. Перед подключением нескольких портов исключите петли.",
  "This draft removes all isolated VLANs. Check port assignments and dependencies.":
    "Этот черновик удалит все изолированные VLAN. Проверьте назначения портов и зависимости.",
  "Single LAN port": "Один порт LAN",
  "Current bridge": "Действующий мост",
  "Proposed bridge": "Мост после применения",
  Tagged: "С тегом",
  Dependencies: "Зависимости",
  "Active LAN": "Основная LAN",
  "Review tagged ports, PVIDs, routes and firewall references. Only a fresh LAN preview can check the draft.":
    "Проверьте теги портов, PVID, маршруты и правила межсетевого экрана. Сверьте черновик в новом предпросмотре LAN.",
  "Go to bridge settings": "К настройкам моста",
  "How to connect the access point": "Как подключить точку доступа",
  "Local comparison": "Локальная сверка",
  "Compare the saved port with the AP. This check sends no settings to either device.":
    "Сравните сохранённый план порта с настройками точки. Сверка не отправляет настройки ни на одно устройство.",
  "LAN segments": "Сегменты LAN",
  "LAN bridge": "Мост LAN",
  "Linux bridges": "Мосты Linux",
  "Managed bridge": "Управляемый мост",
  "External bridge": "Сторонний мост",
  "Use a managed LAN bridge": "Использовать управляемый мост LAN",
  "Bridge Ethernet ports, separated by commas":
    "Порты Ethernet моста через запятую",
  "Enable STP": "Включить STP",
  "Configure isolated VLANs": "Настроить изолированные VLAN",
  "VLANs ready": "VLAN готовы",
  "VLANs not ready": "VLAN ещё не готовы",
  "Isolated VLAN": "Изолированный VLAN",
  "Segment profile": "Профиль сегмента",
  "Guest VLAN": "Гостевой VLAN",
  "IoT VLAN": "VLAN устройств IoT",
  "Gateway IPv4 CIDR": "IPv4-адрес шлюза с префиксом",
  "Tagged VLAN IDs, separated by commas": "ID тегированных VLAN через запятую",
  "Untagged VLAN ID (0 for tagged only)":
    "ID нетегированного VLAN (0 — только теги)",
  "Remove VLAN": "Удалить VLAN",
  "Add VLAN": "Добавить VLAN",
  "Check VLAN IDs, port membership and IPv4 pools.":
    "Проверьте ID VLAN, назначение портов и диапазоны IPv4.",
  "Confirm the bridge and firewall zones before applying VLANs.":
    "Перед применением VLAN подтвердите мост и зоны firewall.",
  "A VLAN overlaps an existing subnet or route.":
    "Подсеть VLAN пересекается с существующей подсетью или маршрутом.",
  "Remove this VLAN in the bridge settings, then preview and apply the LAN profile.":
    "Удалите этот VLAN в настройках моста, затем проверьте и примените профиль LAN.",
  "STP enabled": "STP включён",
  "STP disabled": "STP отключён",
  "Enter unique Ethernet ports including the assigned LAN port.":
    "Укажите уникальные порты Ethernet, включая назначенный порт LAN.",
  "Check bridge ownership, existing port configuration and routed IPv6 before retrying.":
    "Проверьте принадлежность моста, настройки портов и маршрутизацию IPv6.",
  "Management port": "Порт управления",
  "DHCP disabled": "DHCP отключён",
  "DNS policy": "Политика DNS",
  "DNS records": "Записи DNS",
  Routes: "Маршруты",
  "Refresh LAN segments": "Обновить сегменты LAN",
  "The LAN segment inventory is unavailable.":
    "Список сегментов LAN недоступен.",
  "Loading LAN segments…": "Загрузка сегментов LAN…",
  "No IPv4 LAN segment is currently assigned.":
    "Сегмент LAN с IPv4 пока не назначен.",
  "Segment removal plan": "План удаления сегмента",
  "Review dependencies before removing a segment.":
    "Перед удалением сегмента проверьте его зависимости.",
  "Removing the active LAN segment is unavailable.":
    "Удаление активного сегмента LAN пока недоступно.",
  "Device DHCP reservation": "Резервация DHCP для устройства",
  "Loading DHCP reservations…": "Загрузка резерваций DHCP…",
  "The router accepted the change, but the list could not be verified. Refresh reservations before editing.":
    "Роутер принял изменение, но проверить список не удалось. Обновите резервации перед правкой.",
  "The displayed reservations may be out of date.":
    "Показанные резервации могут быть устаревшими.",
  "The list may have changed. Refresh reservations before editing.":
    "Список мог измениться. Обновите резервации перед правкой.",
  "The result is unknown. Refresh reservations before trying again.":
    "Результат неизвестен. Обновите резервации перед новой попыткой.",
  "This draft is out of date. Cancel it and reopen the current reservation.":
    "Черновик устарел. Отмените правку и заново откройте текущую резервацию.",
  "This device is outside the active LAN zone.":
    "Это устройство не относится к действующей зоне LAN.",
  "Confirmed client IPv4 address": "Подтверждённый IPv4 клиента",
  "Select an IPv4 address": "Выберите IPv4-адрес",
  "A confirmed IPv4 address is required to add or edit a reservation.":
    "Для создания или изменения резервации требуется подтверждённый IPv4-адрес.",
  "Another client has an active lease for this address.":
    "На этот адрес действует аренда другого клиента.",
  "The reservation changed. Refresh and review it before saving.":
    "Резервация изменилась. Обновите список и проверьте её перед сохранением.",
  "The router could not confirm this MAC and IPv4 address. Refresh the device observations.":
    "Маршрутизатор не подтвердил привязку MAC к IPv4-адресу. Обновите наблюдения.",
  "Edit reservation": "Изменить резервацию",
  "Remove reservation": "Удалить резервацию",
  "Active DHCP leases": "Действующие аренды DHCP",
  "A lease records an address assignment. Device connectivity is not checked here.":
    "Аренда показывает выданный адрес. Подключение устройства здесь не проверяется.",
  "Search leases": "Поиск по арендам",
  "LAN neighbors": "Соседи в LAN",
  "Network zone": "Сетевая зона",
  "Addresses and sources": "Адреса и источники",
  "Check the client identity. Editing ambiguous rows is disabled.":
    "Проверьте идентификаторы клиентов. Строки с неоднозначной привязкой доступны только для чтения.",
  "Device registry": "Реестр устройств",
  "Search devices": "Поиск устройств",
  Device: "Устройство",
  "Device presence": "Состояние устройства",
  "All devices": "Все устройства",
  "Seen in neighbor cache": "Замечено в кэше соседей",
  "Likely offline": "Вероятно не подключено",
  "Refresh devices": "Обновить список устройств",
  "The device registry is unavailable.": "Реестр устройств недоступен.",
  "Loading devices…": "Загрузка списка устройств…",
  "Device observations are stale or unavailable.":
    "Данные об устройствах устарели или недоступны.",
  "Unavailable sources: {sources}": "Недоступные источники: {sources}",
  "Some device observations were omitted.":
    "Часть наблюдений не вошла в снимок.",
  "No matching devices.": "Подходящих устройств нет.",
  "Device details": "Карточка устройства",
  "First seen": "Впервые замечено",
  "Last seen": "Последнее наблюдение",
  "DHCP leases": "Аренды DHCP",
  "ARP/NDP confirmed": "Подтверждено ARP/NDP",
  "Unconfirmed binding": "Связь не подтверждена",
  "Conflicting bindings": "Связи противоречат друг другу",
  Reserved: "Резервация",
  "Interval traffic: {up} B sent, {down} B received":
    "За интервал отправлено {up} Б, получено {down} Б",
  "Device name": "Имя устройства",
  "Device comment": "Комментарий об устройстве",
  "Offline threshold in minutes (0 disables estimates)":
    "Порог офлайна в минутах (0 отключает оценку)",
  "Save device profile": "Сохранить профиль устройства",
  "Edit device profile": "Изменить профиль устройства",
  "Current profile revision": "Текущая ревизия профиля",
  "Sending profile…": "Отправляем профиль…",
  "Reading the saved profile…": "Сверяем профиль с роутером…",
  "No changes": "Нет изменений",
  "Enter a whole number from 0 to 10080.":
    "Введите целое число от 0 до 10 080.",
  "Profile saved and verified at revision {revision}.":
    "Профиль сохранён и проверен. Ревизия {revision}.",
  "Save not confirmed. Check the current profile before editing again.":
    "Сохранение не подтверждено. Перед новой правкой проверьте текущий профиль.",
  "Discard draft and edit current profile":
    "Отбросить черновик и открыть текущий профиль",
  "Check the name, comment and offline threshold.":
    "Проверьте имя, комментарий и порог офлайна.",
  "The router no longer has this device in the registry.":
    "Устройства больше нет в реестре маршрутизатора.",
  "The device profile changed. Open the updated profile before editing.":
    "Профиль изменился. Откройте обновлённый профиль перед редактированием.",
  "The device registry has reached its profile limit.":
    "Достигнут лимит профилей устройств.",
  "Could not save the device profile.":
    "Не удалось сохранить профиль устройства.",
  "ARP and NDP states describe the router's neighbor cache. Device connectivity is not checked here.":
    "Состояния ARP и NDP взяты из кэша соседей маршрутизатора. Подключение устройства здесь не проверяется.",
  "The source changed. Read the data again.":
    "Источник изменился. Загрузите данные заново.",
  "Search neighbors": "Поиск по соседям",
  "All families": "Все семейства",
  "All states": "Все состояния",
  "Rows shown: {visible} of {total}": "Показано {visible} из {total}",
  "No longer in the list. Select a row again.":
    "Записи больше нет в списке. Выберите строку заново.",
  "Refresh neighbors": "Обновить список соседей",
  "LAN neighbors are unavailable.": "Не удалось получить соседей LAN.",
  "Loading LAN neighbors…": "Загрузка списка соседей LAN…",
  "Observed {time}": "Снимок получен {time}",
  "Only the first 256 LAN neighbors are shown.":
    "Показаны только первые 256 соседей LAN.",
  "No LAN neighbors in the router cache.":
    "В кэше маршрутизатора нет соседей LAN.",
  "Interface index": "Индекс интерфейса",
  "NUD state": "Состояние NUD",
  "IP address": "IP-адрес",
  Hostname: "Имя узла",
  "MAC address": "MAC-адрес",
  "Sort by": "Сортировать по",
  Descending: "По убыванию",
  "Refresh leases": "Обновить аренды",
  "DHCP leases are unavailable.": "Не удалось получить аренды DHCP.",
  "Loading DHCP leases…": "Загрузка аренд DHCP…",
  "The DHCP lease file is not present.": "Файл аренд DHCP отсутствует.",
  "Lease file updated {time}": "Файл аренд обновлён {time}",
  "Skipped invalid lease rows: {count}":
    "Некорректных записей пропущено: {count}",
  "No active DHCP leases.": "Действующих аренд DHCP нет.",
  "No matching DHCP leases.": "Подходящих аренд DHCP нет.",
  "Lease expiry": "Окончание аренды",
  Unlimited: "Без ограничения",
  "Unlimited lease": "Бессрочная аренда",
  "DHCP provider settings": "Настройки DHCP провайдера",
  "DHCP client identifier": "Идентификатор клиента DHCP",
  "DHCP hostname": "Имя узла DHCP",
  "WAN route metric": "Метрика маршрута WAN",
  "WAN upstream DNS policy": "Политика вышестоящего DNS WAN",
  "System resolver settings": "Системные настройки DNS",
  "DNS from the DHCP server": "DNS от DHCP-сервера",
  "Address from the DHCP server": "Адрес от DHCP-сервера",
  "Manual WAN DNS": "Ручной DNS WAN",
  "WAN upstream IPv4 DNS servers": "Вышестоящие IPv4 DNS-серверы WAN",
  "Apply DHCP provider settings temporarily":
    "Временно применить настройки DHCP провайдера",
  "Choose a route metric that preserves management priority.":
    "Укажите метрику, сохраняющую приоритет маршрута управления.",
  "Could not apply DHCP provider settings.":
    "Не удалось применить настройки DHCP провайдера.",
  "DHCP WAN line settings": "Настройки линии WAN с DHCP",
  "WAN line settings": "Настройки линии WAN",
  "Leave VLAN ID, MTU and MAC blank to restore the default Ethernet settings.":
    "Оставьте VLAN ID, MTU и MAC пустыми, чтобы вернуть исходные настройки Ethernet.",
  "Check PPPoE MTU and MRU against the Ethernet MTU.":
    "Проверьте, что MTU и MRU PPPoE укладываются в MTU Ethernet.",
  "Could not apply the WAN line settings.":
    "Не удалось применить настройки линии WAN.",
  "PPPoE MTU": "MTU PPPoE",
  "PPPoE MRU": "MRU PPPoE",
  Diagnostics: "Диагностика",
  Disabled: "Выключено",
  disconnected: "отключено",
  Disconnected: "Отключено",
  "DNS cache cleared.": "Кэш DNS очищен.",
  "DNS servers, separated by commas": "Серверы DNS через запятую",
  dormant: "ожидание",
  Download: "Загрузка",
  "Download backup": "Скачать резервную копию",
  "Download failure report": "Скачать отчёт о сбое",
  "Check the IPv4 next hop or the IPv6CP peer address on PPPoE.":
    "Проверьте следующий узел IPv4 или адрес удалённого узла IPv6CP на PPPoE.",
  Edit: "Изменить",
  "Edit {mac}": "Изменить {mac}",
  "Edit or remove DHCP reservations that fall outside the new LAN or use its gateway address.":
    "Измените или удалите резервирования DHCP вне новой LAN или на адрес её шлюза.",
  "Edit proxy profile": "Изменить профиль прокси",
  "Enable Firewall and NAT before editing routing.":
    "Включите межсетевой экран и NAT перед настройкой маршрутов.",
  "Check the active WAN and MTU. PPPoE requires IPv6CP.":
    "Проверьте активный WAN и MTU. Для PPPoE нужен IPv6CP.",
  "Routing settings changed. Reload before applying.":
    "Маршруты изменились. Обновите страницу перед применением.",
  "Automatic IPv6 on Ethernet, VLAN or PPPoE (SLAAC and DHCPv6-PD)":
    "Автоматический IPv6 на Ethernet, VLAN или PPPoE (SLAAC и DHCPv6-PD)",
  "LAN requires a delegated prefix. Remove static IPv6 routes before switching.":
    "Для LAN нужен делегированный префикс. Удалите статические маршруты IPv6 перед переключением.",
  "Generate local IPv6 prefixes (ULA) for LAN and VLANs":
    "Создать локальные префиксы IPv6 (ULA) для LAN и VLAN",
  "Each segment needs a delegated /64 for Internet access. Remove static IPv6 routes before switching.":
    "Для доступа к интернету каждому сегменту нужен отдельный делегированный /64. Перед переключением удалите статические маршруты IPv6.",
  "No delegated /64": "Нет делегированного /64",
  "Unconfirmed segment": "Состояние сегмента не подтверждено",
  Metric: "Метрика",
  Scope: "Область действия",
  Table: "Таблица",
  Type: "Тип",
  Destination: "Назначение",
  All: "Все",
  "Route entries": "Записи маршрутизации",
  "Kernel routing table": "Таблица маршрутизации ядра",
  "Filter routes": "Фильтр маршрутов",
  "Only the first 512 routes are shown.": "Показаны первые 512 маршрутов.",
  "No matching routes.": "Подходящих маршрутов нет.",
  "Routing table unavailable.": "Таблица маршрутизации недоступна.",
  "Check both IP addresses and their family.":
    "Проверьте оба IP-адреса. Они должны принадлежать одному семейству.",
  "No kernel match returned for this LAN client.":
    "Ядро не вернуло маршрут для этого клиента LAN.",
  "Route lookup failed.": "Не удалось проверить маршрут.",
  "Kernel lookup from LAN": "Проверка маршрута из LAN в ядре",
  "LAN client IP": "IP-адрес клиента LAN",
  "Destination IP": "IP-адрес назначения",
  "Look up route": "Проверить маршрут",
  "Looking up…": "Поиск маршрута…",
  "Outgoing interface": "Исходящий интерфейс",
  "Active WAN": "Активный WAN",
  "Route comment": "Комментарий к маршруту",
  "The default metric is 26. Values 11, 12 and 32767 are reserved.":
    "Метрика по умолчанию — 26. Значения 11, 12 и 32767 зарезервированы.",
  "The route or routing resources are already in use.":
    "Маршрут или ресурсы маршрутизации уже заняты.",
  "Waiting for a usable prefix": "Ожидание подходящего префикса",
  Delegated: "Префикс делегирован",
  "Deprecated prefix": "Префикс устарел",
  "Delegated prefix": "Делегированный префикс",
  "Preferred / valid lifetime (s)": "Срок предпочтения / действия (с)",
  "Automatic IPv6 path detected.":
    "Обнаружен автоматически настроенный маршрут IPv6.",
  "Automatic IPv6 path is unconfirmed.":
    "Автоматический маршрут IPv6 не подтверждён.",
  "Enable static IPv6": "Включить статический IPv6",
  Enabled: "Включено",
  enslaved: "в составе интерфейса",
  "Enter a destination prefix and a next hop on the WAN link.":
    "Введите префикс назначения и следующий узел на WAN.",
  "Enter a list of server links or a Base64 subscription.":
    "Введите список ссылок на серверы или подписку Base64.",
  "Enter a priority from 0 to 7 with a VLAN ID.":
    "Укажите приоритет от 0 до 7 вместе с ID VLAN.",
  "Enter a unicast Ethernet MAC and a usable IPv4 address in the LAN subnet.":
    "Введите индивидуальный MAC-адрес Ethernet и доступный IPv4-адрес в подсети LAN.",
  "Enter a usable IPv4 address and prefix.":
    "Введите доступный IPv4-адрес и префикс.",
  "Enter a valid JSON profile.": "Введите корректный профиль JSON.",
  "Enter a valid unicast Ethernet MAC address.":
    "Введите допустимый индивидуальный MAC-адрес Ethernet.",
  "Enter a VLAN ID from 1 to 4094 or leave it blank.":
    "Введите ID VLAN от 1 до 4094 или оставьте поле пустым.",
  "Enter an MTU from 1280 to 1500 or leave it blank.":
    "Введите MTU от 1280 до 1500 или оставьте поле пустым.",
  "Enter an ordered pool within the LAN subnet, excluding the router, network and broadcast addresses.":
    "Укажите диапазон внутри подсети LAN в порядке возрастания. Исключите адрес маршрутизатора, адрес сети и широковещательный адрес.",
  "Enter one DNS name and address per line.":
    "Введите по одному имени DNS и адресу на строку.",
  "Enter one IPv4 address or CIDR per line. Blocked sources take priority. Leaving the allow list empty permits all sources outside the block list.":
    "Введите по одному адресу IPv4 или префиксу CIDR на строку. Запреты имеют приоритет. Если список разрешённых пуст, допускаются все источники вне списка блокировки.",
  "Enter one to four unique IPv4 DNS servers.":
    "Укажите от одного до четырёх разных IPv4-адресов DNS.",
  "External connectivity checks failed":
    "Проверки внешнего подключения завершились ошибкой",
  "External TCP connectivity": "Внешнее подключение TCP",
  failed: "сбой",
  Failed: "Сбой",
  "Files are restored on disk. Running services load them at their next start.":
    "Файлы будут восстановлены на диске. Работающие службы прочитают их при следующем запуске.",
  "Finish the current network change before applying LAN settings.":
    "Завершите текущее изменение сети перед применением настроек LAN.",
  "Finish the current network change first.":
    "Сначала завершите текущее изменение сети.",
  "Finish the pending LAN change first.":
    "Сначала завершите текущее изменение LAN.",
  "Finish the pending LAN or WAN change first.":
    "Сначала завершите текущее изменение LAN или WAN.",
  Firewall: "Межсетевой экран",
  "Firewall and IPv4 NAT are configured.":
    "Межсетевой экран и IPv4 NAT настроены.",
  "Firewall and NAT": "Межсетевой экран и NAT",
  "Firewall rules are unavailable.": "Правила межсетевого экрана недоступны.",
  "Firewall status is unavailable.": "Состояние межсетевого экрана недоступно.",
  "from the LAN to confirm within five minutes.":
    "из LAN для подтверждения в течение пяти минут.",
  Gateway: "Шлюз",
  "Gateway:": "Шлюз:",
  GiB: "ГиБ",
  "HTTPS check passed in {elapsed}.": "Проверка HTTPS пройдена за {elapsed}.",
  idle: "ожидание",
  "Import subscription": "Импортировать подписку",
  "Importing…": "Импорт…",
  inactive: "неактивна",
  Interface: "Интерфейс",
  "Interface status is unavailable. Refresh to try again.":
    "Состояние интерфейсов недоступно. Обновите список.",
  "Interface traffic": "Трафик интерфейса",
  Internet: "Интернет",
  "Invalid entry.": "Недопустимая запись.",
  "Invalid or missing server credential.":
    "Учётные данные сервера отсутствуют или недействительны.",
  "Invalid server link.": "Неверная ссылка на сервер.",
  "Invalid server options.": "Неверные параметры сервера.",
  "Invalid server port.": "Неверный порт сервера.",
  "IPv4 address": "IPv4-адрес",
  "IPv4 address / prefix": "IPv4-адрес и префикс",
  "IPv6 diagnostics": "Диагностика IPv6",
  "Physical WAN addresses": "Адреса физического WAN",
  "WAN default route (main)": "Маршрут WAN по умолчанию (main)",
  "LAN default route (24226)": "Маршрут LAN по умолчанию (24226)",
  "LAN policy rule": "Правило маршрутизации LAN",
  "Prefix delegation (DHCPv6-PD)": "Делегирование префикса (DHCPv6-PD)",
  "Not requested by B5": "B5 не запрашивает префикс",
  "Observed LAN prefixes": "Префиксы на интерфейсе LAN",
  "LAN RA profile": "Профиль объявлений RA в LAN",
  "IPv6 forwarding in the kernel": "Пересылка IPv6 в ядре",
  "Project firewall table": "Таблица firewall проекта",
  "No usable address": "Нет подходящего адреса",
  "No default route": "Нет маршрута по умолчанию",
  "No LAN prefix": "Нет префикса LAN",
  Present: "Есть",
  Absent: "Отсутствует",
  "Static IPv6 path matches the profile.":
    "Маршрутизация IPv6 соответствует статическому профилю.",
  "Static IPv6 path is unconfirmed.":
    "Статическая маршрутизация IPv6 не подтверждена.",
  "Internet access and receipt of RA by clients are not tested here.":
    "Доступ в интернет и получение RA клиентами здесь не проверяются.",
  "Refresh IPv6 diagnostics": "Обновить диагностику IPv6",
  "Could not refresh IPv6 diagnostics.":
    "Не удалось обновить диагностику IPv6.",
  "Enter a link-local gateway without %interface. B5 uses the active WAN.":
    "Введите link-local шлюз без %интерфейса. B5 использует активный WAN.",
  "LAN client traffic": "Трафик клиентов LAN",
  "A DNSSEC check requires DNSSEC in the saved profile.":
    "Для проверки сохраните профиль с включённым DNSSEC.",
  "Cancel import": "Отменить импорт",
  "Check exception names, duplicates and list size.":
    "Проверьте имена исключений, повторы и размер списка.",
  "Check the SHA-256 independently. Only the selected draft list will be replaced after review.":
    "Сверьте SHA-256 по независимому каналу. После проверки можно заменить выбранный список в черновике.",
  "Check the fallback policy for this transport.":
    "Проверьте режим резерва для выбранного протокола.",
  "Check the saved profile": "Проверка сохранённого профиля",
  "DNS changed elsewhere. Your draft is preserved. Review the saved policy and discard the draft to edit it.":
    "Настройки DNS на роутере изменились. Ввод сохранён. Сверьте действующую политику и сбросьте черновик, чтобы редактировать новую версию.",
  "DNS draft": "Черновик DNS",
  "DNS result unknown. Check the saved profile and network operation. No automatic retry.":
    "Результат операции DNS неизвестен. Сверьте сохранённый профиль и сетевую операцию. Автоматического повтора не будет.",
  "Enter 1 to 4096 distinct domain names, up to 128 KiB.":
    "Укажите от 1 до 4096 разных доменных имён общим объёмом до 128 КиБ.",
  "Enter a different numeric backup IP.":
    "Укажите другой IP-адрес резервного сервера.",
  "Enter the DNS name on the server certificate.":
    "Укажите имя DNS из сертификата сервера.",
  "Enter the numeric IP of the primary DNS server.":
    "Укажите IP-адрес основного сервера DNS.",
  "Finish or cancel the list import first.":
    "Сначала завершите или отмените импорт списка.",
  "If encryption fails, this backup receives DNS queries in clear text.":
    "При сбое шифрования резервный сервер получит DNS-запросы в открытом виде.",
  "Loading LAN DNS…": "Загрузка DNS для LAN…",
  "Local DNS and access": "Локальные записи и доступ",
  "Reading back the saved DNS profile…": "Сверка сохранённого профиля DNS…",
  "Remove the backup IP or explicitly allow a fallback.":
    "Удалите резервный IP или явно разрешите резерв.",
  "Replace draft list": "Заменить список в черновике",
  "Saved forwarding mode": "Сохранённый режим пересылки",
  "Saving will turn off encrypted DNS for this profile.":
    "После сохранения шифрование DNS для этого профиля отключится.",
  "The saved profile differs from this draft. Check the router before continuing.":
    "Сохранённый профиль отличается от черновика. Сверьте настройки роутера, прежде чем продолжать.",
  "Unencrypted fallback": "Резерв без шифрования",
  "Use up to 32 source networks.": "Допустимо до 32 подсетей источника.",
  "Verified list": "Проверенный список",
  "Wait for a stable network operation before changing LAN DNS.":
    "Дождитесь проверки состояния сети и завершения сетевой операции перед изменением DNS для LAN.",
  "Discard DNS draft": "Сбросить черновик DNS",
  "Return SERVFAIL": "Вернуть SERVFAIL",
  "Allow plaintext backup": "Разрешить открытый резерв",
  "The dnsmasq policy removes resolver filters, split rules and DNSSEC from this profile.":
    "При переходе на dnsmasq профиль потеряет фильтры резолвера, правила Split DNS и проверку DNSSEC.",
  "Saving will remove the DNS filter and its lists.":
    "После сохранения фильтр DNS и его списки будут удалены.",
  "I have checked the DNS protections that will be disabled.":
    "Я проверил, какие меры защиты DNS отключатся.",
  "LAN DNS": "DNS для LAN",
  "LAN DNS settings saved.": "Настройки DNS для LAN сохранены.",
  "LAN interface": "Интерфейс LAN",
  "LAN IPs with counters": "IP-адреса LAN со счётчиками",
  "LAN IPv4 address": "IPv4-адрес LAN",
  "LAN IPv4 address / prefix": "IPv4-адрес и префикс LAN",
  "LAN link": "Соединение LAN",
  "LAN port": "Порт LAN",
  "LAN routes via WAN": "Маршруты LAN через WAN",
  "LAN settings saved.": "Настройки LAN сохранены.",
  "Enter a prefix from 1 to 30 or a contiguous subnet mask.":
    "Укажите префикс от 1 до 30 или непрерывную маску подсети.",
  "Start the pool at a usable address in this subnet.":
    "Укажите допустимый начальный адрес в этой подсети.",
  "End the pool at a usable address in this subnet.":
    "Укажите допустимый конечный адрес в этой подсети.",
  "The last address must not precede the first.":
    "Конечный адрес должен быть не меньше начального.",
  "The pool includes the router. Move the start or end address.":
    "Адрес роутера попал в диапазон DHCP. Измените начало или конец диапазона.",
  "Use a gateway in this subnet outside the DHCP pool.":
    "Укажите шлюз этой подсети за пределами диапазона DHCP.",
  "LAN result unknown. Refresh the LAN and transaction before trying again.":
    "Результат изменения LAN неизвестен. Обновите состояние LAN и сетевой операции перед повтором.",
  "Waiting for the LAN response…": "Ожидание ответа по LAN…",
  "The LAN changed. Review the current profile and discard the old draft.":
    "Настройки LAN изменились. Сверьте текущий профиль и отмените старые правки.",
  "Subnet and DHCP pool": "Подсеть и диапазон DHCP",
  "Local calculation": "Предварительный расчёт",
  "Pool size: {count}": "Адресов в диапазоне — {count}",
  "Check the network operation before applying LAN settings.":
    "Перед применением LAN проверьте состояние сетевой операции.",
  "Confirm from the new IPv4 LAN address over trusted HTTPS on port 8443. The management tunnel can restore the old settings.":
    "Подтвердите настройки через доверенный HTTPS по новому IPv4-адресу LAN на порту 8443. Через туннель управления можно вернуть прежние настройки.",
  "Discard LAN draft": "Отменить правки LAN",
  Subnet: "Подсеть",
  "DHCP pool": "Диапазон DHCP",
  Unmanaged: "Вне управления",
  "LAN status is unavailable.": "Состояние LAN недоступно.",
  Language: "Язык",
  "Last checked": "Последняя проверка",
  "Last measurement": "Последнее измерение",
  leased: "аренда получена",
  "Leave VLAN ID, MTU and MAC blank for the defaults. Changes roll back after 120 seconds unless confirmed with an active DHCP lease.":
    "Оставьте ID VLAN, MTU и MAC пустыми, чтобы сохранить значения по умолчанию. Подтвердите изменения при активной аренде DHCP, иначе через 120 секунд произойдёт откат.",
  Line: "Строка",
  Link: "Соединение",
  "Link detected": "Соединение есть",
  "link down": "соединение отсутствует",
  "Link unknown": "Состояние соединения неизвестно",
  "Link changed": "Состояние соединения изменилось",
  "Physical Ethernet": "Физический Ethernet",
  "Wi-Fi": "Wi-Fi",
  Bridge: "Мост",
  VLAN: "VLAN",
  "Virtual interface": "Виртуальный интерфейс",
  Tunnel: "Туннель",
  "Unknown interface type": "Тип интерфейса неизвестен",
  "Device missing": "Устройство отсутствует",
  "Missing ports": "Отсутствующие порты",
  "Capture link states": "Запомнить состояние портов",
  "Clear link comparison": "Сбросить сравнение портов",
  "Capture link states to identify a physical port.":
    "Запомните состояние соединений для поиска физического разъёма.",
  "After changing the cable connection on the spare port, refresh ports to compare link states.":
    "После изменения подключения кабеля на свободном разъёме обновите список портов для сравнения.",
  "Loading firewall rules…": "Загрузка правил межсетевого экрана…",
  "Loading measurements…": "Загрузка измерений…",
  "Reload firewall rules": "Загрузить правила заново",
  "Loading firewall status…": "Загрузка состояния межсетевого экрана…",
  "Refresh routing data": "Обновить данные маршрутизации",
  "No routes in the kernel table.": "В таблице ядра нет маршрутов.",
  "Sign in again.": "Войдите снова.",
  "You do not have permission to read these settings. Sign in with an authorized account.":
    "Нет прав для просмотра этих настроек. Войдите с учётной записью, у которой есть доступ.",
  "Too many requests. Wait before refreshing.":
    "Слишком много запросов. Подождите перед обновлением.",
  "You can refresh now.": "Теперь можно повторить запрос.",
  "The displayed data may be out of date.": "Показанные данные могли устареть.",
  "The displayed settings may be out of date.":
    "Показанные настройки могут быть устаревшими.",
  "Loading routing settings…": "Загрузка настроек маршрутизации…",
  "LOCAL ADMINISTRATION": "ЛОКАЛЬНОЕ УПРАВЛЕНИЕ",
  "Local device status": "Состояние локального устройства",
  "Local records, one DNS name and IP address per line (up to 24)":
    "Локальные записи, по одному имени DNS и IP-адресу на строку (до 24)",
  "MAC clone": "Подмена MAC",
  "Matched allow list ·": "В списке разрешённых ·",
  "Matched block list ·": "В списке блокировки ·",
  "Mb/s": "Мбит/с",
  Mbps: "Мбит/с",
  Menu: "Меню",
  MiB: "МиБ",
  min: "мин",
  missing: "отсутствует",
  Monitoring: "Мониторинг",
  ms: "мс",
  "Network / LAN": "Сеть / LAN",
  "Network changes take effect after a locally supervised reboot.":
    "Изменения сети вступят в силу после перезагрузки под локальным наблюдением.",
  "New password": "Новый пароль",
  "Next hop": "Следующий узел",
  "No entries imported. Any previously saved subscription was kept.":
    "Новых записей нет. Прежняя подписка сохранена.",
  "No link": "Соединения нет",
  "No negotiated speed": "Скорость не согласована",
  "No network interfaces are available.": "Нет доступных сетевых интерфейсов.",
  "No PPPoE server answered on the WAN cable.":
    "Сервер PPPoE не ответил на порту WAN.",
  "No rate measurements for this series yet.":
    "Для этого ряда пока нет измерений скорости.",
  "No reservations.": "Резервирований нет.",
  "no-carrier": "нет соединения",
  None: "Нет",
  "Not configured": "Не настроено",
  "not installed": "не установлена",
  off: "выключен",
  "only. Applying starts a 120-second rollback window. Confirm only after checking WAN access; otherwise restore now or let the timer restore the previous configuration.":
    ". После применения у вас 120 секунд на подтверждение. Сначала проверьте доступ через WAN. При сбое верните прежние настройки вручную или дождитесь отката.",
  "Original address": "Исходный адрес",
  "Outside allow list ·": "Вне списка разрешённых ·",
  Overview: "Обзор",
  "Page not found": "Страница не найдена",
  Passed: "Пройдено",
  "Password updated. Sign in again with the new password.":
    "Пароль обновлён. Войдите снова с новым паролем.",
  "Paste a public HTTPS URL, a list of server links, or Base64 text. An import with valid entries replaces the saved subscription.":
    "Вставьте публичный адрес HTTPS, список ссылок на серверы или текст Base64. Импорт допустимых записей заменяет сохранённую подписку.",
  "Port forward": "Проброс порта",
  "Port forwarding": "Проброс портов",
  "Check rule zones, address families, CIDRs, MAC addresses, ports and entry limits.":
    "Проверьте зоны, семейства адресов, CIDR, MAC-адреса, порты и лимиты правил.",
  "Firewall rules changed. Reload the page before applying again.":
    "Правила firewall изменились. Обновите страницу перед повторным применением.",
  "Inter-zone and outbound rules": "Межзоновые и исходящие правила",
  "The first enabled match wins for new forwarded connections.":
    "Для новых транзитных соединений действует первое подходящее включённое правило.",
  "Without a matching rule, LAN and VLAN clients can reach WAN. Inter-zone traffic is denied. Router access, WAN ingress and existing port forwards follow their own policies.":
    "Без подходящего правила из LAN и VLAN разрешён выход в WAN, а между зонами трафик блокируется. Доступ к роутеру, входящий WAN и пробросы портов регулируются отдельно.",
  "IPv6 rules take effect when routed LAN IPv6 is configured.":
    "Правила IPv6 действуют после настройки маршрутизируемого IPv6 в LAN.",
  "Rule priority {number}": "Приоритет правила {number}",
  "Source zone": "Зона источника",
  "Destination zone": "Зона назначения",
  "Source CIDR": "CIDR источника",
  "Destination CIDR": "CIDR назначения",
  "Source device MAC address": "MAC-адрес устройства-источника",
  "Rule comment": "Комментарий к правилу",
  "Any protocol": "Любой протокол",
  "First destination port": "Первый порт назначения",
  "Last destination port": "Последний порт назначения",
  "Rule enabled": "Правило включено",
  "Shadowed by rule {number}.": "Перекрыто правилом {number}.",
  "Conflicts with rule {number}.": "Конфликтует с правилом {number}.",
  "Move up": "Переместить выше",
  "Move down": "Переместить ниже",
  "Add inter-zone rule": "Добавить межзоновое правило",
  Drop: "Блокировать",
  Action: "Действие",
  "Address family": "Семейство адресов",
  "Port forwarding and source lists": "Проброс портов и списки источников",
  "Port selection accepted. Network settings have not been applied.":
    "Выбор портов принят. Сетевые настройки ещё не применены.",
  "PPPoE could not be applied.": "Не удалось применить PPPoE.",
  "PPPoE is temporary. Confirm only after the session connects; otherwise restore WAN.":
    "PPPoE применён временно. Подтвердите после подключения или восстановите WAN.",
  "PPPoE login": "Логин PPPoE",
  "PPPoE status unavailable": "Состояние PPPoE недоступно",
  "Keep the saved PPPoE password": "Сохранить прежний пароль PPPoE",
  "Update PPPoE account temporarily": "Временно обновить учётную запись PPPoE",
  "Enter a PPPoE password. The saved password is unavailable.":
    "Введите пароль PPPoE. Сохранённый пароль недоступен.",
  "Disable managed routed IPv6 before switching to PPPoE.":
    "Перед переключением на PPPoE отключите управляемый маршрутизируемый IPv6.",
  "Disconnect PPPoE and switch to DHCP": "Отключить PPPoE и перейти на DHCP",
  "PPPoE is no longer configured.": "Профиль PPPoE больше не настроен.",
  "PPPoE password": "Пароль PPPoE",
  "PPPoE reconnect failed.": "Не удалось переподключить PPPoE.",
  "PPPoE settings confirmed.": "Настройки PPPoE подтверждены.",
  "Preparing download…": "Подготовка к загрузке…",
  "Previous LAN settings restored.": "Прежние настройки LAN восстановлены.",
  "Previous WAN configuration restored.":
    "Прежняя конфигурация WAN восстановлена.",
  "Previous WAN line settings restored.":
    "Прежние настройки линии WAN восстановлены.",
  "TLS name (SNI), primary IP for bootstrap":
    "Имя TLS (SNI), подключение по основному IP",
  "Allow unencrypted DNS to the backup IP":
    "Разрешить открытый DNS на резервный IP",
  "DNSSEC check failed.": "Не удалось выполнить проверку DNSSEC.",
  "Check split DNS rules.": "Проверьте правила Split DNS.",
  "Split DNS rules (suffix, IP, client CIDR or -, TLS name for DoT/DoH)":
    "Split DNS по строкам (суффикс, IP, CIDR клиента или -, имя TLS для DoT/DoH)",
  "Validate DNSSEC with Debian trust anchors and system time":
    "Проверять DNSSEC по якорям доверия Debian и системному времени",
  "Check a DNS name using the saved profile (A record)":
    "Имя для проверки по сохранённому профилю (запись A)",
  "Check DNSSEC": "Проверить DNSSEC",
  validated: "подпись проверена",
  bogus: "ошибка DNSSEC",
  insecure: "нет подтверждённой подписи",
  "DNS filter": "Фильтр DNS",
  "Apply lists on save": "Применить списки при сохранении",
  "Port 53 rules do not stop external DoH or DoT. ECH can hide the server name.":
    "Правила порта 53 не блокируют внешний DoH или DoT. ECH может скрыть имя сервера.",
  "Worker counters (blocked / forwarded)":
    "С начала работы процесса (заблокировано / переслано)",
  "One domain per line, up to 4096 per list. Allow takes priority. No query history.":
    "По одному домену в строке, до 4096 на список. Исключения имеют приоритет. История запросов не ведётся.",
  "Block domains": "Блокируемые домены",
  "Allow exceptions": "Исключения",
  "Source CIDRs, one per line. Empty means all LAN clients. Addresses can change.":
    "Подсети источника в CIDR по одной в строке. Пустое поле охватывает всю LAN. Адреса могут меняться.",
  "Import a trusted list": "Импорт доверенного списка",
  "Loading replaces the selected draft. Verify the digest independently.":
    "Загрузка заменит выбранный черновик. Сверьте хеш по независимому каналу.",
  "HTTPS source": "Источник HTTPS",
  "Destination list": "Целевой список",
  "Load for review": "Загрузить для проверки",
  "Review the imported list before saving.":
    "Проверьте загруженный список перед сохранением.",
  "Check the HTTPS source, SHA-256 and list format.":
    "Проверьте источник HTTPS, SHA-256 и формат списка.",
  blocked: "заблокировано",
  "Client limits apply to all main LAN traffic through the router, including local services. Unknown or changed MACs share the default class. A downstream router can hide clients. Switched traffic bypasses these limits.":
    "Лимиты действуют на весь трафик основной LAN через роутер, включая локальные службы. Неизвестные и сменившиеся MAC попадают в общий класс. Другой роутер может скрыть клиентов. Трафик внутри коммутатора проходит мимо ограничений.",
  "Add client limit": "Добавить лимит клиента",
  "Remove limit": "Убрать лимит",
  "LAN classification unavailable.": "Классификация в LAN недоступна.",
  "Client limits": "Лимиты клиента",
  high: "Высокий",
  normal: "Обычный",
  low: "Низкий",
  "Measured traffic": "Измеренный трафик",
  "Last monitoring sample for this interface. The link capacity is unknown.":
    "Последний замер мониторинга для интерфейса. Пропускная способность канала неизвестна.",
  "Read traffic sample": "Получить замер трафика",
  "Traffic sample unavailable.": "Замер трафика недоступен.",
  "SQM result unknown. Read the queue again before making changes.":
    "Результат операции SQM неизвестен. Обновите состояние очереди перед изменениями.",
  "The router confirmed the SQM limits.": "Роутер подтвердил ограничения SQM.",
  "The router confirmed SQM is off.": "Роутер подтвердил отключение SQM.",
  "Queue management": "Управление очередями",
  "Applying SQM…": "Применение настроек SQM…",
  "Queue status": "Состояние очереди",
  "Configured limits": "Заданные ограничения",
  "The queue changed. Discard this draft before editing the new revision.":
    "Очередь изменилась. Отмените правки и заполните форму для новой ревизии.",
  "Check the network operation before enabling SQM.":
    "Перед включением SQM проверьте состояние сетевой операции.",
  "Queue limits": "Ограничения очереди",
  "256–2,500,000 kbit/s per direction. Overhead from 0 to 128 bytes.":
    "От 256 до 2 500 000 кбит/с в каждом направлении. Накладные расходы от 0 до 128 байт.",
  "Up to 8 clients. Each limit starts at 128 kbit/s and cannot exceed its direction’s total.":
    "До 8 клиентов. Лимит от 128 кбит/с до общего ограничения в каждом направлении.",
  "Use a unique, nonzero unicast MAC for each client.":
    "Укажите уникальный ненулевой одноадресный MAC для каждого клиента.",
  "Applies immediately. Disable SQM to remove these limits.":
    "Ограничения вступают в силу сразу. Для снятия ограничений отключите SQM.",
  "Discard SQM draft": "Отменить правки SQM",
  "SQM status unavailable.": "Не удалось получить состояние SQM.",
  "SQM changed or the queue is busy. Refresh first.":
    "Состояние изменилось или очередь занята. Обновите данные.",
  "Check the SQM settings and capabilities.":
    "Проверьте параметры SQM и поддержку ядра.",
  "Measure the link before shaping. SQM limits bandwidth and stops on agent restart.":
    "Сначала измерьте скорость линии. SQM ограничит полосу и отключится при перезапуске агента.",
  "Busiest CPU core (250 ms)": "Наиболее загруженное ядро (250 мс)",
  "High CPU load may limit throughput. Measure again under load.":
    "Высокая загрузка процессора может ограничивать скорость. Повторите замер под нагрузкой.",
  "SQM active": "SQM работает",
  "Check queue ownership": "Проверьте владельца очереди",
  "Disable SQM": "Отключить SQM",
  "SQM unavailable or another queue is configured.":
    "SQM недоступен или очередь уже занята.",
  "Queue discipline": "Алгоритм очереди",
  "Upload (kbit/s)": "Отдача (кбит/с)",
  "Download (kbit/s)": "Загрузка (кбит/с)",
  "Overhead (bytes per packet)": "Накладные расходы (байт на пакет)",
  "Enable SQM": "Включить SQM",
  "Refresh SQM": "Обновить состояние SQM",
  "Forwarding mode": "Режим пересылки DNS",
  "Existing dnsmasq policy": "Текущая политика dnsmasq",
  "On upstream failure": "При отказе сервера",
  "Return SERVFAIL (leave backup empty)":
    "Вернуть SERVFAIL (резервный IP оставьте пустым)",
  "Try the backup IP": "Запросить резервный IP",
  "Last upstream result": "Последний результат пересылки",
  "Enter numeric DNS addresses. System DNS stays separate.":
    "Укажите IP-адреса DNS. Системный DNS остаётся отдельным.",
  primary: "основной сервер",
  secondary: "резервный сервер",
  "Refresh the changed DNS profile.": "Профиль DNS изменился. Обновите данные.",
  "Primary upstream IP": "IP основного сервера DNS",
  Protocol: "Протокол",
  "Provide a LAN prefix routed to this B5 by the upstream router. LAN clients use SLAAC.":
    "Укажите префикс LAN, который вышестоящий маршрутизатор направляет на этот B5. Клиенты LAN используют SLAAC.",
  "Provider-specific options require review before use.":
    "Проверьте параметры провайдера перед использованием.",
  Proxy: "Прокси",
  "Reload to check the current state. Stop the active role before editing.":
    "Обновите данные для проверки состояния. Перед редактированием остановите активную роль.",
  "WireGuard sections": "Разделы WireGuard",
  "Client profile": "Профиль клиента",
  "Connection and protection": "Подключение и защита",
  "Tunnel diagnostics": "Диагностика туннеля",
  "Server controls": "Управление сервером",
  "Time to confirm · {seconds} s": "До истечения подтверждения · {seconds} с",
  "Direct access exposes traffic and DNS to the WAN. Verify the device and its isolation first.":
    "Трафик и запросы DNS смогут идти напрямую через WAN. Сначала сверьте устройство и убедитесь, что оно изолировано.",
  "File check unavailable. No action was prepared.":
    "Не удалось проверить файл. Действие не подготовлено.",
  "File checked. No change prepared yet.":
    "Файл проверен. Изменение ещё не подготовлено.",
  "Prepare profile import": "Подготовить импорт профиля",
  Configured: "Задан",
  "Save client profile": "Сохранить профиль клиента",
  "Update selected device": "Изменить выбранное устройство",
  "Restore previous client profile": "Вернуть предыдущий профиль клиента",
  "Block direct traffic": "Заблокировать прямой выход",
  "Start client": "Запустить клиента",
  "Stop client": "Остановить клиента",
  "Start client at boot": "Запускать клиента при загрузке",
  "Start server at boot": "Запускать сервер при загрузке",
  "Cancel automatic start": "Отменить автозапуск",
  "Switch to direct traffic": "Перейти на прямой выход",
  "Remove block and allow direct traffic":
    "Снять блокировку и разрешить прямой выход",
  "Start server": "Запустить сервер",
  "Stop server": "Остановить сервер",
  "Use another device to manage the router before protecting this client.":
    "Перед включением защиты войдите в панель с другого устройства.",
  "Maintenance mode. Only stop and cancel automatic start are available.":
    "Режим обслуживания. Из изменений доступны только остановка и отмена автозапуска.",
  "Reload VPN status. Check the revision, active role and pending network changes.":
    "Обновите состояние VPN. Проверьте ревизию, активную роль и незавершённые изменения сети.",
  "Direct traffic blocked": "Прямой выход заблокирован",
  "Tunnel only": "Только через туннель",
  "Kill Switch off": "Kill Switch выключен",
  "Unknown protection. Isolate the client.":
    "Состояние защиты неизвестно. Изолируйте клиента.",
  "This boot only": "До перезагрузки",
  "Automatic start": "Автоматический запуск",
  "DNS answered through the tunnel": "Получен ответ DNS через туннель",
  "DNS failed. Check the peer and resolver.":
    "Сбой DNS. Проверьте удалённый узел и DNS-сервер.",
  "No resolver selected": "DNS-сервер не выбран",
  "Reachability not tested": "Доступность не проверялась",
  "Stopping the tunnel keeps the block. Start again or explicitly allow direct traffic.":
    "После остановки туннеля блокировка сохранится. Повторите запуск или отдельно разрешите прямой выход.",
  "Check the WAN link and try again.":
    "Проверьте подключение WAN и повторите попытку.",
  "Check the WAN route to the peer.":
    "Проверьте маршрут через WAN к удалённому узлу.",
  "Check the saved profile and key permissions.":
    "Проверьте сохранённый профиль и права на ключи.",
  "Check ownership of the interface and routing rules.":
    "Проверьте принадлежность интерфейса и правил маршрутизации.",
  "Stop the other role first.": "Сначала остановите другую роль.",
  "Kill Switch stays on after stop":
    "Kill Switch сохраняет блокировку после остановки",
  "Direct traffic allowed after stop": "После остановки разрешён прямой выход",
  "Saving leaves the client stopped. Enable the block before connecting the device.":
    "После сохранения клиент останется выключенным. Включите блокировку до подключения устройства.",
  "Select a DNS server before starting this profile.":
    "Перед запуском профиля выберите DNS-сервер.",
  "Outgoing tunnel · Stopped": "Исходящий туннель · Остановлен",
  "Outgoing tunnel · Running": "Исходящий туннель · Работает",
  "Outgoing tunnel · Needs review": "Исходящий туннель · Требует проверки",
  "I allow this device to use the WAN directly, including DNS.":
    "Я разрешаю устройству выходить напрямую через WAN, включая запросы DNS.",
  "Confirm action": "Подтвердить действие",
  "Confirmation expired. Prepare the action again.":
    "Срок подтверждения истёк. Подготовьте действие заново.",
  "VPN settings updated. Check the observed state.":
    "Параметры VPN обновлены. Проверьте фактическое состояние.",
  "Check the 4096-byte limit, one peer, addresses and matching IP families.":
    "Проверьте размер файла до 4096 байт, наличие ровно одного узла, адреса и соответствие семейств IP.",
  "Observed at": "Время проверки",
  Startup: "Режим запуска",
  "Cancelling automatic start keeps the current session running.":
    "Отмена автозапуска сохранит текущее подключение.",
  "Server start conflicts with the client or its block. Keep the device isolated when changing roles.":
    "Клиент или его блокировка мешают запуску сервера. При смене роли оставьте устройство изолированным.",
  "DNS from profile": "DNS из профиля",
  "DNS selected for this session": "DNS выбран для текущего подключения",
  "IPv6 through the tunnel": "IPv6 через туннель",
  "IPv6 blocked while protected": "IPv6 заблокирован при действующей защите",
  "Session DNS": "DNS текущего подключения",
  "Handshake and counters do not prove reachability. Probe DNS again after a change.":
    "Рукопожатие и счётчики не гарантируют доступность. После изменений повторите проверку DNS.",
  "Probe tunnel DNS": "Проверить DNS через туннель",
  "Stopping keeps direct traffic blocked.":
    "При остановке сохранится блокировка прямого выхода.",
  "Stopping allows direct traffic.": "При остановке разрешается прямой выход.",
  "Use a separate management device. Check the LAN addresses and MAC before activation.":
    "Управляйте с другого устройства. До запуска проверьте адреса LAN и MAC.",
  "The block pins this device. Changing the selection requires a separate release.":
    "Блокировка привязана к этому устройству. Сменить устройство можно только после отдельного снятия блокировки.",
  "Client profile and LAN device": "Профиль клиента и устройство LAN",
  "WireGuard file (up to 4096 bytes)": "Файл WireGuard (до 4096 байт)",
  "IPv6 (leave blank for IPv4 only)":
    "IPv6 (оставьте пустым для профиля только с IPv4)",
  "Traffic protection": "Защита трафика",
  "Leave the file empty to update only the device and protection mode.":
    "Чтобы изменить только устройство и режим защиты, не выбирайте файл.",
  "Check and preview": "Проверить и показать параметры",
  "Set pre-shared key": "Установить общий ключ",
  "New pre-shared key": "Новый общий ключ",
  "Remove pre-shared key": "Удалить общий ключ",
  "Profile changed. Reload VPN status.":
    "Профиль изменён. Обновите состояние VPN.",
  "Authorization failed. Confirm again.":
    "Ошибка авторизации. Повторите подтверждение.",
  "Too many attempts. Try later.": "Слишком много попыток. Попробуйте позже.",
  "Check the addresses, name and profile.": "Проверьте адреса, имя и профиль.",
  "VPN unavailable. Reload before editing.":
    "VPN недоступен. Обновите состояние перед редактированием.",
  "Needs review": "Нужна проверка",
  "Reload VPN status": "Обновить состояние VPN",
  "Checking VPN…": "Проверка VPN…",
  "Incoming connections": "Входящие подключения",
  "Kernel support": "Поддержка ядром",
  "Keys hidden": "Ключи скрыты",
  "Live state differs. Check ownership from the console.":
    "Фактическое состояние изменилось. Проверьте владельца ресурсов из консоли.",
  "Server saved. Still stopped.":
    "Параметры сервера сохранены. Сервер остановлен.",
  "Peer added. Check the destination.":
    "Клиент добавлен. Проверьте адрес назначения.",
  "Peer revoked. Check the remaining list.":
    "Доступ отозван. Проверьте оставшихся клиентов.",
  "Review revocation": "Проверка отзыва доступа",
  "The router creates the key. Start the server separately.":
    "Маршрутизатор создаст ключ. Запуск сервера выполняется отдельно.",
  "This peer may reach only the listed destination.":
    "Клиент получит доступ только к указанному адресу назначения.",
  "The old file and QR code will no longer grant access after restart.":
    "После запуска сервера прежние файл и QR-код больше не дадут доступа.",
  "Use a unique /32 in this tunnel and one IPv4 destination in the selected zone.":
    "Укажите свободный адрес /32 в туннеле и один адрес IPv4 в выбранной зоне.",
  "Use a private IPv4 address ending in .1/24 and the WAN IPv4 address with a UDP port from 1024 to 65535.":
    "Укажите частный адрес IPv4 с окончанием .1/24 и адрес IPv4 сети WAN с портом UDP от 1024 до 65535.",
  "Review peer": "Проверить клиента",
  "Review server": "Проверить сервер",
  "Reset form": "Сбросить форму",
  "Incoming connections · Needs review":
    "Входящие подключения · Требуют проверки",
  "Incoming connections · Running": "Входящие подключения · Сервер работает",
  "Incoming connections · Stopped": "Входящие подключения · Сервер остановлен",
  Peers: "Участники",
  "Find by peer or address": "Поиск по имени или адресу",
  "All zones": "Все зоны",
  "No matching peers.": "По заданным условиям клиентов нет.",
  "This peer owns its key. No file or QR is available.":
    "Ключ хранится у клиента. Файл и QR-код недоступны.",
  "One export per confirmation": "Одна выдача на подтверждение",
  "QR closes in {seconds} s": "QR-код закроется через {seconds} с",
  "New peer": "Новый клиент",
  "Set up server": "Настройка сервера",
  "Tunnel address": "Адрес туннеля",
  "WAN endpoint": "Адрес и порт WAN",
  "Peer name": "Имя клиента",
  "Permitted destination": "Разрешённый адрес назначения",
  "Create peer": "Создать клиента",
  "Save server": "Сохранить сервер",
  "No peers yet.": "Клиентов пока нет.",
  "Export peer": "Экспорт клиента",
  "Revoke peer": "Отозвать клиента",
  "Confirm revocation": "Подтвердить отзыв",
  "Secret configuration": "Секретная конфигурация",
  "Anyone with the file or QR code can use this key. Only export on a trusted device.":
    "Любой, у кого есть файл или QR-код, может использовать этот ключ. Выполняйте экспорт только на доверенном устройстве.",
  "Confirm administrator password": "Подтвердите пароль администратора",
  "Download once": "Скачать один раз",
  "Show QR for 30 seconds": "Показать QR на 30 секунд",
  "Close export": "Закрыть экспорт",
  "Outgoing tunnel": "Исходящий туннель",
  "No outbound profile.": "Исходящий профиль отсутствует.",

  "Proxy profile (JSON)": "Профиль прокси (JSON)",
  "Proxy profile applied.": "Профиль прокси применён.",
  "Proxy rules and groups": "Правила и группы прокси",
  "Proxy subscription": "Подписка прокси",
  "RAM used": "Использование памяти",
  "Reading network interfaces…": "Чтение сетевых интерфейсов…",
  "Reading ports…": "Чтение списка портов…",
  "Reading status…": "Чтение состояния…",
  "Reading the current WAN DHCP lease…": "Чтение текущей аренды DHCP на WAN…",
  "Reconnect PPPoE": "Переподключить PPPoE",
  "Reconnect requested.": "Запрошено переподключение.",
  "Reconnect the LAN client and open the new address before confirming.":
    "Переподключите клиент LAN и откройте новый адрес перед подтверждением.",
  "Reconnecting…": "Переподключение…",
  "Refresh counters": "Обновить счётчики",
  "Refresh DHCP status": "Обновить состояние DHCP",
  "Refresh DNS settings": "Обновить настройки DNS",
  "Refresh firewall status": "Обновить состояние экрана",
  "Refresh firewall status to check rollback.":
    "Обновите состояние межсетевого экрана, чтобы проверить откат.",
  "Refresh LAN status": "Обновить состояние LAN",
  "Refresh ports": "Обновить список портов",
  "Refresh reservations": "Обновить резервирования",
  "Refreshing…": "Обновление…",
  "Reload the subscription before applying the profile.":
    "Обновите подписку перед применением профиля.",
  reloading: "перезагружается",
  Remove: "Удалить",
  "Remove port forwards whose destinations would fall outside the new LAN or use its gateway address.":
    "Удалите пробросы портов за пределы новой LAN или на адрес её шлюза.",
  "Remove route": "Удалить маршрут",
  "Remove static routes whose destination overlaps the new LAN subnet.":
    "Удалите статические маршруты, сеть назначения которых пересекается с новой подсетью LAN.",
  "Renew the client’s DHCP lease after changing its reservation.":
    "Обновите аренду DHCP на клиенте после изменения резервирования.",
  "Renew the LAN client's DHCP lease, then open":
    "Обновите аренду DHCP на клиенте LAN, затем откройте",
  "Replace settings and sign out all sessions":
    "Заменить настройки и завершить все сеансы",
  "Reservation removed.": "Резервирование удалено.",
  "Reservation saved.": "Резервирование сохранено.",
  "Reserved IPv4 address": "Зарезервированный IPv4-адрес",
  "Restore backup": "Восстановить копию",
  "Restore line settings": "Восстановить настройки линии",
  "Restore previous firewall": "Вернуть прежние настройки экрана",
  "Restore previous LAN": "Восстановить прежнюю LAN",
  "Restore previous settings": "Вернуть прежние настройки",
  "Restoring…": "Восстановление…",
  Result: "Результат",
  "Return to overview": "Вернуться к обзору",
  "Review live link information and select two different interfaces.":
    "Проверьте состояние соединений и выберите два разных интерфейса.",
  "Review this entry before use.": "Проверьте запись перед использованием.",
  routable: "доступна маршрутизация",
  "Routed IPv6": "Маршрутизируемый IPv6",
  "Routed LAN IPv6 prefix /64": "Маршрутизируемый префикс IPv6 /64 для LAN",
  "Router API": "API маршрутизатора",
  "Router firewall": "Межсетевой экран маршрутизатора",
  Routing: "Маршрутизация",
  "Routing settings": "Настройки маршрутизации",
  "Routing settings are unavailable.": "Настройки маршрутизации недоступны.",
  "Rules are evaluated in order. Use":
    "Правила проверяются по порядку. Укажите цель",
  "Run WAN diagnostics": "Запустить диагностику WAN",
  s: "с",
  "Save DNS settings": "Сохранить настройки DNS",
  "Save line settings ({seconds})": "Сохранить настройки линии ({seconds})",
  "Save reservation": "Сохранить резервирование",
  "Saved subscription is unavailable.": "Сохранённая подписка недоступна.",
  "Scale 0–": "Шкала 0–",
  Sections: "Разделы",
  "Select an interface": "Выберите интерфейс",
  "Server link is too long.": "Ссылка на сервер слишком длинная.",
  Services: "Службы",
  "Session:": "Сеанс:",
  "Settings affect": "Настройки применяются к",
  "Settings are active temporarily. Check the WAN connection, then save them or restore the previous configuration.":
    "Настройки действуют временно. Проверьте соединение WAN, затем сохраните настройки или восстановите прежнюю конфигурацию.",
  "Settings were saved. The server will finish recovery when the API restarts.":
    "Настройки сохранены. Сервер завершит восстановление при перезапуске API.",
  "Sign in": "Войти",
  "Sign in again to continue.": "Войдите снова, чтобы продолжить.",
  "Sign in again to import a subscription.":
    "Войдите снова, чтобы импортировать подписку.",
  "Sign in as administrator before restoring a backup.":
    "Войдите как администратор перед восстановлением резервной копии.",
  "Sign in as administrator to download this file.":
    "Войдите как администратор, чтобы скачать файл.",
  "Sign in as administrator to view the dashboard.":
    "Войдите как администратор, чтобы открыть панель.",
  "Sign in as administrator to view this section.":
    "Войдите как администратор, чтобы открыть раздел.",
  "Sign in to view network interfaces and DHCP status.":
    "Войдите, чтобы просмотреть интерфейсы и состояние DHCP.",
  "Sign in with an active administrator account to run WAN diagnostics.":
    "Войдите как администратор для диагностики WAN.",
  "Sign out": "Выйти",
  "sing-box rejected the profile during validation.":
    "sing-box отклонил профиль при проверке.",
  "sing-box rejected the test configuration.":
    "sing-box отклонил тестовую конфигурацию.",
  Skipped: "Пропущено",
  "Speed unknown": "Скорость неизвестна",
  "Stale measurement": "Устаревшее измерение",
  "Startup failed. The previous proxy profile was restored.":
    "Запуск не удался. Прежний профиль прокси восстановлен.",
  "Static IPv4 settings": "Статический IPv4",
  "Current WAN profile": "Текущий профиль WAN",
  "WAN configuration draft": "Черновик настроек WAN",
  "Reading WAN profile…": "Чтение профиля WAN…",
  "WAN profile unavailable": "Профиль WAN недоступен",
  "WAN mode": "Режим WAN",
  "WAN DHCP disconnect": "Отключение WAN DHCP",
  "WAN temporarily disconnected": "WAN временно отключён",
  "The router checks and confirms LAN DNS automatically. Wait for the result.":
    "Роутер сам проверяет и подтверждает DNS для LAN. Дождитесь результата.",
  "The router will reconnect WAN automatically.":
    "Роутер автоматически восстановит WAN.",
  "The router enabled WAN DHCP again.": "Роутер снова запустил DHCP на WAN.",
  "Waiting for a DHCP server. The router will keep trying.":
    "Ожидание DHCP-сервера. Роутер продолжит попытки.",
  "Open the management HTTPS panel through SSH to operate WAN DHCP.":
    "Для управления DHCP на WAN откройте HTTPS-панель управления через SSH.",
  "The WAN profile changed. Review it and try again.":
    "Профиль WAN изменился. Проверьте его и повторите действие.",
  "This operation requires a managed WAN DHCP profile.":
    "Для операции требуется управляемый DHCP-профиль WAN.",
  "Finish the pending network transaction first.":
    "Сначала дождитесь завершения сетевой транзакции.",
  "Unable to complete the WAN DHCP operation.":
    "Операция DHCP на WAN не завершена.",
  "DHCP lease remaining": "Осталось до истечения аренды DHCP",
  "DHCP server": "Сервер DHCP",
  "{seconds} sec": "{seconds} с",
  "Use DHCP": "Использовать DHCP",
  "Switch to DHCP temporarily": "Временно переключить на DHCP",
  "The WAN mode change is awaiting confirmation.":
    "Смена режима WAN ожидает подтверждения.",
  "Select a managed base WAN profile first.":
    "Сначала выберите управляемый базовый профиль WAN.",
  "A separate management connection is required.":
    "Требуется отдельное подключение для управления.",
  "The WAN subnet overlaps the LAN subnet.":
    "Подсеть WAN пересекается с подсетью LAN.",
  "Netmask (for an address without a prefix)":
    "Маска подсети (для адреса без префикса)",
  "Save Static IPv4 draft": "Сохранить черновик Static IPv4",
  "Static IPv4 draft saved.": "Черновик Static IPv4 сохранён.",
  "The draft changed. Reload the page to review it.":
    "Черновик изменился. Перезагрузите страницу, чтобы проверить его.",
  "Could not save the Static IPv4 draft. Check the address, gateway and DNS.":
    "Не удалось сохранить черновик Static IPv4. Проверьте адрес, шлюз и DNS.",
  "WAN IPv4 mode": "Режим IPv4 WAN",
  "Renew DHCP lease": "Обновить аренду DHCP",
  "Disconnect WAN temporarily": "Временно отключить WAN",
  "Confirm temporary disconnect": "Подтвердить временное отключение",
  "The WAN connection will pause. The router will bring the WAN link back automatically.":
    "Соединение WAN временно прервётся. Роутер восстановит его автоматически.",
  "Static IPv4": "Статический IPv4",
  "Static IPv4 is active": "Статический IPv4 активен",
  "Waiting for WAN settings": "Ожидание параметров WAN",
  "External configuration": "Внешняя конфигурация",
  "Unsupported WAN configuration": "Неподдерживаемая конфигурация WAN",
  "Physical WAN port": "Физический порт WAN",
  "Effective WAN device": "Рабочий интерфейс WAN",
  "Direct route": "Прямой маршрут",
  Priority: "Приоритет",
  "Static IPv6 requires the active physical WAN port.":
    "Для статического IPv6 требуется активный физический порт WAN.",
  "Static route": "Статический маршрут",
  "Static routes and IPv6": "Статические маршруты и IPv6",
  "Static WAN settings could not be applied.":
    "Не удалось применить статические настройки WAN.",
  "Status is read from systemd-networkd. This page does not apply or change network settings.":
    "Страница отображает данные systemd-networkd без изменения сетевых настроек.",
  "Status refreshes automatically every {seconds} seconds.":
    "Статус обновляется автоматически каждые {seconds} с.",
  "Storage used": "Использование диска",
  "Subscription import results": "Результаты импорта подписки",
  "Subscription URL or contents": "Адрес или содержимое подписки",
  System: "Система",
  "Contents and space": "Состав и свободное место",
  "Configuration busy. Refresh the estimate after the operation finishes.":
    "Настройки заняты. Обновите оценку после завершения операции.",
  "Manual download": "Копия на этот компьютер или телефон",
  "Enter the administrator password to authorize this download.":
    "Введите пароль администратора для разрешения скачивания.",
  "These settings require encryption. Enter a backup passphrase and authorize again.":
    "Для этих настроек обязательно шифрование. Задайте пароль копии и заново подтвердите скачивание.",
  "One authorization covers one download. The browser checks SHA-256 before saving.":
    "Разрешение действует на одно скачивание. Перед сохранением браузер проверит SHA-256.",
  "Clear fields": "Очистить поля",
  "Refresh schedule": "Обновить расписание",
  "Local storage policy": "Хранение на роутере",
  "Check an archive and select changes": "Проверка архива и выбор изменений",
  "A preview checks the archive without applying it. Applying requires a new authorization and ends all sessions.":
    "Предпросмотр проверяет архив без применения. Для восстановления нужно новое разрешение. После применения завершатся все сеансы.",
  "Select a non-empty backup file.": "Выберите непустой файл резервной копии.",
  "Could not verify the archive. Check the file and try again.":
    "Не удалось проверить архив. Проверьте файл и повторите попытку.",
  "The restore result is unknown. Check the router and preview again before retrying.":
    "Результат восстановления неизвестен. Проверьте состояние роутера и заново откройте предпросмотр перед повторной попыткой.",
  "No changes are available for this archive.":
    "В этом архиве нет доступных для применения изменений.",
  "System backup": "Резервная копия системы",
  "System default": "Системный по умолчанию",
  "SYSTEM SERVICE": "СИСТЕМНАЯ СЛУЖБА",
  "System uptime": "Время работы системы",
  "The administrator password is incorrect.": "Неверный пароль администратора.",
  "The administrator session has ended. Check your session.":
    "Сеанс администратора завершён. Проверьте сеанс.",
  "The authentication request could not be completed. Try again.":
    "Не удалось выполнить запрос аутентификации. Повторите попытку.",
  "This ZIP is unencrypted and may contain credentials. Keep it private.":
    "ZIP не зашифрован и может содержать учётные данные. Храните его в закрытом месте.",
  "These settings require encryption. Clear the legacy ZIP checkbox and enter a backup passphrase.":
    "Для этих настроек требуется шифрование. Снимите флажок ZIP без шифрования и задайте пароль копии.",
  "Configuration busy or changed. Retry with a new authorization.":
    "Конфигурация занята или изменилась. Подтвердите пароль и повторите попытку.",
  "The backup could not be downloaded. Try again after pending changes are resolved.":
    "Не удалось скачать резервную копию. Дождитесь завершения текущих изменений и повторите попытку.",
  "The change could not be completed. Check the DHCP lease and try again before the rollback deadline.":
    "Не удалось завершить изменение. Проверьте аренду DHCP и повторите попытку до отката.",
  "The check timed out.": "Время проверки истекло.",
  "The check was canceled.": "Проверка отменена.",
  "The confirmation window ended. The previous WAN settings should now be restored.":
    "Срок подтверждения истёк. Должны восстановиться прежние настройки WAN.",
  "The connection was interrupted. Check the router before retrying.":
    "Соединение прервано. Проверьте маршрутизатор перед повтором.",
  "The current proxy profile is unavailable.":
    "Текущий профиль прокси недоступен.",
  "The failure report could not be downloaded. Try again.":
    "Не удалось скачать отчёт о сбое. Повторите попытку.",
  "The gateway must be a usable address in the WAN subnet.":
    "Шлюз должен иметь допустимый адрес в подсети WAN.",
  "The HTTPS check failed.": "Проверка HTTPS завершилась ошибкой.",
  "The HTTPS request through this server failed.":
    "Запрос HTTPS через этот сервер завершился ошибкой.",
  "The LAN overlaps {prefix} on {interfaces}.":
    "LAN пересекается с подсетью {prefix} на {interfaces}.",
  "The LAN request could not be completed.": "Не удалось выполнить запрос LAN.",
  "The new LAN gateway matches a configured DNS upstream. Change the DNS upstream first.":
    "Новый шлюз LAN совпадает с адресом DNS-сервера. Сначала измените адрес DNS-сервера.",
  "The operation failed. Check LAN and WAN before retrying.":
    "Операция завершилась ошибкой. Проверьте LAN и WAN перед повтором.",
  "The previous profile could not be restarted. Recovery is pending.":
    "Не удалось запустить прежний профиль. Ожидается восстановление.",
  "The previous WAN configuration was restored.":
    "Прежняя конфигурация WAN восстановлена.",
  "The previous WAN settings could not be restored yet.":
    "Восстановление прежних настроек WAN пока не завершено.",
  "The profile contains invalid groups, rules, or destinations.":
    "Профиль содержит недопустимые группы, правила или цели.",
  "The reservation list is full.": "Список резервирований заполнен.",
  "The reserved IPv6 routing resources are already in use.":
    "Зарезервированные ресурсы маршрутизации IPv6 уже используются.",
  "The restore did not finish. Check the router before retrying.":
    "Восстановление не завершено. Проверьте маршрутизатор перед повтором.",
  "The rollback deadline has passed. Checking WAN status.":
    "Срок отката истёк. Проверяем состояние WAN.",
  "The route or IPv6 prefix overlaps a connected network.":
    "Маршрут или префикс IPv6 пересекается с подключённой сетью.",
  "The router API is not responding. We’ll retry automatically.":
    "API маршрутизатора не отвечает. Проверка повторится автоматически.",
  "The router API is responding normally.": "API маршрутизатора отвечает.",
  "The router could not access the saved subscription.":
    "Маршрутизатор не смог открыть сохранённую подписку.",
  "The router could not resolve the server address.":
    "Маршрутизатор не смог разрешить адрес сервера.",
  "The router could not verify the new LAN. Automatic rollback remains armed until the deadline.":
    "Маршрутизатор не смог проверить новую LAN. Автоматический откат сработает по истечении срока.",
  "The router returned an invalid rollback transaction.":
    "Маршрутизатор вернул недопустимую операцию отката.",
  "The saved subscription changed. Reload before checking.":
    "Сохранённая подписка изменилась. Обновите её перед проверкой.",
  "The selected entry is no longer available.":
    "Выбранная запись больше недоступна.",
  "The selected entry requires unsupported options.":
    "Выбранная запись требует неподдерживаемых параметров.",
  "The server must resolve to a public address.":
    "Имя сервера должно разрешаться в публичный адрес.",
  "The sing-box check could not start.": "Не удалось начать проверку sing-box.",
  "The subscription could not be downloaded.": "Не удалось скачать подписку.",
  "The subscription exceeds the size or entry limit.":
    "Превышен размер подписки или лимит записей.",
  "The temporary proxy did not become ready.":
    "Временный прокси не успел запуститься.",
  "The test destination returned an unexpected status.":
    "Тестовый узел вернул неожиданный статус.",
  "The WAN port has no active link.": "На порту WAN нет соединения.",
  "The WAN settings could not be confirmed. Automatic rollback remains armed.":
    "Не удалось подтвердить настройки WAN. Таймер автоматического отката активен.",
  "The WAN transaction could not be completed.":
    "Не удалось завершить изменение WAN.",
  "The ZIP exceeds 32 MiB.": "Размер ZIP превышает 32 МиБ.",
  "This backup failed ZIP, checksum, or SQLite validation.":
    "Резервная копия не прошла проверку ZIP, контрольной суммы или SQLite.",
  "This confirms the selection in the page only. It does not change network settings.":
    "Подтверждение сохраняет выбор на странице без изменения настроек сети.",
  "This reservation was removed. Refresh the list.":
    "Резервирование удалено. Обновите список.",
  "Too many attempts. Try again in {seconds} seconds.":
    "Слишком много попыток. Повторите через {seconds} с.",
  "Too many attempts. Try again later.":
    "Слишком много попыток. Повторите позже.",
  "Unable to apply the proxy profile.": "Не удалось применить профиль прокси.",
  "Unable to check access. Retrying…":
    "Не удалось проверить доступ. Повторяем проверку…",
  "Unable to check the administrator session.":
    "Не удалось проверить сеанс администратора.",
  "Unable to check this server.": "Не удалось проверить сервер.",
  "Unable to import the subscription.": "Не удалось импортировать подписку.",
  unavailable: "недоступна",
  Unavailable: "Недоступно",
  unknown: "неизвестно",
  unmanaged: "не управляется",
  "Unsupported protocol.": "Протокол не поддерживается.",
  "Unsupported server options.": "Параметры сервера не поддерживаются.",
  Untagged: "Без тега",
  Unverified: "Не проверено",
  Upload: "Отправка",
  Use: "Откройте",
  "Use a different password that is at least 12 characters long.":
    "Укажите другой пароль длиной не менее 12 символов.",
  "Use an HTTPS subscription URL on a public host.":
    "Укажите HTTPS-адрес подписки на публичном узле.",
  "Use router DNS only for routed TCP and UDP port 53":
    "Использовать DNS маршрутизатора для перенаправляемых запросов TCP и UDP на порт 53",
  "Use unique WAN ports per protocol, valid LAN host addresses and IPv4 address lists with up to 32 entries each.":
    "Укажите уникальные порты WAN для каждого протокола и допустимые адреса узлов LAN. В каждом списке IPv4 может быть до 32 адресов.",
  "Verify traffic and management access before confirming.":
    "Перед подтверждением проверьте трафик и доступ к управлению.",
  Retry: "Повторить",
  "Waiting for matching network status.":
    "Ожидаем совпадения данных формы и сетевого журнала.",
  "VLAN egress priority (PCP)": "Приоритет исходящих кадров VLAN (PCP)",
  "VLAN ID": "ID VLAN",
  waiting: "ожидание",
  "Waiting for a DHCP lease": "Ожидание аренды DHCP",
  "Waiting for the first response…": "Ожидание первого ответа…",
  "Waiting for the first saved measurement.":
    "Ожидание первого сохранённого измерения.",
  "WAN and LAN must use different interfaces.":
    "Для WAN и LAN нужны разные интерфейсы.",
  "WAN checks finished": "Проверки WAN завершены",
  "WAN checks passed": "Проверки WAN пройдены",
  "WAN CONFIGURATION": "НАСТРОЙКА WAN",
  "WAN DHCP status": "Состояние DHCP на WAN",
  "WAN DHCP status is unavailable. Refresh to try again.":
    "Состояние DHCP на WAN недоступно. Обновите данные.",
  "WAN diagnostics": "Диагностика WAN",
  "WAN diagnostics are unavailable.": "Диагностика WAN недоступна.",
  "WAN DNS": "DNS на WAN",
  "WAN DNS resolution failed": "Не удалось разрешить имена через DNS на WAN",
  "WAN gateway": "Шлюз WAN",
  "WAN gateway could not be verified": "Не удалось проверить шлюз WAN",
  "WAN gateway is missing or unreachable":
    "Шлюз WAN отсутствует или недоступен",
  "WAN has no current IPv4 address. Check overlap again after it connects.":
    "У WAN пока нет IPv4-адреса. Проверьте пересечение после подключения.",
  "WAN has no usable IPv4 address": "У WAN нет допустимого IPv4-адреса",
  "WAN interface": "Интерфейс WAN",
  "WAN IPv6 address / prefix": "IPv6-адрес и префикс WAN",
  "WAN IPv6 next hop": "Следующий узел IPv6 на WAN",
  "WAN line request failed.": "Запрос к линии WAN завершился ошибкой.",
  "WAN line settings saved.": "Настройки линии WAN сохранены.",
  "WAN line status is unavailable.": "Состояние линии WAN недоступно.",
  "WAN link": "Соединение WAN",
  "WAN link is down": "Соединение WAN отсутствует",
  "WAN link state is unavailable": "Состояние соединения WAN недоступно",
  "WAN port": "Порт WAN",
  "WAN settings could not be applied. Check that the WAN port has an active link and retry.":
    "Не удалось применить настройки WAN. Проверьте соединение на порту WAN и повторите попытку.",
  "Shared WAN IPv4. CGNAT may prevent inbound connections.":
    "Общий IPv4 на WAN. CGNAT может блокировать входящие соединения.",
  "Private WAN IPv4. Check for double NAT upstream.":
    "Частный IPv4 на WAN. Проверьте, нет ли двойного NAT у вышестоящего роутера.",
  "WAN reachability requires an external test. Ranges map in order from the LAN port. Up to 128 protocol and port pairs, including disabled rules.":
    "Доступность снаружи проверяйте отдельным подключением. Диапазон переносится по порядку с указанного порта LAN. Лимит — 128 пар протокол/порт с учётом выключенных правил.",
  "Forward name": "Имя проброса",
  "IPv4 hairpin for the main LAN":
    "Доступ по WAN IPv4 из основной сети LAN (hairpin)",
  "Last WAN port (optional)": "Последний порт WAN (необязательно)",
  "Allowed sources including hairpin (IPv4 or CIDR, one per line)":
    "Разрешённые источники, включая hairpin (IPv4 или CIDR, по одному в строке)",
  "WAN source address lists": "Списки адресов источников WAN",
  "WAN transaction failed.": "Операция изменения WAN завершилась ошибкой.",
  "Logical LAN": "Логическая сеть LAN",
  "LAN ready": "LAN готова",
  "LAN not ready": "LAN ещё не готова",
  "The router confirmed the LAN profile.": "Роутер подтвердил профиль LAN.",
  "LAN profile unmanaged": "Профиль LAN не управляется панелью",
  "The router restored the previous LAN settings.":
    "Роутер восстановил прежние настройки LAN.",
  "The router could not complete LAN recovery. Check through the management connection.":
    "Роутер не завершил восстановление LAN. Проверьте состояние через подключение для управления.",
  "Preview LAN change": "Предпросмотр изменения LAN",
  "Preview the LAN change before applying it.":
    "Проверьте изменения LAN перед применением.",
  "The LAN or its dependencies changed. Preview the change again.":
    "LAN или зависимые настройки изменились. Повторите предпросмотр.",
  "LAN change preview": "Предпросмотр изменения LAN",
  "LAN IPv4 gateway": "IPv4-шлюз LAN",
  "LAN prefix or subnet mask": "Префикс или маска подсети LAN",
  "Enter a prefix length such as 24 or a subnet mask such as 255.255.255.0.":
    "Укажите длину префикса, например 24, или маску, например 255.255.255.0.",
  "DHCP reservations: {count}": "Резервации DHCP: {count}",
  "Port forwards: {count}": "Правила перенаправления портов: {count}",
  "Additional blocked dependencies: {count}":
    "Другие несовместимые записи: {count}",
  "Existing reservations and port forwards remain valid.":
    "Текущие резервации и правила перенаправления совместимы.",
  "Management URL": "URL панели управления",
  "Sign in again after reconnecting. If the page stays unreachable, wait for rollback, renew the lease again and reopen the previous LAN, or use the management tunnel to restore it.":
    "После переподключения войдите снова. Если страница недоступна, дождитесь отката, обновите аренду и откройте прежнюю LAN. Через туннель управления можно запустить откат сразу.",
  "WAN status and diagnostics": "Состояние и диагностика WAN",
  "WAN status is unavailable.": "Состояние WAN недоступно.",
  Unknown: "Неизвестно",
  "Reading WAN status…": "Чтение состояния WAN…",
  "Stale WAN status": "Устаревшее состояние WAN",
  "Status observed": "Состояние проверено",
  "Stale diagnostic result": "Устаревший результат диагностики",
  "Internet up": "Интернет доступен",
  "Internet down": "Интернет недоступен",
  "Internet status unknown": "Доступность интернета неизвестна",
  "The active WAN path could not be verified":
    "Не удалось определить активный путь WAN",
  "WAN TCP connection failed": "Не удалось установить TCP-соединение через WAN",
  "WAN HTTPS check failed": "Проверка HTTPS через WAN завершилась ошибкой",
  "PPPoE authentication failed": "Ошибка аутентификации PPPoE",
  "PPPoE access concentrator did not respond": "Концентратор PPPoE не ответил",
  "PPPoE session disconnected": "Сеанс PPPoE разорван",
  "Private IPv4": "Частный IPv4",
  "Shared IPv4 (CGNAT)": "Общий IPv4 (CGNAT)",
  "Public interface IPv4": "Публичный IPv4 интерфейса",
  "Special-use IPv4": "IPv4 специального назначения",
  "Mixed IPv4 address scopes": "IPv4 разных областей действия",
  "Observed public IPv4": "Внешний наблюдаемый IPv4",
  "Public IPv4 lookup failed": "Не удалось узнать публичный IPv4",
  "DHCP lease": "Аренда DHCP",
  "Lease age": "Возраст аренды",
  "Lease remaining": "До истечения аренды",
  "PPPoE session duration": "Длительность сеанса PPPoE",
  "Last WAN error": "Последняя ошибка WAN",
  "IPv4 diagnostic traffic uses the active WAN interface.":
    "Диагностический трафик IPv4 идёт через активный интерфейс WAN.",
  "Look up the public IPv4 for this check":
    "Узнать публичный IPv4 в этой проверке",
  "The optional public IPv4 lookup sends a request to Cloudflare, which can see your public address.":
    "Поиск публичного IPv4 отправит запрос в Cloudflare. Сервис увидит ваш публичный адрес.",
};
