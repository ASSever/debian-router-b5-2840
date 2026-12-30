# Владельцы ресурсов маршрутизатора

Инвентарь описывает r67. Реальная картина зависит от установленных компонентов, настроек оператора и подтверждённых транзакций. [ADR 60](adr/config-ownership.md) фиксирует порядок блокировок и правила обращения с внешними ресурсами.

- **Desired** — сохранённое намерение оператора. В текущем релизе оно распределено между профилями и прикладными файлами. Без общего хранилища отсутствие отдельного поля нельзя трактовать как отключение функции.
- **Applied** — активный файл, поколение или транзакция, которую текущий компонент применил. Наличие файла само по себе не доказывает применение.
- **Observed** — данные работающей службы или ядра, а для истории ещё время измерения. При недоступном read-back фиксируем неизвестное состояние.

## Реестр идентификаторов

`managed` указывает штатного писателя, `conditional` требует подтвердить происхождение и конфигурацию, `external` остаётся у Debian, оператора или отдельной подсистемы. Признак в последнем столбце — префикс первой строки, если он предусмотрен кодом. Символ `<id>` обозначает идентификатор транзакции. Наличие одноимённого ресурса не даёт прав на его замену.

| Kind | Identifier | Policy | Owner / source | Fingerprint |
|---|---|---|---|---|
| file | `/etc/systemd/network/10-wan.network` | conditional | Агент StaticWAN и PPPoE, профиль WAN администратора может предшествовать установке | — |
| file | `/etc/systemd/network/09-router-wan.network` | conditional | Агент WAN line, профиль родительского порта | `# router-wan-line ` |
| file | `/etc/systemd/network/09-router-wan-vlan.network` | conditional | Агент WAN line, производный файл дочернего интерфейса | — |
| file | `/etc/systemd/network/09-router-wan-vlan.netdev` | conditional | Агент WAN line, производный файл VLAN | — |
| file | `/etc/systemd/network/20-lan.network` | conditional | Агент LAN | `# router-lan ` |
| file | `/etc/systemd/network/19-router-lan.<VID>.netdev` | conditional | Агент LAN, дочерний 802.1Q-интерфейс | `# debian-router LAN bridge` |
| file | `/etc/systemd/network/19-router-lan.<VID>.network` | conditional | Агент LAN, адрес и forwarding дочернего интерфейса | `# debian-router LAN bridge` |
| file | `/etc/systemd/network/20-router-dhcp.hosts` | conditional | Агент DHCP reservations, только для управляемого LAN | — |
| file | `/etc/systemd/network/10-wan.network.d/50-router-ipv6.conf` | conditional | Агент routed IPv6 | `# Managed by debian-router-b5-2840 (routed IPv6)\n` |
| file | `/etc/systemd/network/20-lan.network.d/50-router-ipv6.conf` | conditional | Агент routed IPv6 | `# Managed by debian-router-b5-2840 (routed IPv6)\n` |
| file | `/var/lib/debian-router-agent/wan-static` | managed | Агент, журналы и снимки транзакций WAN/LAN/firewall/routing | — |
| file | `/var/lib/debian-router-agent/wan-pppoe` | managed | Агент, транзакции PPPoE | — |
| file | `/var/lib/debian-router-agent/pppoe-active/options` | managed | Агент PPPoE пишет, pppd читает | — |
| file | `/var/lib/debian-router-agent/lan-dns-settings.json` | managed | Агент LAN DNS | — |
| file | `/var/lib/debian-router-agent/lan-dnsmasq.conf` | managed | Агент формирует после применения LAN/DNS | — |
| file | `/var/lib/debian-router-agent/lan-vlan-dnsmasq.conf` | managed | Агент LAN, отдельные VLAN DHCP/DNS | — |
| file | `/var/lib/debian-router-agent/lan-vlan-guard.nft` | managed | Агент LAN, временное ограждение при смене VLAN | — |
| file | `/var/lib/debian-router-agent/lan-nftables.conf` | managed | Агент компилирует из LAN/DNS | — |
| file | `/run/debian-router-agent/sqm-<id>` | managed | Профиль SQM 0600 для LoadCredential, удаляется после запуска службы | — |
| file | `/var/lib/debian-router-agent/sqm-profile.json` | managed | SQM, выключенный профиль 0600, не заменяет маркер текущего IFB | — |
| file | `/run/debian-router-sqm/state.json` | managed | Временные параметры и маркер владения IFB, каталог 0700, файл 0600 | — |
| file | `/run/debian-router-lan/dnsmasq.pid` | managed | LAN dnsmasq и systemd RuntimeDirectory | — |
| file | `/var/lib/debian-router-lan/leases/dnsmasq.leases` | managed | LAN dnsmasq, наблюдаемая аренда | — |
| file | `/var/lib/debian-router-agent/firewall.json` | managed | Агент, включённое состояние и снимок настроек ядра | — |
| file | `/var/lib/debian-router-agent/igd-permissions.json` | managed | Агент, разрешения двух клиентов изолированной LAN | — |
| file | `/var/lib/debian-router-agent/firewall-rules.json` | managed | Агент, прикладные правила | — |
| file | `/var/lib/debian-router-agent/firewall.nft` | managed | Агент, скомпилированный firewall | — |
| file | `/var/lib/debian-router-agent/routing.json` | managed | Агент, желаемые статические маршруты и IPv6 | — |
| file | `/var/lib/debian-router-agent/ipv6-runtime.json` | managed | Агент, исходные флаги ядра для возврата | — |
| file | `/var/lib/debian-router-transfer/selection` | managed | router-api transfer, локальный выбор и запреты получателя. В обычную копию не входит | — |
| file | `/var/lib/debian-router-transfer/<id>.age` | managed | router-api transfer, объект age по SHA-256, активация служб запрещена | — |
| file | `/var/lib/debian-router-b5-2840/proxy-subscription.json` | managed | API атомарно сохраняет каталог источников и стабильные ID | — |
| file | `/etc/debian-router-sing-box.json` | conditional | Штатный начальный профиль установщика, отдельный legacy путь | — |
| file | `/var/lib/debian-router-agent/proxy-routing` | managed | Установщик готовит initial, ProfileManager публикует поколения | — |
| link | `/var/lib/debian-router-agent/proxy-routing/active` | managed | ProfileManager переключает, sing-box читает | — |
| file | `/var/lib/debian-router-agent/proxy-routing/pending` | managed | Журнал незавершённого переключения ProfileManager | — |
| file | `/etc/debian-router-b5-2840/zapret` | conditional | Профили оператора, zapret-config.sh устанавливает поколения | — |
| link | `/etc/debian-router-b5-2840/zapret/current` | conditional | zapret-config.sh переключает, Zapret читает | — |
| file | `/etc/debian-router-b5-2840/monitor.json` | conditional | Оператор задаёт цели, monitor читает или использует встроенные defaults | — |
| file | `/var/lib/debian-router-monitor/monitor.db` | managed | Monitor, наблюдаемая SQLite история | — |
| file | `/etc/debian-router-b5-2840/failover.json` | conditional | Оператор разрешает failover, служба читает | — |
| file | `/etc/debian-router-b5-2840/recovery.json` | conditional | Оператор разрешает recovery, служба читает | — |
| file | `/etc/debian-router-b5-2840/mqtt.json` | conditional | Оператор настраивает MQTT, служба читает | — |
| file | `/etc/debian-router-b5-2840/ddns.json` | conditional | Оператор настраивает DDNS, служба читает | — |
| file | `/var/lib/debian-router-ddns/status.json` | managed | DDNS, наблюдаемое состояние | — |
| file | `/var/lib/debian-router-b5-2840/archive-schedule.json` | managed | API, расписание и квота архива | — |
| file | `/var/lib/debian-router-b5-2840/archive-records.json` | managed | API, итоги попыток без данных архива | — |
| file | `/var/lib/debian-router-b5-2840/archive-protected.json` | managed | API, защита проверенной копии от ротации | — |
| file | `/var/lib/debian-router-b5-2840/archive-restored.json` | managed | API, завершённое выборочное восстановление | — |
| file | `/var/lib/debian-router-b5-2840/scheduled/<id>.age` | managed | API, зашифрованный архив | — |
| file | `/var/lib/debian-router-b5-2840/scheduled/<id>.age.report` | managed | API, локальная проверка записанных байтов | — |
| file | `/var/lib/debian-router-b5-2840/router.db` | managed | API, настройки/администратор/сеансы, SQLite | — |
| file | `/var/lib/debian-router-b5-2840/metrics.db` | managed | Сборщик API, наблюдаемая SQLite история трафика | — |
| file | `/var/lib/debian-router-b5-2840/tls` | conditional | API создаёт loopback пару, оператор может предоставить свою | — |
| file | `/var/lib/debian-router-b5-2840/tls-lan` | conditional | API создаёт LAN пару, закрытый ключ и сертификат | — |
| file | `/var/lib/debian-router-b5-2840/restore-pending.json` | managed | API, координация восстановления | — |
| file | `/var/lib/debian-router-agent/restore-journal.json` | managed | Agent restore-worker, исходные конфиги и статус | — |
| file | `/var/lib/debian-router-agent/restore-network` | managed | Agent restore-worker, удержание сетевых операций до нового boot ID | — |
| link | `/opt/debian-router-b5-2840/current` | managed | Установщик активирует релиз приложения | — |
| link | `/opt/debian-router-b5-2840/agent-current` | managed | Установщик активирует привилегированный агент | — |
| file | `/etc/docker/daemon.json` | conditional | Docker администратор или явный router-containers.sh, только совместимое полное содержимое | — |
| file | `/var/lib/docker` | external | Docker Engine, включая volumes и данные Portainer | — |
| file | `/etc/ssh` | external | Debian и владелец канала управления | — |
| file | `/etc/network/interfaces` | external | Debian и администратор | — |
| file | `/etc/wpa_supplicant` | external | Debian и владелец management Wi-Fi | — |
| file | `/etc/NetworkManager` | external | Debian и администратор | — |
| file | `/etc/resolv.conf` | external | Debian/resolved или оператор | — |
| file | `/etc/dnsmasq.conf` | external | Системная dnsmasq или администратор | — |
| file | `/etc/nftables.conf` | external | Debian или администратор | — |
| file | `/etc/sysctl.d` | external | Debian или администратор | — |
| file | `/etc/ppp/peers` | external | Администратор pppd | — |
| file | `/etc/sing-box/config.json` | external | Внешняя установка sing-box | — |
| file | `/etc/iproute2/rt_tables` | external | Debian или администратор | — |
| file | `/var/lib/debian-router-coordinator.pending` | managed | Координатор, запрет записи до завершения подготовки или возврата | — |
| file | `/var/lib/debian-router-coordinator/decisions` | managed | Координатор, локальные квитанции подготовки | — |
| file | `/var/lib/debian-router-coordinator/scratch/<owner>` | managed | Координатор, снимки подготовки | — |
| file | `/var/lib/debian-router-trial/decisions` | managed | Координатор, отдельные квитанции испытания таймера | — |
| file | `/var/lib/debian-router-trial/scratch/<owner>` | managed | Координатор, проверяемые снимки испытания | — |
| file | `/var/lib/debian-router-services/decisions` | managed | Координатор, последние решения по настройкам служб | — |
| file | `/var/lib/debian-router-services/scratch/services` | managed | Координатор, временные закрытые образы параметров без сеансов и содержимого ключей | — |
| file | `/var/lib/debian-router-foundation/decisions` | managed | Координатор, последние решения по сетевым профилям | — |
| file | `/var/lib/debian-router-foundation/scratch/foundation` | managed | Координатор, закрытые исходные и конечные профили сети, доступ, присутствие и байты зависимых файлов | — |
| file | `/var/lib/debian-router-operations/decisions` | managed | Координатор файла, локальные квитанции, изменённые классы, причины и итог | — |
| file | `/var/lib/debian-router-operations/scratch/foundation` | managed | Координатор файла, закрытый образ сетевых профилей и настроек служб на время операции | — |
| file | `/var/lib/debian-router-trial/value` | managed | Координатор, фиксированный тестовый файл | — |
| file | `/etc/systemd/system/debian-router-trial-<id>.timer` | managed | Координатор, одноразовый таймер | — |
| file | `/etc/systemd/system/debian-router-trial-<id>.service` | managed | Координатор, возврат на сроке или при загрузке | — |
| link | `/etc/systemd/system/multi-user.target.wants/debian-router-trial-<id>.service` | managed | Координатор, только пока журнал активен | — |
| unit | `debian-router-trial-<id>.timer` | managed | Координатор, проверка фактического срока через systemd | — |
| unit | `debian-router-trial-<id>.service` | managed | Координатор, внешний обработчик, для сетевого возврата разрешён также netlink | — |
| unit | `debian-router-api.service` | managed | install.sh, приложение | — |
| unit | `debian-router-agent.service` | managed | install.sh, привилегированный агент | — |
| unit | `debian-router-management.service` | managed | upgrade_guard.py, проверка входа до WAN | — |
| link | `/etc/systemd/system/systemd-networkd.service.requires/debian-router-management.service` | managed | upgrade_guard.py, обязательная зависимость networkd | — |
| lock | `/run/lock/debian-router-management.lock` | managed | management_guard.py, сериализация проверки и записи | — |
| unit | `debian-router-pppoe.service` | managed | install.sh, агент управляет экземпляром pppd | — |
| unit | `debian-router-sqm.service` | managed | Временная служба SQM, IFB b5sqmu/b5sqmd, собственные перенаправления clsact с pref 41140 на WAN или основной LAN, классы клиентов на IFB с flower 41151–41158 | — |
| unit | `debian-router-resolver.service` | managed | Временная служба явного профиля LAN DNS, DynamicUser, порт 15353 на loopback | — |
| unit | `debian-router-lan-dnsmasq.service` | managed | Агент создаёт transient unit | — |
| unit | `debian-router-lan-vlans-dnsmasq.service` | managed | Агент создаёт transient unit для VLAN DHCP/DNS | — |
| unit | `debian-router-wan-static-<id>.timer` | managed | Агент, сторожевой таймер сетевой транзакции | — |
| unit | `debian-router-wan-static-<id>.service` | managed | systemd-run, откат WAN/LAN/firewall/routing | — |
| unit | `debian-router-wan-pppoe-<id>.timer` | managed | Агент, сторожевой таймер PPPoE | — |
| unit | `debian-router-wan-pppoe-<id>.service` | managed | systemd-run, откат PPPoE | — |
| unit | `debian-router-sing-box.service` | managed | install.sh создаёт unit, профиль применяет агент | — |
| unit | `debian-router-zapret.service` | managed | install.sh и system/debian-router-zapret.service | — |
| unit | `debian-router-monitor.service` | managed | install.sh и system/debian-router-monitor.service | — |
| unit | `debian-router-failover.service` | managed | install.sh, включение зависит от конфигурации | — |
| unit | `debian-router-recovery.service` | managed | install.sh, включение зависит от конфигурации | — |
| unit | `debian-router-mqtt.service` | managed | install.sh, включение зависит от конфигурации | — |
| unit | `debian-router-ddns.service` | managed | install.sh, включение зависит от конфигурации | — |
| unit | `debian-router-docker-install-rollback.timer` | managed | Опциональный установщик контейнеров, transient | — |
| unit | `debian-router-docker-install-rollback.service` | managed | Опциональный установщик контейнеров, transient | — |
| unit | `docker.service` | external | Docker/Debian, включается отдельно опциональным установщиком | — |
| unit | `docker.socket` | external | Docker/Debian, опциональный установщик проверяет переопределения | — |
| unit | `ssh.service` | external | Debian и владелец management | — |
| unit | `systemd-networkd.service` | external | Debian, читает профили, агент вызывает точечный reconfigure | — |
| unit | `systemd-resolved.service` | external | Debian, системный resolver | — |
| nft | `inet:debian_router_lan` | managed | Агент LAN, доступ к DHCP/DNS и management LAN | — |
| nft | `inet:debian_router_edge` | managed | Агент firewall, WAN ACL и IPv4 NAT | — |
| nft | `inet:debian_router_management` | managed | management_guard.py, базовый запрет управления с недоверенного входа | — |
| nft | `arp:debian_router_move_<id>` | managed | Владелец сети, временный контроль ARP на WAN до готовности шлюза | — |
| nft | `inet:debian_router_move_<id>` | managed | Владелец сети, временная блокировка транзита на управляемых портах | — |
| nft | `inet:debian_router_vlan_guard` | managed | Агент LAN, временное ограждение на время транзакции VLAN | — |
| nft | `inet:router_traffic` | managed | Агент counters, отдельные таблица и накопление | — |
| file | `/var/lib/debian-router-agent/path-history.json` | conditional | Координатор временного сеанса, журнал последнего выбора, без авторизации на запуск | — |
| socket | `unix:/var/lib/debian-router-agent/path-control.sock` | conditional | Только root, локальная смена параметров активного координатора | — |
| file | `/var/lib/debian-router-agent/vpn` | conditional | Закрытые поколения серверного профиля и ключей WireGuard, вне обычного backup | — |
| file | `/var/lib/debian-router-agent/vpn-startup.json` | conditional | Локальное подтверждение автозапуска WireGuard и ревизия отмены | — |
| file | `/var/lib/debian-router-agent/vpn-guard.json` | conditional | Подтверждённый локальный запрет WireGuard без ключей | — |
| lock | `/run/lock/debian-router-vpn-guard.lock` | conditional | Согласование раннего запуска с изменениями защиты | — |
| nft | `inet b5_wireguard_hold` | conditional | Аварийный запрет пересылки при ошибке восстановления | — |
| file | `/var/lib/debian-router-agent/vpn-client` | conditional | Закрытые поколения клиентского профиля WireGuard | — |
| nft | `inet:b5_vpn_client` | conditional | Только при включённом исходящем туннеле, точечные разрешения в edge | — |
| route-table | `ipv4:24160` | conditional | b5wgc, маршрут выбранного клиента | — |
| route-table | `ipv6:24160` | conditional | b5wgc, маршрут выбранного клиента | — |
| rule | `ipv4:24160` | conditional | b5wgc, источник в LAN | — |
| rule | `ipv6:24160` | conditional | b5wgc, источник в LAN | — |
| rule | `ipv4:24161` | conditional | DNS-проба с адреса туннеля | — |
| nft | `inet:b5_vpn_server` | conditional | router-agent vpn, при enable также адресные разрешения в debian_router_edge и маршрут подсети b5wgs в IPv4 24224 | — |
| file | `/var/lib/debian-router-agent/managed-proxy.json` | conditional | Локальное подтверждение TUN для конкретного поколения, не переносится | — |
| unit | `debian-router-managed-proxy.service` | conditional | Администратор устанавливает вывод transparent service unit только после проверки | — |
| nft | `inet:b5_proxy_lock` | conditional | Независимая защита выбранного клиента до явного снятия | — |
| nft | `inet:b5_transparent` | conditional | router-agent transparent, включая карту решений для новых потоков | — |
| file | `/var/lib/debian-router-agent/zapret-path.json` | conditional | Локальная привязка узкого правила к подтверждённому поколению | — |
| lock | `/run/b5-zapret-path.lock` | conditional | Владелец отдельной привязки Zapret | — |
| unit | `debian-router-zapret-path.service` | conditional | Явная установка только для отдельного сетевого пространства | — |
| nft | `inet:b5_zap_path` | conditional | router-agent zapret-path, отдельная очередь 62232 в своём сетевом пространстве | — |
| unit | `b5-path-zapret.service` | conditional | Временный обработчик очереди во время сеанса paths | — |
| lock | `/run/b5-transparent.lock` | conditional | Временная политика transparent | — |
| nft | `inet:b5_pair` | conditional | Только выделенный классификатор, транзакция path-pair-batch с маркером поколения | — |
| mark | `0x20000000` | conditional | Только классификатор, meta и ct для отдельного выхода WG через 24160 | — |
| mark | `0x80000000` | conditional | Только классификатор, meta и ct для отдельного прямого выхода через main | — |
| mark | `0x10000000` | conditional | TUN и пробы группы используют meta mark. В отдельном классификаторе meta и ct выбирают выход Proxy через 24170 | — |
| route-table | `ipv4:24170` | conditional | TUN, на время сеанса | — |
| route-table | `ipv6:24170` | conditional | TUN, режим dual | — |
| rule | `ipv4:24170` | conditional | TUN, на время сеанса | — |
| rule | `ipv6:24170` | conditional | TUN, режим dual | — |
| nft | `inet:b5_zapret` | managed | system/zapret-nft.sh, связан с unit Zapret | — |
| nft | `ip:b5_failover` | managed | router-failover, транзакционная подмена своей таблицы | — |
| route-table | `ipv4:24224` | managed | Агент firewall/routing, default, connected, статические и unreachable | — |
| route-table | `ipv6:24226` | managed | Агент routed IPv6, default, connected, статические и unreachable | — |
| rule | `ipv4:24224` | managed | Агент firewall, LAN ingress выбирает 24224 | — |
| rule | `ipv6:24226` | managed | Агент routed IPv6, LAN ingress выбирает 24226 | — |
| file | `/var/lib/debian-router-agent/backup-wan-runtime.json` | managed | Агент, идентичность резервного порта, исходные sysctl и последний выбор пути | — |
| file | `/var/lib/debian-router-agent/pbr-runtime.json` | managed | Агент, boot ID и владелец маршрутов PBR | — |
| route-table | `ipv4:24180` | managed | Агент, PBR и резервное действие при потере шлюза | — |
| rule | `ipv4:24180` | managed | Агент, PBR и резервное действие при потере шлюза | — |
| route-table | `ipv4:24181` | managed | Агент, PBR и резервное действие при потере шлюза | — |
| rule | `ipv4:24181` | managed | Агент, PBR и резервное действие при потере шлюза | — |
| route-table | `ipv6:24180` | managed | Агент, PBR и резервное действие при потере шлюза | — |
| rule | `ipv6:24180` | managed | Агент, PBR и резервное действие при потере шлюза | — |
| route-table | `ipv6:24181` | managed | Агент, PBR и резервное действие при потере шлюза | — |
| rule | `ipv6:24181` | managed | Агент, PBR и резервное действие при потере шлюза | — |
| mark | `0x04000000` | managed | Агент, PBR в ct mark и meta mark, оба бита вместе означают прямой путь | — |
| mark | `0x08000000` | managed | Агент, PBR в ct mark и meta mark, оба бита вместе означают прямой путь | — |
| mark | `0x01000000` | managed | router-failover пишет SO_MARK, Zapret читает | — |
| mark | `0x02000000` | managed | Zapret nft ставит и очищает перед NFQUEUE | — |
| mark | `0x40000000` | managed | nfqws помечает созданные им пакеты, Zapret nft читает | — |
| queue | `62232` | managed | Zapret nfqws и его таблица nft | — |
| socket | `unix:/run/debian-router-agent/agent.sock` | managed | Агент слушает, API группа debian-router-agent | — |
| socket | `tcp:loopback:8081` | managed | API HTTPS | — |
| socket | `tcp:LAN:8443` | managed | API HTTPS, привязка к интерфейсу LAN | — |
| socket | `tcp:loopback:11080` | managed | sing-box mixed | — |
| socket | `tcp:loopback:ephemeral` | managed | Временный sing-box проверки сервера, отдельный процесс | — |
| socket | `tcp:failover-relay:18084` | managed | router-failover, адрес из failover.json | — |
| socket | `tcp:loopback:9443` | managed | Portainer только после отдельной установки | — |
| socket | `unix:/run/docker.sock` | external | Docker Engine и опциональный Portainer | — |
| socket | `tcp:management:22` | external | sshd и профиль управления Debian | — |
| listener | `udp:LAN:67` | managed | dnsmasq DHCPv4 | — |
| listener | `udp:LAN:53` | managed | dnsmasq DNS | — |
| listener | `tcp:LAN:53` | managed | dnsmasq DNS | — |
| listener | `udp:127.0.0.53:53` | external | systemd-resolved, если запущен | — |
| listener | `tcp:127.0.0.53:53` | external | systemd-resolved, если запущен | — |
| listener | `udp:127.0.0.54:53` | external | systemd-resolved proxy stub, если запущен | — |
| listener | `tcp:127.0.0.54:53` | external | systemd-resolved proxy stub, если запущен | — |
| lock | `/run/lock/debian-router-install.lock` | managed | Установщик, restore-worker, recovery proxy и zapret-config.sh | — |
| file | `/var/lib/debian-router-agent/dhcp-batch.json` | conditional | Агент DHCP, локальный журнал результатов и снимок на время переключения. Не переносится между устройствами | — |
| lock | `/var/lib/debian-router-agent/wan.lock` | managed | Агент network, backup и restore-worker | — |
| lock | `/var/lib/debian-router-agent/proxy-routing/.lock` | managed | ProfileManager и proxy recovery | — |
| lock | `/run/lock/debian-router-containers.lock` | managed | Router containers, отдельная ветвь | — |
| lock | `api:guardRestore` | managed | API, RWMutex | — |
| lock | `api:proxyImportLock` | managed | API, импорт/изменение/проба прокси | — |
| lock | `api:wanDiagnosticLock` | managed | API, один ручной пробный запрос WAN | — |
| lock | `agent:ProfileManager.lock` | managed | Agent proxy, mutex до файлового lock | — |
| lock | `agent:traffic.mu` | managed | Agent traffic, mutex состояния счётчиков | — |

Под `/opt/debian-router-b5-2840` установщик ведёт каталоги версий, checksum-маркеры и опциональные upstream binaries. Активные symlink проверяются через `readlink` и `VERSION`. Установщик ядра не управляет пакетным профилем Docker. Portainer использует именованный том `debian-router-portainer-data`; том принадлежит Docker, bind к Docker socket не даёт API маршрутизатора права менять контейнеры.

Restore-worker запускается как transient service с именем, которое выбирает systemd. Установленные unit-файлы сверяются по `FragmentPath` и `DropInPaths` вместе с `ActiveState`. Для исторических и временных файлов подпути зависят от ID транзакции. При проверке табличных префиксов `\n` обозначает требуемый перевод строки.

## Где сверять desired, applied и observed

| Область | Desired | Applied | Observed и признак расхождения |
|---|---|---|---|
| WAN DHCP / Static / VLAN / PPPoE | Профиль networkd, metadata `09-router-wan.network`, options PPPoE. `static_wan.go`, `wan_line.go`, `pppoe.go` | Активные networkd-файл и VLAN, pppd service, журнал транзакции со снимком предыдущих байтов | `networkctl status`, `ip addr`, `ip route`, `GetLink`/sysfs, lease source и состояние pppd. Для static agent сверяет адрес, шлюз, DNS и link. Выбранный networkd-файл и приоритет drop-in сверяются с диском. |
| LAN, DHCP и DNS | `20-lan.network` с metadata, `20-router-dhcp.hosts`, `lan-dns-settings.json` | Сгенерированные dnsmasq/nft конфиги, transient unit и активный профиль networkd | LAN адрес/префикс, локальный DHCP/DNS, `ss`, сервис и `inet:debian_router_lan`. Внешний системный DNS может продолжать слушать свой адрес, совпадение порта оценивается вместе с bind. |
| Firewall и IPv4 routing | `firewall.json`, `firewall-rules.json`, `routing.json` | Своя таблица nft и пара table/rule 24224. `firewall.go`, `routing.go` | `nft -j list tables`, точечная проверка своей таблицы, `ip -4 rule show`, `ip -4 route show table 24224`, per-interface forwarding/rp_filter. Route metrics 10/11/26 имеют смысл внутри принадлежащего agent контекста. Контроль ACL и NAT проводится в VM. |
| Routed IPv6 | Поле IPv6 в `routing.json` | Два drop-in, пара table/rule 24226 и собственные записи/снимок forwarding, accept_ra и link index | `ip -6 rule show`, `ip -6 route show table 24226`, адреса, router advertisements и флаги ядра. Незнакомое правило того же приоритета или непомеченный drop-in означает конфликт. |
| Proxy и Zapret | Закрытый каталог подписок с URL при явном согласии, расписанием и последней ошибкой, а также `profile.json` proxy, `profile` и `exclude-hosts.txt` Zapret | `proxy-routing/active` указывает на поколение с `config.json`; `zapret/current` на выбранный профиль. Pending-журнал хранит обратный путь. | Состояние двух unit, bind 11080, проверка config, имя поколения, nft, очередь в `/proc/net/netfilter/nfnetlink_queue`. Подписка сама по себе не подтверждает переключение маршрутизации. |
| Monitor, failover и recovery | `monitor.json` либо встроенные цели, отдельные `failover.json` и `recovery.json` | Активные systemd units, конфиг процесса, собственная таблица/relay failover | `systemctl show`, `monitor.db` read-only, `ss`, таблица `ip:b5_failover`. Результат monitor имеет метку времени, не подменяет состояние WAN. |
| Backup и restore | ZIP формата 1 с манифестом, входной набор соответствует точному allowlist | SQLite restore commit marker `restore.commit_id`, журналы API/agent, `restore-network` до перезагрузки. См. [backup](backup.md). | `PRAGMA integrity_check` read-only, наличие незакрытых журналов, проверка boot ID, status unit. API блокирует изменения при pending. Живая политика может отличаться от восстановленных байтов до reload или reboot. |
| Management и Docker | Профиль SSH/Wi-Fi оператора. Опциональный Docker policy из `router-containers.sh`, локальный TLS Portainer | Системные units Debian, отдельно app loopback/LAN TLS и контейнерный профиль | Свежий SSH и `ip route get` до клиента, доверенный `/healthz`, `ss`, read-only systemd. Если Docker включён, отдельно сверить его bridge/rules и socket. Не обращаться к активирующему сокету для инвентаризации, если daemon остановлен. |

Точный состав архивов задают `backupPaths`, `backupProfiles` и `APIBackupSubscription` в [backup.go](../backend/internal/privilegedagent/backup.go), а не вся таблица. Например, родительский `09-router-wan.network` здесь учтён как applied ресурс, но отсутствует в `backupPaths` r67; это граница покрытия текущего формата, не изменение restore в данном шаге.

Правила выбора `.network` и drop-in сверены с [systemd.network Debian 13](https://manpages.debian.org/trixie/systemd/systemd.network.5.en.html). Разделение фильтра и NAT опирается на [документацию nftables](https://wiki.nftables.org/wiki-nftables/index.php/Performing_Network_Address_Translation_%28NAT%29). Внешние правила Docker рассматриваются отдельно по [документации Docker Engine](https://docs.docker.com/engine/network/packet-filtering-firewalls/).

## Проверка

`python3 tests/config_inventory.py` проверяет виды, дубли идентификаторов и покрытие путей backup. `python3 tests/config_inventory.py --root /` в Debian выполняет те же проверки и печатает read-only инвентарь файлов, включая сторонние профили networkd. Для фактического сравнения нужны соответствующие права чтения. При запуске вне рабочей копии передайте `--inventory` и `--backup-source`. Отчёт не следует по symlink, в том числе по ссылкам systemd StateDirectory. Совпадение префикса файла требует отдельной проверки применения. Отсутствие выключенного опционального компонента записывается как наблюдение, конфликт — в приватном журнале.

## Проверка покрытия настроек

[Реестр](settings-coverage.json) расширяет исходную опись r67. Это контракт тестов, а не формат импорта. Запускать в корне checkout.

```sh
python3 tests/settings_coverage.py
python3 tests/settings_coverage.py --json
python3 -m unittest discover -s tests -p test_settings_coverage.py
```

Первая команда сопоставляет HTTP-метод, путь и выражение обработчика, операции привилегированного агента, CLI, функции с операциями записи, включая смену группы через открытый дескриптор, таблицы и столбцы SQLite, файлы и systemd. Учитываются также команды чтения и временные объекты. Один ресурс получает одно решение о владении. Общие примитивы принадлежат своей инфраструктуре. Например, `managed.Save` не становится владельцем профиля MQTT.

Вторая команда разворачивает группы в таблицу полей. Идентификатор составляется из постоянного идентификатора группы, квалифицированного типа и JSON-ключа, либо таблицы и столбца. Для логического поля достаточно группы и локального имени. При переименовании нужна явная миграция, автоматически перегенерировать реестр по новому коду нельзя. Поля наследуют желаемое, применённое и наблюдаемое состояния, владельца, проверку, зависимости и порядок возврата. Сведения о доступе, команды и временные значения получают дополнительные ограничения. Признак `editable` означает возможность изменения через владельца, наличие готового адаптера он не гарантирует.

- `map` требует сопоставления с назначением и проверки зависимостей.
- `protected` требует закрытого канала или повторного ввода. В открытом документе допустима только безопасная ссылка.
- `local` сохраняется или создаётся заново на целевом устройстве.
- `excluded` не импортируется. В каждой группе указан конкретный пример исключения и этап устранения пробела или локальная процедура. Даже несекретные данные владельца остаются приватными.

Проверка распознаёт формы регистрации и операции записи, используемые в этом checkout. Новые способы диспетчеризации, генерации путей, системные вызовы и нетипизированные поля требуют явного расширения детектора и отрицательного теста. Проверка не доказывает транзитивную полноту динамических вызовов. Совпадение схемы не доказывает работоспособность восстановления.

На установленном устройстве администратор может отдельно запустить проверенный [сборщик](../tests/settings_probe.py) командой `sudo python3 -I -B tests/settings_probe.py`. Результат ограничен количествами и категориями. Выбранное поколение прокси считается по ссылке на каталог, сетевые профили по назначенным ролям с настроенным networkd, MTU по наличию значения. Число карточек устройств не означает число клиентов в сети. Для интерфейса учитываются сохранённые на сервере политика сеанса и черновик. Предпочтения браузера остаются локальными. Службы считаются по рабочему реестру агента, отдельно от всех известных вспомогательных юнитов.

Для независимой сверки сопоставить назначение из установленного `roles.json` с интерфейсами ядра и записями networkd, проверить тип активной ссылки, количества строк в транзакции SQLite только для чтения и состояния systemd по списку `serviceSpecs`. Не выводить адреса, имена устройств или значения полей. Отсутствие данных отличается от отказа чтения. При недоступном источнике результат неполный, код завершения ненулевой. Активная служба с отключённым автозапуском учитывается как активная.

Только в одноразовой Debian KVM с установленным пакетом и отключёнными необязательными службами выполнить `sudo bash tests/settings-probe-vm.sh`. В отдельных пространствах монтирования подставляются пустая, заполненная и повреждённая тестовые базы. Вводные данные синтетические. Проверяются повтор, переполненный вывод и неизменность содержимого, прав и метаданных. Для отказа от новой описи вернуть прежние тесты и инструкцию вместе с заданием CI. Рабочая БД и настройки этой процедуре не нужны.
