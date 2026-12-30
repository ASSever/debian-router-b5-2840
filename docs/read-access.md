# Доступ к техническим данным API

Доступ к техническим данным требует действующего сеанса администратора и завершённой смены первичного пароля. Без сеанса API возвращает `401 unauthorized`. Сеанс, открытый первичным паролем, получает `403 password_change_required`. После смены пароля старые сеансы отзываются. Войдите с новым паролем, чтобы открыть мастер портов и состояние DHCP.

## Матрица маршрутов

`HEAD` наследует проверку соответствующего `GET`. Публичный health возвращает только `{"status":"ok"}`. Ответы API используют `Cache-Control: no-store`. Для операций POST, PUT, PATCH и DELETE сервер проверяет `Origin` текущего HTTPS-адреса. Сеанс использует cookie `__Host-router_session` с `Secure`, `HttpOnly` и `SameSite=Strict`.

| Метод | Пути | Доступ |
|---|---|---|
| GET, HEAD | `/healthz`, `/`, `/assets/*` | Публичный в сети управления |
| POST | `/api/auth/login` | Вход с паролем |
| GET, HEAD | `/api/auth/session` | Действующий сеанс, включая первичный |
| PUT | `/api/auth/password` | Действующий сеанс, текущий пароль |
| DELETE | `/api/auth/session` | Идемпотентный выход с очисткой cookie |
| GET, HEAD | `/api/dashboard`, `/api/dashboard/overview`, `/api/diagnostics/report` | Администратор после смены пароля |
| GET, HEAD | `/api/network/interfaces`, `/api/network/dhcp`, `/api/network/wan/line`, `/api/network/wan/pppoe` | Администратор после смены пароля |
| GET, HEAD | `/api/network/transaction` | Администратор после смены пароля |
| GET, HEAD | `/api/config/draft-projection` | Администратор после смены пароля. Чтение без продления сеанса и без записи черновика |
| GET, HEAD | `/api/config/audit`, `/api/config/audit/export` | Администратор после смены пароля |
| POST | `/api/config/desired/rollback` | Администратор после смены пароля, требуется `If-Match` |
| GET, HEAD | `/api/network/lan`, `/api/network/lan/dns`, `/api/network/lan/reservations` | Администратор после смены пароля |
| GET, HEAD | `/api/network/firewall`, `/api/network/firewall/igd`, `/api/network/firewall/rules`, `/api/network/routing`, `/api/network/traffic` | Администратор после смены пароля |
| GET, HEAD | `/api/proxy/subscription`, `/api/proxy/profile` | Администратор после смены пароля |
| GET, HEAD | `/api/backup/estimate`, `/api/backup/schedule` | Администратор после смены пароля. Чтение без продления сеанса |
| PUT | `/api/backup/schedule` | Администратор с повторной проверкой пароля, Origin, подтверждением и текущей ревизией |
| POST | `/api/backup`, `/api/backup/encrypted`, `/api/backup/preview`, `/api/backup/restore` | Администратор после смены пароля с разовым разрешением на действие и проверкой Origin |
| POST | `/api/network/wan/static`, `/api/network/wan/static/confirm`, `/api/network/wan/static/rollback`, `/api/network/wan/diagnostic` | Администратор после смены пароля |
| POST | `/api/network/wan/line`, `/api/network/wan/line/confirm`, `/api/network/wan/line/rollback` | Администратор после смены пароля |
| POST | `/api/network/wan/pppoe`, `/api/network/wan/pppoe/confirm`, `/api/network/wan/pppoe/rollback`, `/api/network/wan/pppoe/reconnect` | Администратор после смены пароля |
| POST | `/api/network/lan`, `/api/network/lan/confirm`, `/api/network/lan/rollback`, `/api/network/lan/dns/clear-cache` | Администратор после смены пароля |
| PUT | `/api/network/lan/dns` | Администратор после смены пароля |
| GET, HEAD | `/api/network/lan/reservations/batch?id=…` | Администратор после смены пароля, результат операции |
| POST | `/api/network/lan/reservations/batch` | Администратор после смены пароля, запись проверенного набора |
| POST | `/api/network/lan/reservations/import` | Администратор после смены пароля, извлечение строк без применения настроек |
| POST | `/api/network/lan/reservations/preview` | Администратор после смены пароля, проверка массива без записи |
| POST, PATCH, DELETE | `/api/network/lan/reservations` | Администратор после смены пароля |
| POST | `/api/network/firewall`, `/api/network/firewall/confirm`, `/api/network/firewall/rollback` | Администратор после смены пароля |
| POST | `/api/network/firewall/igd` | Администратор после смены пароля, Origin, ревизия и подтверждение |
| PUT | `/api/network/firewall/rules`, `/api/network/routing` | Администратор после смены пароля |
| POST | `/api/proxy/subscription`, `/api/proxy/subscription/check` | Администратор после смены пароля |
| PUT | `/api/proxy/profile` | Администратор после смены пароля |

HTTPS и проверка прав на сервере следуют рекомендациям OWASP. Время сеанса и cookie сохраняют совместимость с r62. [Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html) · [Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)

## Проверка и откат

Запустите `go test ./cmd/router-api -run TestRouteAccessContract` из `backend`. Тест проверяет отсутствие cookie, первичный пароль, отзыв прежнего сеанса, вход после смены пароля и истечение срока сеанса. Browser E2E проверяет доступность мастера после входа и скрытие данных при выходе. [Browser E2E](browser-e2e.md)

В одноразовой VM с тестовым WAN DHCP запустите `tests/read-access-smoke.py` из виртуального LAN и с управляющей стороны SSH-туннеля. Передайте доверенный сертификат соответствующего входа, закрытый файл тестового пароля и ожидаемую WAN-аренду. Отдельно проверьте TCP 22, 8081 и 8443 из виртуального WAN при включённом штатном firewall. [Изолированный стенд](network-lab.md) · [Firewall и NAT](network-firewall.md)

Для отката верните r62 через штатный установщик или восстановите проверенный снимок VM. Пакет возвращает совместимые API и UI вместе. После возврата проверьте прежний пароль, доверенный HTTPS, SQLite и запрет управления через WAN. [Обновление и откат](update.md)

[Прогноз пути](network-routing.md#прогноз-пути-без-записи) принимает снимок через `POST /api/network/path/simulate`. Нужны действующий сеанс администратора и тот же Origin. Параметры строки запроса запрещены. Ответ помечен `Cache-Control: no-store`. Тело запроса, правила и адреса не добавляются в аудит конфигурации.
