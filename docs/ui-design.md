# Interface design and language

The Language control in the header is available before sign-in. English is the default. Changing the language updates the document language, page labels, form feedback and measurement formats in place. The browser stores only `en` or `ru` in `debian-router.locale`. The control still works for the open page if storage is disabled.

The Russian messages live in `frontend/src/messages.ts`. Present values with the selected locale at the UI boundary. Keep protocol names, fields sent to the API, addresses, identifiers and user input in their original form. The browser and operating system supply native control messages, including the file chooser and built-in HTML validation.

The dark theme uses shared tokens for surfaces, controls, cards, focus, tables, errors, dialogs and pending changes. Error messages have an alert role. Routine feedback uses a status role, and countdown values use a timer role to avoid announcing every tick. The restore dialog uses the native browser modal and returns focus to its opener on close.

Choose **Workstation (preview)** under **Panel layout** for the compact theme. The tab stores the preview choice in `sessionStorage` under `debian-router.panel`. Open `/?ui=classic` on the same trusted host to clear the preview choice and load the classic panel. Neither action cancels a pending operation.

Keep the [preview styles](../frontend/src/workstation.css) within `[data-shell="workstation"]`. Use the system font stack, tabular figures and local assets. Preserve 44 px touch targets and mobile input text of at least 16 px. The [theme checks](../frontend/e2e/themeCheck.ts) measure representative color pairs, layout and focus. Compare the synthetic overview and device captures at 1440 and 390 px in each mode. Keep screenshots of real clients and sessions out of public test artifacts.

Check both languages at 320, 360, 390, 768, 1024 and 1440 CSS pixels. Verify that the document width stays within the viewport, keyboard focus stays visible and error text appears as an alert in the accessibility tree. Open and dismiss the restore dialog without submitting a file. On a physical phone, also check navigation, switching and retaining the language after a reload.

## Touch and the visible viewport

Aim for at least 44 by 44 CSS pixels per primary target. This is a product goal, not a claim about WCAG AA. Measure the button or link, or the associated label for a single checkbox or radio. Keep a visible focus ring, an accessible name and a non-hover way to reach every action. Use the row disclosure for dense lists. Respect safe area insets and leave pinch zoom enabled.

Run [the packaged browser test](../tests/browser-e2e.py) with matching API and web files. It checks all routes with the menu open and measures [rendered rectangles](../frontend/e2e/touchAudit.ts), including a separate pass with details expanded. It checks document width, intersections and visible centre points. Repeat with representative data since the number of controls varies. For the synthetic cases build the UI in `frontend` and run `npx playwright test -c playwright.review.config.ts -g "touch controls"` with the three Playwright browsers installed. The fixtures intercept writes locally. Check edit, delete, Escape, enlarged text, an alert and the pending-change shortcut.

On a long System page, open Restore archive and rotate with the password field focused. With the keyboard open, scroll inside the dialog to Preview changes and Cancel. Cancel without selecting a file and verify focus returns. In a pending transaction use Cancel and review network change to move to its banner without submitting either form. This shortcut does not extend the deadline. The automated test models a shorter VisualViewport with a top offset and simulated insets. It cannot verify the behaviour of an actual keyboard, the cutout or system autofill.

The browser regression uses Playwright 1.65.2. The manual audit uses the WCAG 2.2 criteria for reflow, text and control contrast, visible focus, and status messages. [Playwright](https://playwright.dev/docs/intro) · [WCAG 2.2](https://www.w3.org/TR/2023/REC-WCAG22-20231005/)

## Responsive page matrix

[The scenario registry](../frontend/e2e/mobileMatrix.ts) reads the links rendered by the page navigator and checks a one-to-one match before the first action. Register a landmark and a safe action for each new page. A duplicate path, a missing scenario or an obsolete one fails the check. Run each row in English and Russian. Use the same actions at phone, tablet and desktop widths.

| Page | Action with data | Content to inspect |
| --- | --- | --- |
| `/` | Expand values, focus and scroll, then close | Time, both rates and units |
| `/internet` | Follow Diagnostics and go back | Ports, profiles and check results |
| `/lan` | Focus a LAN field | Addresses and prefix lengths |
| `/devices` | Focus search and check client names | IPv6, leases, neighbours, DHCP reservations and UPnP |
| `/firewall` | Refresh UPnP | Rule inputs, owner and port |
| `/routing` | Refresh the rules | IPv6 routes and long diagnostic output |
| `/proxy` | Focus the subscription field | Long names and editor width |
| `/vpn` | Request status | Peer and profile controls |
| `/monitoring` | Open and close the data table | Both directions, gaps, times and traffic groups |
| `/services` | Read the service list | Status and long descriptions |
| `/ddns` | Open Add and cancel | Host name and action row |
| `/mqtt` | Open Edit and cancel | Broker fields and action row |
| `/containers` | Read the Portainer section | Availability, including an absent service |
| `/diagnostics` | Change the probe selection and restore it | Output and long addresses |
| `/system` | Switch the settings format and restore it | File name, error, operation status and comparison |

1. [Packaged browser checks](../tests/browser-e2e.py) exercise the API and web build together. For each page at 320, 360, 390, 768, 1024 and 1440 CSS pixels, check the landmark, width, row labels and touch geometry before and after expanding available details.
2. Build the production UI in `frontend` and run `npx playwright test -c playwright.review.config.ts` with Chromium, Firefox and WebKit installed. [The mobile cases](../frontend/e2e/mobileReview.ts) include a missing route scenario and read failures at 320, 768 and 1440 on each page. The client fixture also exercises empty and long rows, rotation with a draft, cancellation, focus and inline validation. The separate [file test](../frontend/e2e/settingsFileCheck.ts) uses synthetic content. Never select a real backup for that test.
3. On an installed test panel, use a fresh, trusted session per profile. Call `registeredPages(page)`, navigate through its links and check the heading and focus on each transition. Run `exerciseMobile(page, path, touch)` on populated pages. Use touch at 390×844, 360×780 and 768×1024, then keyboard at 1440×900. Limit API traffic during the walk to reads. Count requests and inspect failed responses and retries without logging headers or payloads. Sign out and check rejection before the next login. Record the browser build, emulation profile and physical hardware separately. WebKit emulation does not establish Safari behaviour on iOS.

Keep wide tables of plot values scrollable inside their own focusable region. Use the same samples as the plot. A missing interval and a measured zero have different meanings. With row cards at 760 CSS pixels or less, retain table headers and repeat the localized label for each visible value. Use native constraints with an accessible field message and leave room for feedback before the user submits.


### Вход и выбор клиента

Рабочая станция до входа оставляет выбор вида и языка, форму администратора и проверку API. Временный пароль заменяется в этой же форме. После смены пароля войдите заново. Доступность API характеризует связь с панелью. Статус подключений и служб проверяйте после входа на обзоре.

При переходе из карточки к общему редактору в историю попадает случайная ссылка. Соответствие клиенту хранится в памяти вкладки для последних 256 переходов текущего сеанса. Выход, отзыв доступа, перезагрузка страницы и восстановление документа из кэша требуют повторного выбора клиента. Если ссылка устарела, откройте «Устройства» и снова выберите карточку. Пока клиент не подтверждён, связанный редактор недоступен. Действующие операции с таймером остаются доступны после авторизации.

### Рабочий стол

После входа в режиме «Рабочая станция (тест)» при ширине от 1024 px разделы собраны в пять групп. Кнопка слева сворачивает меню. Справа от 1280 px видны назначение и адрес текущего раздела. На меньшем рабочем столе кнопка «Инспектор» открывает эти сведения поверх страницы. Escape возвращает фокус к кнопке. «Изменить пароль» и «Выйти» доступны в шапке.

Нажмите Ctrl+K или ⌘K, введите название, адрес раздела или термин, например DHCP, WireGuard или Portainer. Можно использовать русский или английский язык. Стрелки выбирают результат, Enter открывает его, Escape закрывает окно. Запрос обрабатывается в памяти вкладки. Поиск охватывает названия и описания разделов. Настройки и данные клиентов в индекс не входят.

Нижняя строка показывает сеанс и адрес раздела. Время проверки API появляется после получения результата. В других разделах показан последний замер с прежним временем. За состоянием интернета и служб обращайтесь к обзору.

### Телефон и планшет

В режиме рабочей станции при ширине меньше 1024 px снизу доступны «Обзор», «Устройства», «Открытые» и «Меню». В верхней панели кнопки с лупой и боковой колонкой открывают поиск и инспектор. Подписи доступны экранному диктору. Список открытых разделов хранит ссылки в памяти и не загружает содержимое фоновых страниц.

Чтобы закрыть верхнее окно, нажмите «Назад», используйте возврат браузера или Escape. Доступ к запущенной операции есть и из окна навигации. Переход к изменению сети или к операции с файлом лишь закрывает окно и перемещает фокус к соответствующему уведомлению. Решение принимается в самом уведомлении по таймеру сервера.

### Открытые разделы и черновики

На ПК над рабочей областью видны вкладки, на телефоне тот же список доступен через «Открытые». Каждый раздел появляется один раз. В широком списке прокрутите вкладки по горизонтали или переходите клавишей Tab. При повороте устройства и смене языка текущая форма остаётся на месте.

Крестик у фоновой вкладки убирает только её ссылку. Закрытие текущей открывает соседнюю справа или слева, а если соседей нет, остаётся «Обзор». Кнопка браузера «Назад» может снова открыть ранее закрытый раздел.

Если есть несохранённый ввод, выберите «Остаться на странице», чтобы вернуться к полю, либо явно откажитесь от изменений. Сохранение при переходе предлагается только для поддерживаемого редактора профиля. Переход на другую вкладку не хранит копию формы. Чтобы вновь работать с конкретным клиентом, выберите его заново. Список разделов очищается при выходе, перезагрузке страницы и переключении на классический вид.

### Чтение и повтор

В «Устройствах» списки аренд DHCP и соседей LAN обновляются отдельно. При ошибке обновления видна последняя доступная выборка с предупреждением. Если список ограничен или в файле пропущены строки, об этом есть отдельная подпись. Пустая выборка, отсутствие файла и отсутствие совпадений по фильтру имеют разные сообщения. При отказе в доступе предыдущий список скрывается.

В этих списках, в настройках межсетевого экрана и маршрутов используйте кнопку обновления рядом с сообщением. При ограничении частоты дождитесь её доступности. Возврат на вкладку возобновляет прерванное чтение один раз. Он не повторяет завершённый запрос или запись. Для чтения в изолированном редакторе путей используется POST. Переход на другую страницу отменяет чтение, которое ещё ждало видимости.

При получении отказа из-за истёкшего сеанса войдите заново. Предыдущий ответ о состоянии сеанса не отменяет новый отказ. Если запись прервалась, проверьте её результат у владельца операции.

### Инспектор соседей

В режиме «Рабочая станция» откройте «Устройства» → «Соседи в LAN». Поиск по значениям в таблице работает вместе с фильтрами семейства адресов и состояния NUD. Счётчик показывает число совпадений в полученной выборке. Состояние кэша ARP/NDP само по себе не подтверждает доступность устройства.

Щёлкните строку или перейдите к кнопке с адресом и нажмите Enter. На широком экране справа появятся свойства соседа. На узком экране откроется та же карточка с кнопкой «Назад». Для закрытия также подходит клавиша Escape внутри инспектора. Фокус вернётся к адресу. Просмотр и фильтрация не запрашивают данные повторно.

Кнопка обновления перечитывает список. Если строка сместилась, выбранный сосед останется в инспекторе. Если запись исчезла, сменила MAC или перестала соответствовать фильтру, выберите строку заново. В таком случае при закрытии карточки фокус вернётся к поиску.

### Сохранение профиля устройства

В «Устройствах» выберите клиента, затем «Изменить профиль устройства». Рядом с заголовком показана исходная ревизия. Порог отсутствия задаётся целым числом минут от 0 до 10 080. Явный ноль отключает оценку. Если стереть значение или выйти за пределы, подсказка появится у поля и в сводке. Проверьте также ограничения имени и комментария, если роутер отклонит профиль целиком.

После «Сохранить профиль устройства» дождитесь проверки. Панель сравнивает ответ на запись и свежее чтение реестра. Должны совпасть зона, MAC, новая ревизия, имя, комментарий и порог. При сохранении из предупреждения об уходе переход произойдёт только после этой сверки.

Если ревизия поменялась, прежние поля останутся для сравнения. Если пропал ответ, изменение могло сохраниться. Проверьте текущий профиль и при необходимости нажмите «Обновить список устройств». Скопируйте нужные правки из черновика, затем выберите «Отбросить черновик и открыть текущий профиль». Перенесите только недостающие правки вручную. Отмена закрывает форму и не отменяет уже выполненную запись на роутере.

### Проверка операции из любого раздела

Во время изменения сети или применения файла в «Рабочей станции» над текущим разделом закреплена строка со сроком. Нажмите её, чтобы проверить операцию. Для настроек LAN, межсетевого экрана и маршрутизации откроется соответствующий раздел. При переходе с изменённой формы сначала решите, как поступить с черновиком. Для остальных процедур откроется общее сообщение о сети или файле. Из меню или диалога можно вернуться к сообщению, закрыв окно. На телефоне строка остаётся над прокручиваемой областью.

Каждое время отсчитывает свой серверный срок. Переход к операции не продлевает его. Сеть и файл требуют раздельной проверки. Для DNS в LAN роутер сам проверяет запись и состояние служб. При временном отключении DHCP на WAN дождитесь автоматического восстановления. Смена компоновки ничего не подтверждает и не отменяет.

Если появился запрос проверить статус, восстановите связь и дождитесь свежих данных. При нуле секунд дождитесь результата от роутера. Если подтверждение недоступно, проверьте условия в самой форме, включая требуемый адрес входа. При потере панели проверьте состояние по независимому каналу. Не повторяйте отправку до проверки результата.

### Системный монитор на обзоре

Нажмите на показатель или имя порта. На широком экране справа откроется инспектор, на телефоне — отдельная панель с возвратом назад. Проверьте источник и время наблюдения. У линии, проверки DNS и измерений разные сроки актуальности. Доступное управление не гарантирует, что провайдер отвечает. При сбое DNS через WAN откройте историю проверок. Если проблема только у клиента, отдельно проверьте настройки и ответы DNS на LAN.

В первой карточке показан приём на физическом WAN. Под ним видна передача. Полоса показывает долю входящего потока от согласованной скорости порта, если она известна. Скорость порта измеряется в мегабитах в секунду, RX и TX — в байтах в секунду. В последней карточке посчитаны IP со счётчиками. Одному устройству могут принадлежать несколько адресов.

Выберите интерфейс у графика. Точка у нулевой линии означает измеренный ноль. При отсутствии значения или пропуске интервала линия прерывается. Раскройте «Значения графика» для точных времени и скоростей. При потере связи сохранённые значения помечаются устаревшими. Для внешней точки доступа действует прежняя локальная отметка оператора. Она очищается при смене видимости страницы, смене порта или через две минуты.

### Периоды и цели мониторинга

В разделе «Мониторинг» выберите историю LAN, проверки доступности, события или ресурсы. Переход внутри раздела сохраняет черновик. Период отсчитывается от последнего сохранённого замера. Начало входит в окно, конец обозначает правую границу последнего интервала и может быть позже последнего замера. В рабочей станции границы и время в таблице истории указаны в UTC.

Карточки показывают объём за весь период. Столбцы и таблица показывают среднюю скорость за наблюдаемое время каждого интервала. Выберите столбец или перемещайте ползунок стрелками. Пробел с жёлтой отметкой означает разрыв или сброс счётчика. Измеренный ноль отмечен коротким столбцом. У группировки по устройствам и подсетям свои итоги в байтах. Сравнивайте их с учётом сообщения о неполном наборе источников.

Независимый монитор продолжает проверки после ухода со страницы. Перед изменением запишите исходные цели, пути, периодичность и таймаут. После нажатия «Применить настройки» дождитесь повторного чтения. При конфликте или потере ответа сравните текущие цели с черновиком. Закройте редактор кнопкой «Отмена» и откройте с актуальной версией. Для возврата уже сохранённых настроек восстановите исходные значения и проверьте состояние службы и новые измерения.

### Реестр и профиль клиента

В «Устройствах» отфильтруйте список по имени, комментарию, зоне, адресу или состоянию. После перехода в другой раздел и обратно фильтры остаются в текущей вкладке. Новый вход и полная перезагрузка начинают поиск заново. Сверяйте зону и MAC, особенно при одинаковых именах. Состояние кэша соседей и аренда отражают разные наблюдения и сами по себе не доказывают доступность клиента.

Выберите строку. Справа или на отдельном экране откроется инспектор. Сравните источники адресов и ревизию, затем отредактируйте имя, комментарий и порог. При противоречии источников не применяйте настройки сети по спорному адресу. Если исчез клиент, изменился его идентификатор или неоднозначен ключ, сохранение недоступно. После конфликта ревизий сверьте текущий профиль перед повторным редактированием.

«Назад» сначала закрывает инспектор. Форма остаётся в карточке под таблицей. При уходе со страницы или выборе другого клиента действует предупреждение о черновике. Для возврата уже сохранённых значений откройте последнюю ревизию, введите прежние данные и дождитесь подтверждения повторного чтения.

### Трафик и действия клиента

В инспекторе нажмите «Трафик устройства» или «Действия с клиентом». На узком экране панель закроется и фокус перейдёт к выбранной части карточки. На широком экране инспектор останется справа. Сверяйте зону и MAC в заголовке.

Текущая скорость рассчитывается по соседним измерениям подтверждённого адреса. Выберите час, сутки, 7, 90 или 365 дней для итогов. Измеренный ноль, отсутствие наблюдений, неполное покрытие и сброс счётчика обозначены раздельно. При потере актуальности реестра скорость скрывается, сохранённый объём сопровождается предупреждением.

Проверьте доступ, ограничения, VPN и правила. Результат отражает состояние при проверке. Ссылки открывают общие формы. Сверьте других затронутых клиентов и все строки. Если адрес успел сменить владельца, вернитесь к карточке, проверьте источники и откройте нужную форму заново. Отмена сетевой операции остаётся доступной. Для пробросов IGD и изолированных правил действуют отдельные процедуры [проверки и возврата](network-lan.md).

### Сопоставление адресов в «Устройствах»

В рабочей станции над реестром есть переходы к резервациям, действующим арендам и соседям. Они перемещают фокус в пределах страницы. Открытый редактор и введённые значения сохраняются. Нажмите MAC в аренде или резервации, затем сверьте зону и выберите нужную запись в отфильтрованном реестре. Старый снимок наблюдений может ещё не содержать новый адрес.

В инспекторе нажмите «Резервация DHCP для устройства». Выберите подтверждённый адрес клиента, укажите требуемый IPv4 и сохраните. Для ручного ввода по MAC откройте «Резервирования DHCP». Обе формы проверяют формат, совпадения и общий список. При спорной привязке карточка блокирует изменение, включая удаление. Сначала обновите источники и сверьте владельца.

В списке аренд первый адрес выдан клиенту, во второй колонке показана резервация из последнего списка. Сохранение не обновляет аренду на самом клиенте. После обновления DHCP на клиенте обновите список аренд и сверьте адрес, маршрут и DNS. Для возврата введите прежнее назначение или удалите созданное, проверьте повторное чтение и снова обновите аренду. [Процедура DHCP](network-lan.md).

### Сравнение резерваций

В «Устройствах» откройте «Массовое редактирование DHCP». Импорт и подготовка строк отделены от применения. После проверки в таблице видны номер исходной строки, действие, MAC или ID, адреса до и после и замечания. На телефоне каждая строка превращается в карточку. «Исправить строку» снимает фильтр и переводит фокус на ошибочное поле. Новый ввод отменяет прежнее сравнение.

Перед отправкой сохраните ID. Если ответ потерян, проверьте исходную операцию в редакторе. После перезагрузки используйте «Результат партии по ID» и отдельно сверьте текущий список. Это два способа чтения одного решения. Повторять отправку для проверки не требуется. [Порядок действий и возврат](network-lan.md#массовое-редактирование-dhcp).

### Диагностика подключения

В рабочей станции откройте «Диагностика» и выберите источник. Кнопки переключают фокус в пределах страницы с сохранением результатов. В каждом блоке есть возврат к выбору. В состоянии WAN виден интерфейс, а в ручной проверке — отдельные результаты этапов. Для сетевой пробы выберите путь и назначение, запустите проверку и сверьте время и интерфейс. Не переносите вывод о доступности с роутера на клиентский трафик. [Ограничения и точка выполнения](diagnostics.md#диагностика-подключения).

### Журнал, измерения и файлы

В «Диагностике» рабочей станции откройте «Журнал служб». Задайте фильтры и нажмите «Последние записи». «Скачать страницу» сохранит только показанную выборку. «Отчёт о сбое» собирает отдельный файл по нескольким службам. Время в панели соответствует локальному часовому поясу, в файле используется UTC.

Кнопки iPerf3 и PCAP открывают [изолированный стенд](diagnostics.md#изолированные-измерения). После его локального запуска нажмите «Повторить». Измерение или подготовка PCAP начинаются по отдельной команде. Закройте стенд после проверки. При уходе из инструмента его вывод очищается, повторное открытие ничего автоматически не запускает. Удалите ненужные загрузки со своего устройства.

### Службы и журнал

Откройте «Службы» в рабочей станции. На широком экране показана таблица, на узком те же поля расположены по вертикали. Фильтр ищет по службе и её связям. Последний ответ systemd и снимок сборщика имеют разное время. Для свежего ответа нажмите «Обновить службы».

Ссылка «Журнал» открывает соответствующую службу в диагностике. Чтение событий запускается вручную после выбора периода и важности. Если служба недоступна, панель предлагает заново выбрать источник. Для проверки перед действием сверьте название, последствие и автозапуск. [Ограничения и возврат](service-registry.md#проверка-и-восстановление).
