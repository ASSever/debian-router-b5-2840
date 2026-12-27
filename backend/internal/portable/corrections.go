package portable

type advice struct{ ru, en string }

// Only reviewed, constant text may leave the validator.
func correction(code string) advice {
	switch code {
	case "invalid_utf8":
		return advice{"Сохраните файл в UTF-8 без повреждённых символов.", "Save the file as valid UTF-8."}
	case "unsupported_format":
		return advice{"Выберите формат JSON или YAML.", "Choose JSON or YAML."}
	case "document_too_large":
		return advice{"Сократите документ до 2 МиБ с учётом форматирования.", "Reduce the document to 2 MiB including formatting."}
	case "invalid_json_or_duplicate_key":
		return advice{"Проверьте синтаксис JSON и оставьте каждый ключ один раз.", "Check JSON syntax and use each key once."}
	case "extra_document":
		return advice{"Оставьте ровно один документ.", "Keep exactly one document."}
	case "invalid_yaml":
		return advice{"Исправьте синтаксис или вложенность YAML.", "Fix YAML syntax or nesting."}
	case "yaml_directive", "yaml_extension":
		return advice{"Уберите директивы, теги, якоря и ссылки YAML.", "Remove YAML directives, tags, anchors and aliases."}
	case "invalid_yaml_key":
		return advice{"Укажите строковый ключ без слияния и тегов.", "Use a string key without merge or tags."}
	case "duplicate_key":
		return advice{"Оставьте одно значение ключа.", "Keep one value per key."}
	case "unsupported_yaml_scalar":
		return advice{"Используйте строку в кавычках, целое число, true или false.", "Use a quoted string, integer, true or false."}
	case "yaml_work_limit":
		return advice{"Сократите число разделителей YAML или используйте JSON.", "Reduce YAML separators or use JSON."}
	case "depth_limit":
		return advice{"Сократите глубину до 16 уровней.", "Use at most 16 nested containers."}
	case "collection_limit":
		return advice{"Сократите коллекцию с учётом лимита поля и сохраняемых элементов.", "Reduce the collection within the field limit including retained items."}
	case "null_not_allowed":
		return advice{"Задайте значение поля или уберите необязательное поле.", "Set the value or omit the optional field."}
	case "field_required":
		return advice{"Добавьте обязательное поле в указанный объект.", "Include the required field in this object."}
	case "unknown_field":
		return advice{"Удалите неизвестное поле в указанной позиции или исправьте регистр.", "Remove the unknown key at this position or correct its case."}
	case "object_required":
		return advice{"Укажите объект с именованными полями.", "Use an object with named fields."}
	case "array_required":
		return advice{"Укажите список элементов.", "Use a list of items."}
	case "string_required":
		return advice{"Укажите строку в кавычках.", "Use a quoted string."}
	case "boolean_required":
		return advice{"Укажите true или false без кавычек.", "Use true or false without quotes."}
	case "integer_required":
		return advice{"Укажите целое десятичное число без кавычек и экспоненты.", "Use an unquoted decimal integer without an exponent."}
	case "integer_out_of_range", "port_out_of_range":
		return advice{"Сверьте диапазон поля и точность целого числа.", "Check the field range and integer precision."}
	case "foreign_format":
		return advice{"Используйте файл настроек b5.configuration.", "Use a b5.configuration settings file."}
	case "unsupported_schema":
		return advice{"Выгрузите документ схемы 1.", "Export a schema 1 document."}
	case "invalid_role":
		return advice{"Сверьте роли lan, wan и ссылки на порты.", "Check lan and wan roles and port references."}
	case "unmapped_port":
		return advice{"Сначала сопоставьте дополнительный порт на целевом устройстве.", "Map the additional port on the destination first."}
	case "invalid_mode", "conflicting_mode":
		return advice{"Укажите поддерживаемый режим и только его параметры.", "Choose a supported mode and supply only its parameters."}
	case "invalid_id":
		return advice{"Укажите устойчивый строковый ID по схеме.", "Use a stable string ID allowed by the schema."}
	case "duplicate_id":
		return advice{"Уберите повтор ID в списке или среди удалений.", "Remove the duplicate ID from items or removals."}
	case "explicit_intent_required", "invalid_removal":
		return advice{"Сверьте режим коллекции, удаления и явное подтверждение замены.", "Check collection mode, removals and explicit replacement intent."}
	case "invalid_address", "invalid_static":
		return advice{"Укажите доступный адрес узла IPv4 с префиксом 1–30.", "Use a usable IPv4 host address with prefix length 1–30."}
	case "invalid_gateway":
		return advice{"Выберите другой узел той же подсети для шлюза.", "Choose a different host on the same subnet as gateway."}
	case "invalid_pool":
		return advice{"Укажите границы пула в порядке возрастания без адреса роутера.", "Order the pool endpoints inside the subnet and exclude the router."}
	case "invalid_lease":
		return advice{"Задайте срок аренды от 120 до 604800 секунд.", "Set a lease between 120 and 604800 seconds."}
	case "invalid_lan":
		return advice{"Проверьте шлюз, DNS, NTP и домен DHCP.", "Check the DHCP gateway, DNS, NTP and domain."}
	case "invalid_dns":
		return advice{"Проверьте адреса DNS, записи и политику резолвера.", "Check DNS addresses, records and resolver policy."}
	case "overlapping_networks":
		return advice{"Разведите подсети статического WAN и LAN.", "Use non-overlapping static WAN and LAN subnets."}
	case "address_in_use":
		return advice{"Выберите свободный адрес вне назначений роутера и других клиентов.", "Use an address not assigned to the router or another client."}
	case "retained_reservation":
		return advice{"Согласуйте новую подсеть с сохраняемыми резервациями.", "Reconcile the new subnet with retained reservations."}
	case "invalid_reservation":
		return advice{"Проверьте MAC и адрес узла в подсети LAN.", "Check the MAC and host address in the LAN subnet."}
	case "duplicate_device":
		return advice{"Сверьте MAC, зону и существующий ID устройства.", "Check the MAC, zone and existing device ID."}
	case "invalid_device":
		return advice{"Укажите допустимую зону и канонический MAC клиента.", "Use a valid zone and canonical client MAC."}
	case "invalid_name":
		return advice{"Ограничьте имя 64 символами без управляющих знаков.", "Use up to 64 characters without control characters."}
	case "invalid_comment":
		return advice{"Ограничьте заметку 512 символами без управляющих знаков.", "Use up to 512 characters without control characters."}
	case "invalid_timeout":
		return advice{"Задайте порог от 0 до 10080 минут.", "Use a threshold from 0 to 10080 minutes."}
	case "invalid_rule":
		return advice{"Согласуйте зоны, семейство, протокол, порты и действие правила.", "Check rule zones, family, protocol, ports and action."}
	case "missing_profile":
		return advice{"Добавьте профили WAN и LAN для раздела сети.", "Include WAN and LAN profiles for the network section."}
	case "invalid_line", "invalid_provider", "invalid_pppoe":
		return advice{"Сверьте профиль линии и параметры выбранного типа WAN.", "Check link options and parameters for the selected WAN mode."}
	case "invalid_zones":
		return advice{"Перед включением зон проверьте режим пересылки.", "Check forwarding before enabling zones."}
	case "invalid_backup":
		return advice{"Сверьте порт и адрес резерва с режимом маршрутизации.", "Check the backup port and address against routing mode."}
	case "invalid_network_settings":
		return advice{"Сверьте мост, маршруты, DNS, правила и адреса с сетью LAN.", "Check the bridge, routes, DNS, rules and addresses against the LAN."}
	case "unsupported_service":
		return advice{"Сверьте ID, доступность службы на устройстве и режим запуска.", "Check the service ID, availability on the device and startup mode."}
	case "invalid_settings":
		return advice{"Сверьте пределы профиля и его ссылки по справочнику полей.", "Check the profile limits and references in the field guide."}
	case "invalid_dependencies":
		return advice{"Согласуйте список зависимостей с профилями служб.", "Match dependency policies to the service profiles."}
	case "invalid_secret_reference":
		return advice{"Укажите предусмотренную схемой ссылку без пароля, пути или URL.", "Use the schema reference without a password, path or URL."}
	case "missing_secret":
		return advice{"Подготовьте закрытые данные отдельно на целевом устройстве.", "Provide the protected dependency separately on the destination."}
	case "unknown_server":
		return advice{"Сверьте ID и протокол с каталогом серверов назначения.", "Match the ID and protocol to the destination server catalog."}
	case "unsupported_type", "invalid_document", "invalid_value", "invalid_json":
		return advice{"Сверьте типы и формат со справочником полей.", "Check types and format against the field guide."}
	default:
		return advice{"Сверьте поле со схемой документа.", "Check the field against the document schema."}
	}
}
