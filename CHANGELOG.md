# Changelog

## 1.2.0-rc.8

- Детерминированная проверка границ времени webhook и перехода через секунду. Допуск остался 300 секунд включительно.
- Повторная установка показывает установленную версию и отдельную команду обновления.

## 1.2.0-rc.7

- Выпуск создаёт самостоятельный install.sh с привязкой к ключу Ed25519 и версии. Проверка размера, SHA-256 и путей архива.
- Мастер через терминал, установка панели, подключение локального или отдельного узла, диагностика и SSH-доступ.
- Ручной путь в EXPERT.md. Подготовлен локальный имитатор релиза для одноразовой виртуальной машины.

Linux-приёмка RC.8: 60/60, настоящая чистая установка через pipe/TTY и systemd, вход владельца, повтор с сохранением клиента/сессии, точное восстановление исходной БД и миграция её копии. Официальный публичный signed release ещё не выпущен.


## 1.2.0-rc.6

- Отдельный клиентский кабинет, отзыв сессий, квота, тарифы и персональная история.
- Изолированные счета с фиксацией условий, подписью событий и атомарным продлением.
- Уведомления по согласию, локальный симулятор Telegram, управление владельцем и проверки HTTP и браузера.

Linux-приёмка: 52/52, подписанное обновление RC.5 → RC.6 с точным сохранением 19 прикладных таблиц, реальные Xray TLS/REALITY, два самостоятельных кабинета, HTTPS и CSRF. Оплата и Telegram только симуляторы; официальный релиз отсутствует.


## 1.2.0-rc.5

- Владелец, администратор, оператор и наблюдатель. Сотрудники и разрешения управляются через раздел «Доступ». Прямые запросы проверяются на сервере.
- Ограничение и отзыв сессий, отдельные права на ключи и трафик, журнал с указанием субъекта, API-токены со сроком действия и ротацией.
- Защищённый экспорт JSON, очередь продления и шаблоны без автоматической отправки.
- Миграция с отзывом старых сессий. Ручные резервные копии больше не сохраняют действующие API-токены панели. Подробности в ACCESS.md.


Linux-приёмка: все 43 теста, штатное подписанное лабораторное обновление rc.4 → rc.5, отзыв старых сессий, сохранение восьми таблиц, реальные HTTPS-cookie, RBAC и API, 12 конкурентных продлений без потерь, резервирование и Xray TLS/REALITY PASS.

## 1.2.0-rc.4

- Выделенный узел Debian/Ubuntu. Проверка HTTPS, версии и SHA256 локального Xray, отдельная служба с передачей секретов через systemd, ручное обновление с возвратом к прежней версии при ошибке.
- Мастер TLS и REALITY с локальной генерацией ключа, инструкцией и диагностикой по фактическому отчёту. Изменение профиля требует обновления узла.
- Устранён ложный отказ предварительной проверки после закрытия соединения на 4183. В Linux используется SO_REUSEADDR с проверкой listen. Активный слушатель по-прежнему блокирует установку.


Linux-приёмка: все 33 теста, повторная установка при реальном TCP TIME_WAIT, настоящий hramnode.service, TLS/REALITY туннели, отзыв и возврат, ротация токена, rollback и удаление. Тест однохостовый, внешний маршрут не проверен.

## 1.2.0-rc.3

Независимая Linux-приёмка: 25 тестов, реальный отказ/повтор установки, лицензии, исходники, конфликт удаления, восстановление на двух реальных перезагрузках, сохранение БД. Известный дефект preflight TIME_WAIT при немедленной повторной установке отмечен в QA.md.

- Статус после отката показывает восстановленную версию, время и этап сбоя. Оба варианта журнала проверены.
- Установка с журналом, проверкой конфликтов и повторной попыткой после сбоя. Данные архивируются по умолчанию.
- LICENSE, THIRD_PARTY.txt и соответствующие исходники включены в panel.zip. Ссылки доступны до входа и в клиентском портале.
- rc.2 зарезервирована за тестовой сборкой. Загрузчик установлен отдельно от приложения.



## 1.2.0-rc.1

- Отдельный установщик Linux, удаление с сохранением данных, перенос БД с заменой администратора.
- Панель под системной учётной записью, отсутствие демовхода, версия и проверка готовности.
- Стабильные и предварительные выпуски, Ed25519, SHA256, ручное и автоматическое обновление, откат с восстановлением данных.
- Локальный имитатор GitHub Releases и проверки состояния после прерывания.
- Повторное подключение REALITY проверяется тем же клиентским процессом.


### Независимая приёмка Linux

Чистая установка, настоящий systemd, подписанный лабораторный апдейт, сбой миграции и откат, реальная перезагрузка с восстановлением, удаление с сохранением данных, миграция тестовой базы; TLS/REALITY, квоты и ключи PASS. Известные ограничения и детали см. QA.md. Это RC, не стабильный релиз.

All notable changes to HramServers Control Grid are documented here. Versions are development previews until the install/update acceptance gates pass.

## [1.1.0-beta.1] — 2027-01-01

### Added
- Customer groups, batch actions, lifetime traffic quotas, and per-node access groups.
- VLESS/TCP/TLS and REALITY profiles, traffic counter deduplication and credential revocation.
- Client portal QR codes, referral codes, manual/test invoices, viewer role, SQLite backup and restore, and test-only Telegram/Stripe adapters.

### Verified
- Windows Edge desktop/mobile E2E and migration of a disposable 1.0 database; five API integration tests.
- Independent Ubuntu VPS lab: five integration tests, isolated Xray TLS/REALITY, real traffic counters, quota, revoke, reactivation and key rotation; loopback admin login and state API.

### Known limitations
- Automatic signed updates and production installer are in development. No live payment or Telegram server used. REALITY recovery required client restart in one scenario. Public network, scale, and mobile VPN clients not yet validated.

## [1.0.0-beta.1] — 2027-01-01

- Independent Python/SQLite backend, original desktop/mobile interface, clients, plans, nodes, subscription URLs, manual payments, audit and personal portal.
- Dedicated Xray node agent with TLS, credential revocation and idempotent usage snapshots; verified via isolated local tunnel.
