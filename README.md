# Backrest Orchestra

Централизованный портал и pull-агент для Linux-серверов с Backrest. Go, PostgreSQL, локальный вход или Authentik OIDC; UI встроен в бинарь портала.

**Статус: первая рабочая итерация, не полный MVP из брифа.** На опубликованном Backrest `v1.14.1` отсутствуют external config, CLI validation и SIGHUP reload. Агент читает операции версий 1.14.1 и 1.15.1 и блокирует применение desired state. Внутренний конфиг Backrest не изменяется. Матрица и источники: [docs/compatibility.md](docs/compatibility.md).

## Реализовано

- Каталог серверов, метаданные, ручное создание и регистрация из bootstrap.
- Одноразовый токен на external_id с TTL 15 минут. Агент сохраняет собственный случайный credential **до** регистрации, поэтому потеря ответа не ломает повторный запрос. Хранятся только хеши credentials; доступ можно отозвать.
- Локальный вход по умолчанию: `ADMIN_USERNAME` и `ADMIN_PASSWORD` (либо bcrypt `ADMIN_PASSWORD_HASH`). OIDC включается явно через `AUTH_MODE=oidc`: code flow, PKCE, state/nonce, проверка JWT, группы viewer/editor. Подписанная HttpOnly/Secure cookie, CSRF и проверка Origin.
- Профили S3, отдельные репозитории серверов, запрет пересекающихся prefix. Текстовые Access key, Secret key и пароль restic через UI/API. Значения шифруются AES-256-GCM отдельным ключом `CREDENTIALS_KEY`; UI, ревизии и аудит содержат только ссылки. Старые `file:/...` ссылки поддерживаются через API.
- Планы: пути, исключения, cron, timezone, keep-last, допуск свежести. Уменьшение retention требует явного подтверждения. Изменение URI требует новых ID профиля/репозитория/плана.
- Назначения, снимки desired state, ревизии и отчёты агента, аудит.
- Независимые статусы агента, API Backrest, конфигурации, результата операции и свежести успешного backup. Dry run не считается успешной резервной копией.
- Polling с jitter/backoff, HTTP/CLI timeouts, локальный Basic Auth к Backrest, дополнительные CA, отказ от redirects. Входящий порт агенту не нужен.
- Dockerfile, Compose, Kubernetes manifest, Ansible playbook и systemd unit для агента.

## Локальный запуск

Go 1.25+:

```sh
make dev
```

Открыть http://127.0.0.1:8080. Этот режим без авторизации, хранит данные в памяти и разрешён только на loopback. Для сохранения данных задать `DATABASE_URL` и стабильный `CREDENTIALS_KEY`, оставаясь в dev-режиме.

```sh
make test
make build
make linux
```

## Локальный вход — по умолчанию

`AUTH_MODE=local` используется, если переменная не задана. Пароля по умолчанию нет.

1. Скопировать `.env.example` в `.env`.
2. Задать `POSTGRES_PASSWORD`, `ADMIN_USERNAME` (по умолчанию `admin`), `ADMIN_PASSWORD` (12–72 байта).
3. Сгенерировать независимо два ключа и сохранить в `.env`:

```sh
openssl rand -hex 32     # SESSION_KEY
openssl rand -base64 32  # CREDENTIALS_KEY
```

4. Подготовить свой TLS-сертификат для nginx по инструкции ниже, затем запустить `docker compose up -d --build` и открыть адрес из `PUBLIC_URL`.

Вместо `ADMIN_PASSWORD` можно задать `ADMIN_PASSWORD_HASH` (bcrypt); не задавать оба. В `.env` bcrypt-хеш заключать в одинарные кавычки, чтобы сохранить `$`. Пароль из окружения хешируется bcrypt при старте. Сессия действует час, выход удаляет cookie; `SESSION_KEY` можно сменить для отзыва всех сессий. Ограничение входа — 20 попыток в минуту на процесс.

В Kubernetes Secret `orchestra-portal` теперь нужны `DATABASE_URL`, `SESSION_KEY`, `CREDENTIALS_KEY`, `ADMIN_PASSWORD` **либо** `ADMIN_PASSWORD_HASH`. В Deployment `AUTH_MODE=local`, OIDC-сервер не требуется.

`CREDENTIALS_KEY` — стабильный base64-ключ ровно 32 байта. Его нужно резервировать отдельно от PostgreSQL и использовать одинаковым на всех репликах. Замена/потеря ключа делает прежние credentials нечитаемыми; автоматическая ротация пока не реализована. Для существующей БД миграция выполняется при первой записи текстового credential; старые file references продолжают работать.

В UI вводите **значения** ключей в Access key / Secret key и пароль шифрования в «Пароль шифрования restic». После сохранения поля очищаются, значения через UI не возвращаются. При создании нового профиля/репозитория укажите новый ID; записи остаются неизменяемыми.

## Compose на ВМ: nginx и собственный TLS-сертификат

Compose поднимает nginx на 443/tcp, портал и PostgreSQL. Выпуск сертификата выполняется отдельно; ACME не используется. Портал также доступен на loopback ВМ `127.0.0.1:8080`, PostgreSQL наружу не публикуется.

1. Приватную DNS-запись направить на IP ВМ. Выпустить сертификат с этим DNS-именем в SAN. Скопировать сертификат и ключ на ВМ:

```sh
mkdir -p certs
chmod 700 certs
# Поместить fullchain.pem и privkey.pem в certs/.
chmod 600 certs/privkey.pem
chmod 644 certs/fullchain.pem
```

`fullchain.pem`: сертификат сервера, затем промежуточные CA в PEM. Ключ — PEM без passphrase, соответствующий сертификату. Каталог `certs/`, PEM и key-файлы исключены из Git и Docker build context.

2. В существующем `.env` задать (пароли и ключи шифрования сохранить):

```dotenv
PUBLIC_URL=https://backrest.internal.example
TLS_CERT_FILE=./certs/fullchain.pem
TLS_KEY_FILE=./certs/privkey.pem
HTTPS_BIND_ADDRESS=0.0.0.0
HTTPS_PORT=443
AUTH_MODE=local
```

Пути могут быть абсолютными. Файлы должны существовать **до** запуска. При нестандартном HTTPS_PORT включить порт в PUBLIC_URL, например `https://backrest.internal.example:8443`.

3. Запустить и проверить:

```sh
docker compose config --quiet
docker compose up -d --build
docker compose exec nginx nginx -t
docker compose logs --tail=100 nginx portal
curl --cacert /path/to/root-ca.pem https://backrest.internal.example/readyz
```

Открыть `PUBLIC_URL` в браузере; доверить корневой CA вашей PKI на клиентской машине. Разрешить доступ к 443/tcp от браузеров и ВМ с агентами. В конфигурации агента задать тот же `portal_url`, а `ca_file` — путь к PEM корневого/доверенного CA на ВМ агента. Для сертификата от уже доверенной CA `ca_file` не требуется. Проверка TLS не отключается.

После замены сертификата/ключа пересоздать nginx (bind mount отдельных файлов может сохранять прежний inode после атомарной замены):

```sh
docker compose up -d --force-recreate nginx
```

## PostgreSQL и Authentik — опционально

Для OIDC установить `AUTH_MODE=oidc`; локальный вход в этом режиме отключён.


1. Создать confidential OAuth2/OIDC provider в Authentik. Redirect URI: `https://backups.example.net/auth/callback`.
2. Добавить scope mapping `groups`, чтобы ID token содержал массив `groups`.
3. Разрешить группы `backrest-viewers` / `backrest-editors`. Без одной из них доступ запрещён; editor включает чтение.
4. Скопировать `.env.example` в `.env`, заполнить адреса и секреты. `SESSION_KEY`: минимум 32 случайных символа. Секрет PostgreSQL в Compose должен быть URL-safe.
5. Подготовить TLS-сертификат по инструкции ниже и запустить `docker compose up -d --build`. nginx из Compose проксирует запросы к порталу.

В production обязательны `DATABASE_URL`, `PUBLIC_URL` с HTTPS, `SESSION_KEY`, `CREDENTIALS_KEY` и параметры выбранного режима авторизации. Loopback HTTP допускается для локального входа. Portal `LISTEN_ADDR` по умолчанию `127.0.0.1:8080`, в контейнере `0.0.0.0:8080`.

Kubernetes: настроить image, выбранную авторизацию, host/TLS в `deploy/kubernetes/portal.yaml`. Создать Secret `orchestra-portal` с `DATABASE_URL`, `SESSION_KEY`, `CREDENTIALS_KEY` и credentials выбранного режима авторизации через существующий secret manager. PostgreSQL внешний; передавать DSN с `sslmode=verify-full` и доверенными CA по правилам pgx. Манифест автоматически не применяется.

## Агент

1. В UI создать запись сервера либо сразу выпустить scoped bootstrap на его external_id.
2. Установить Linux-бинарь `bin/orchestra-agent-linux-{amd64,arm64}`.
3. Дать пользователю `orchestra` доступ к запуску `backrest --version`, локальному API и файлу его пароля. Сам Backrest продолжает работать под своим пользователем. Портал не защищает Backrest UI.
4. Запустить `deploy/ansible/agent.yaml`, передав per-host `orchestra_external_id`, `orchestra_portal_url`, `orchestra_bootstrap_token`. Токены хранить в Ansible Vault / secret manager. В playbook Backrest считается уже установленным: автоматическая установка/обновление Backrest в этой итерации отсутствует.

Минимальный `/etc/backrest-orchestra/agent.json`:

```json
{
  "portal_url": "https://backups.example.net",
  "external_id": "prod-app-01",
  "name": "app-01",
  "state_dir": "/var/lib/backrest-orchestra",
  "bootstrap_file": "/etc/backrest-orchestra/bootstrap-token",
  "backrest_binary": "/usr/local/bin/backrest",
  "backrest_url": "http://127.0.0.1:9898",
  "backrest_username": "orchestra",
  "backrest_password_file": "/etc/backrest-orchestra/backrest-password",
  "poll_seconds": 45
}
```

Не клонировать `state_dir` на другие ВМ. При переустановке отозвать credential, выпустить новый bootstrap и убрать старый identity.json. Без enrolled identity агент не должен автоматически перепривязываться после 401. Для собственного CA задать `ca_file`.

Агент поддерживает только loopback HTTP URL с literal IP для локального Backrest (`127.0.0.1` / `[::1]`). Backrest API этого релиза поддерживает Basic Auth. Не отключать авторизацию публично доступного Backrest. На этом этапе systemd unit не получает root, Docker socket или права reload.

## API

Все machine endpoints, кроме регистрации: `Authorization: Bearer <credential>`, `X-Server-ID: <external_id>`.

| Method | Route | Назначение |
| --- | --- | --- |
| POST | `/api/v1/agent/register` | Bootstrap credential в Authorization; body external_id/name/credential |
| GET | `/api/v1/agent/secrets` | Расшифрованные credentials только из последней назначенной ревизии, по machine credential |
| POST | `/api/v1/agent/heartbeat` | Версии, доступность API и ошибка сбора |
| GET | `/api/v1/agent/desired` | Последний snapshot desired state |
| POST | `/api/v1/agent/report` | Этап обработки ревизии, без ложного applied/observed |
| POST | `/api/v1/agent/operations` | До 1000 операций, ключ server ID + operation ID |
| GET | `/api/v1/state` | Состояние для пользователя, без machine secrets |
| POST | `/api/v1/{servers,profiles,repositories,plans,assignments,bootstrap,revoke}` | Изменения editor, CSRF header и Origin обязательны |

`/healthz` проверяет процесс, `/readyz` — PostgreSQL. Необязательные поля JSON принимаются для расширения контракта. История: 90 дней операций, 100 ревизий на сервер, 100 отчётов на ревизию, последние 10000 событий аудита. Это начальные ограничения, не compliance-архив.

## Ограничения и следующий этап

- **Нет применения конфигурации**, validate/reload/rollback, observed state и end-to-end backup. Нужен выпущенный Backrest с нужным контрактом либо отдельное согласование смены архитектуры. Наличие реализации в main не считается поддержкой релиза.
- Чтение операций реализовано по protobuf/API исходников `v1.14.1` и `v1.15.1` и проверено fixture/integration тестами с тестовым HTTP API. Реальный бинарь Backrest и S3 backup в этой среде не тестировались.
- Агент восстанавливает только последние 1000 операций API. Длительный разрыв связи может дать пробелы; durable spool/полная пагинация истории нужны до production.
- Нет интеграции с внешним secret manager. Текстовые credentials шифруются в портале и доступны только назначенному агенту через `/api/v1/agent/secrets`. Текущий агент не запрашивает и не применяет их, пока драйвер Backrest блокирует apply. Автоматическая доставка и применение в Backrest по-прежнему не реализованы.
- Нет Docker-драйвера для хостов, Backrest installation/upgrade роли, proxy UI, удалённого shell, hooks или удаления ресурсов через UI.
- PostgreSQL пока хранит транзакционный JSONB snapshot с блокировкой одной строки. Подходит для прототипа небольшого парка; до большого rollout нужны нормализованные таблицы, индексы, миграции, пагинация, метрики и лимиты нагрузки. Аудит ограничен и не является независимым неизменяемым журналом.
- Нет CI против реального Backrest и интеграционного теста с настоящим Authentik. Проверенные автоматические тесты и фактическое окружение указаны в `docs/verification.md`.
