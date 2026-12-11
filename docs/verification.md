# Проверка 2026-12-09

Окружение: macOS arm64, Go 1.27.3, Docker Desktop 29.7.2.

Успешно выполнено:

- `go test -race ./...`: model, portal, store, driver, agent.
- PostgreSQL integration test с настоящим `postgres:17.7-alpine`: создание схемы, транзакционная запись, чтение через другой pool.
- Agent integration: регистрация, сохранение identity 0600, heartbeat, desired revision, blocked report, рестарт агента, потеря связи с порталом, отказ при клонировании state.
- API tests: scoped bootstrap, повторная регистрация после потери ответа, запрет повторного использования другим credential, изоляция серверов, отзыв токена, отсутствие хешей/credentials в UI API.
- Ревизии: отклонение невалидного cron без изменения состояния, неизменяемая история, запрет чужого репозитория и пересечения prefix, подтверждение сокращения retention, запрет ложного applied report.
- Freshness: timezone, grace interval, DST, отсутствие первого успешного backup.
- OIDC session HMAC tampering и CSRF rejection. Реальный Authentik не подключался.
- `go vet ./...`, `node --check internal/portal/web/app.js`.
- Ansible `--syntax-check`; playbook на реальных хостах не запускался.
- `docker compose --env-file .env.example config --quiet`.
- Docker build: Linux binaries portal/agent, непривилегированный runtime с CA/tzdata.
- Browser smoke: сводка загружается; создание demo-app-01 через форму; сервер отображается в каталоге и сводке. Демо-данные находятся только в памяти локального dev-процесса.

Не проверялись: реальный Backrest binary/API, S3 backup/restore, Authentik integration, Kubernetes deployment, Ansible installation, external config/reload/rollback. Manifest Kubernetes подготовлен, но в кластер не применялся. Последние 1000 операций Backrest не обеспечивают полную историю при длительных перерывах.

Временный контейнер PostgreSQL остановлен. Локальный dev-портал оставлен на 127.0.0.1:8080.

## Локальная авторизация и текстовые credentials — 2026-12-11

Добавлены и пройдены тесты: local login (верный/неверный пароль), проверка Origin, signed cookie, expiry, logout, rate limit, полный доступ к API через local session и CSRF. Проверены bcrypt plaintext/hash настройки. Для credentials проверены отсутствие plaintext в JSONB/state/UI/desired revisions, выдача только назначенному агенту, прекращение доступа после снятия назначения, невозможность подмены ciphertext и неверного master key.

`go test -race ./...`, `go vet ./...`, JavaScript syntax, Compose config и native/Linux amd64/arm64 сборки проходят. PostgreSQL integration test в этом прогоне пропущен без TEST_DATABASE_URL; новая сериализация проверена на транзакционном memory store. Реальный Authentik и Backrest apply не проверялись; apply остаётся заблокирован.
