# Backrest compatibility

Проверено 2026-12-09 по GitHub API releases/latest и исходникам тега v1.14.1 (`875c9cb`, архив релиза). Текущий опубликованный релиз, возвращённый API: v1.14.1.

| Возможность | v1.14.1 | Реализация Orchestra |
| --- | --- | --- |
| `--version` | Есть | Строгий разбор версии |
| `GetOperations` | Есть, JSON RPC | Reader; тестовый API по protobuf контракту |
| Basic Auth API | Есть | Локальный username/password file |
| `GetConfig` / `SetConfig` | Есть | SetConfig не используется: меняет принятый в брифе механизм |
| `--external-config` | Отсутствует в CLI релиза | Apply заблокирован |
| `--validate-config` | Отсутствует в CLI релиза | Apply заблокирован |
| SIGHUP reload | Отсутствует | Сигналы не отправляются |
| Подтверждение observed revision | Не проверено | Всегда 0 |
| `${file:...}` для external config | Не подтверждено релизом | Не генерируется |

Источники:

- https://github.com/garethgeorge/backrest/releases/tag/v1.14.1
- https://github.com/garethgeorge/backrest/blob/v1.14.1/cmd/backrest/backrest.go
- https://github.com/garethgeorge/backrest/blob/v1.14.1/proto/v1/service.proto
- https://github.com/garethgeorge/backrest/blob/v1.14.1/proto/v1/operations.proto
- https://github.com/garethgeorge/backrest/blob/v1.14.1/internal/auth/middleware.go
- https://github.com/garethgeorge/backrest/blob/v1.14.1/docs/src/docs/api.md

Это проверка исходников и тестового HTTP-контракта. Сертификация реального бинаря, reload, backup и восстановления не выполнена. Неизвестные версии блокируются; автоматического fallback на main или SetConfig нет.

Для следующего apply-драйвера нужны pinned release/digest, реальные fixtures, CLI validation, атомарная замена external config с fsync/backup, документированный reload, подтверждение активного состояния, rollback и end-to-end S3 backup/restore. Пока нет такого релиза, требуется архитектурное решение: ждать upstream, сопровождать fork либо отдельно согласовать API-based управление.

## Read support 1.15.1 — 2026-12-11

Проверены `proto/v1/service.proto` и `proto/v1/operations.proto` тега v1.15.1. GetOperations сохраняет selector/last_n и используемые поля операций. В OperationBackup добавлено snapshot_forgot; неизвестное поле не ломает reader. Пользователь подтвердил на реальном 1.15.1 Basic Auth и HTTP 200 с `{}` для пустой истории.

Запрос агента исправлен: `{"selector":{},"lastN":"1000"}`. Отсутствующий selector вызывает `empty selector` (также в исходниках 1.14.1). Разрешено чтение только 1.14.1/1.15.1. Тесты покрывают пустую историю, статусы, Basic Auth, дополнительные поля и отклонение неизвестной версии. Интеграционный тест агента использует 1.15.1. Реальная непустая история на пользовательской ВМ ещё не проверена. Apply для обеих версий остаётся заблокирован; возможности external config релиза 1.15.1 в этой проверке не исследовались.

Источники:
- https://github.com/garethgeorge/backrest/blob/v1.15.1/proto/v1/service.proto
- https://github.com/garethgeorge/backrest/blob/v1.15.1/proto/v1/operations.proto
