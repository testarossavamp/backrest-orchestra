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
