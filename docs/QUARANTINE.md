# NEXUS Security quarantine

## Storage
- Default location: `%LOCALAPPDATA%\\NEXUS Security\\Quarantine`.
- One GUID-named payload and one JSON metadata file per item.
- Metadata stores the original path, SHA-256, byte length, and UTC quarantine time.
- Files are not executed, uploaded, or modified in place.

## Quarantine operation
1. Reject missing files and reparse points.
2. Reject files larger than 512 MiB.
3. Calculate SHA-256, copy to a unique temporary file, and verify the copy.
4. Hash the source again to detect changes during copying.
5. Move the verified temporary copy into the vault and write its manifest atomically.
6. Delete the original only after the verified copy and manifest exist. If deletion fails, remove the new vault artifacts on a best-effort basis and retain the original.

## Restore
- Verify the stored payload against the recorded SHA-256 before restoring.
- Copy to a temporary file in the destination directory and verify it again.
- Use a non-overwriting move. Existing destination files are never replaced.
- Remove quarantine artifacts after successful restoration.

## Permanent deletion
Permanent deletion is a separate explicit operation. The UI must ask for confirmation before calling it.

## Limitations
- The vault is not encrypted and is not protected against an administrator or malware running as the same Windows user.
- Reparse points are rejected, but Windows file-system race conditions cannot be eliminated completely by this managed implementation.
- A power loss can leave an extra verified copy or stale manifest; it must never be interpreted as a clean scan result.
- The module is not a substitute for endpoint protection or offline backup.
- Tests are authored but intentionally not run during the current development phase.


## Дополнительная проверка целостности манифеста
- При перечислении карантина проверяются GUID, имя payload, SHA-256, исходный путь, диапазон размера, время помещения и фактическое наличие payload.
- Фактический размер payload должен совпадать с манифестом; повреждённые или неполные записи не показываются как корректные.
- При чтении отдельной записи повторно проверяются поля манифеста и длина payload.
- Корень хранилища отклоняется, если он является reparse point.
- Проверка длины не заменяет SHA-256: полная контрольная сумма по-прежнему проверяется перед восстановлением.


## Защита от reparse points внутри хранилища
- Перед операциями повторно проверяется, что корень хранилища не стал reparse point после создания сервиса.
- Манифесты и payload отклоняются, если являются reparse points; проверка выполняется до чтения или восстановления.
- Перечисление карантина пропускает ссылки и нестандартные файловые объекты, не считая их валидными записями.
- Это снижает риск подмены файлов ссылками, но не устраняет все возможные TOCTOU-гонки файловой системы.


## Журнал транзакций и аварийные сценарии
- В `transactions.jsonl` ведётся локальный append-only журнал с версией схемы, GUID операции, типом операции, фазой и UTC-временем.
- Каждая запись записывается с `WriteThrough` и `Flush(true)`; размер журнала ограничен 8 МиБ, отдельной записи — 16 КиБ.
- Перед добавлением проверяется целостность существующих строк. Повреждённый, слишком большой или являющийся reparse point журнал блокирует дальнейшие операции карантина.
- Для помещения, восстановления и безвозвратного удаления фиксируются подготовительная и последующие фазы.
- При аварийном завершении незакрытая последовательность фаз остаётся для ручного разбора. NEXUS не удаляет и не восстанавливает файлы автоматически: оператор сверяет журнал, манифест, payload и исходный/целевой файл.
- Журнал не подписан криптографически и не защищает от администратора или процесса того же пользователя. При отключении питания после файлового изменения запись следующей фазы может не завершиться.
- Тесты добавлены, но не запускались.
