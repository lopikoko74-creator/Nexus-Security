# NEXUS Security quarantine

## Storage
- Default location: `%LOCALAPPDATA%\\NEXUS Security\\Quarantine`.
- One GUID-named payload and one JSON metadata file per item.
- Metadata stores the original path, SHA-256, byte length, and UTC quarantine time.
- Files are not executed, uploaded, or modified in place.

## Quarantine operation
1. Reject missing files and reparse points.
2. Persist the unique recovery path in the transaction journal.
3. Atomically rename the source to a unique holding name in the same directory, then re-check the moved object for reparse points.
4. Reject files larger than 512 MiB; calculate SHA-256 and copy the staged file to a unique vault temporary file.
5. Verify the copied payload and re-hash the staged source.
6. Move the verified payload into the vault and write its manifest atomically.
7. Delete only the staged source after the verified payload, manifest and prepared journal record exist. On failure before deletion, remove vault artifacts and restore the staged source when the original path is still free.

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

## Обновление атомарного помещения — 2 января 2027 года
- Исходный файл сначала переименовывается в уникальный holding-файл в том же каталоге; дальнейшее копирование и удаление выполняются по этому имени, а не по исходному пути.
- Путь восстановления журналируется до переименования. Если операция прерывается до удаления holding-файла, код пытается вернуть его на исходное место, не перезаписывая новый файл, появившийся по исходному пути.
- После удаления оригинала проверенный payload и манифест сохраняются даже при ошибке финализации журнала, чтобы данные можно было восстановить вручную.
- Это снижает риск TOCTOU-подмены исходного пути, но не является гарантией против процесса с теми же правами или администратора.
