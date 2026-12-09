# pimcore-security-patches

Security patches for `pimcore/pimcore` 11.5.4–11.5.14.1 and `pimcore/admin-ui-classic-bundle` 1.7.6–1.7.16, applied by [cweagans/composer-patches](https://github.com/cweagans/composer-patches) 2.

## Install

Needs Composer 2 and PHP ≥ 8.2. Not on Packagist.

```bash
composer config repositories.pimcore-security-patches vcs https://github.com/portadesign/pimcore-security-patches
composer config allow-plugins.cweagans/composer-patches true
composer config allow-plugins.portadesign/pimcore-security-patches true
composer require portadesign/pimcore-security-patches:^11.5
bin/console cache:clear
```

Commit `composer.json`, `composer.lock` and `patches.lock.json`. Every `composer install`/`update` verifies the patches and re-applies them when needed.

- Composer 2.10+ blocks `pimcore/pimcore` because of open advisories: put the `config.policy` part of `audit-ignore.json` into `composer.json` before `composer require`.
- Project on `cweagans/composer-patches` 1.x: `composer remove cweagans/composer-patches`, delete `patches.lock.json`, then the steps above.

## Versions

One branch and one tag series per Pimcore line; the version is the line: `^11.5` never installs a 10.6 patch set.

| Pimcore | Branch | Tags | Require |
| --- | --- | --- | --- |
| 10.6.x | `10.6` | `v10.6.<n>` | `^10.6` |
| 11.5.x | `11.5` | `v11.5.<n>` | `^11.5` |

`portadesign/pimcore-11-security-patches` v1.0.x is superseded. Migration from it:

```bash
composer remove portadesign/pimcore-11-security-patches
composer config repositories.pimcore-11-security-patches --unset && composer config repositories.pimcore-security-patches vcs https://github.com/portadesign/pimcore-security-patches
composer config allow-plugins.portadesign/pimcore-11-security-patches --unset && composer config allow-plugins.portadesign/pimcore-security-patches true
composer require portadesign/pimcore-security-patches:^11.5
```

## Patches

| CVE | Package | What changes |
| --- | --- | --- |
| CVE-2026-27461 | pimcore | Dependency filter value is bound as a parameter (literal substring match, no `RLIKE`) |
| CVE-2026-55634 | pimcore | `Data::setName()` accepts only `^[a-zA-Z_][a-zA-Z0-9_]{0,62}$`; classification store key names stay free text |
| CVE-2026-11407, CVE-2026-115894 | pimcore | Twig sandbox policy: blocked classes (user, token, session, request bags, DAO, listings, DBAL, PDO, container, kernel, process, Twig, class/brick/field-collection/custom-layout definitions), blocked `pimcore_*` functions (files, dumps, render state, navigation, editables), request readers and mutators, workflow, translator and catalogue mutators, no magic or static calls or `__call` forwarding on models, hard-blocked mutators (`save*`, `delete*`, `set*`, …) and secret getters. `objectTypes` arguments restricted to object/variant/folder; array thumbnail configs rejected in a sandbox; `handleEmbeddedMetaData`, `getXMPData`, `getEXIFData`, `getIPTCData`, `getDurationFromBackend` and `getDimensions` reject a file path argument; the CSRF token and CSP handler are not readable. Needs `twig/twig` >= 3.27.0 (Composer conflict below it, sandbox state and `__toString`/ArrayAccess checks). Config: `pimcore.templating_engine.twig.sandbox_security_policy.{blocked_classes,allowed_classes,blocked_functions,hard_blocked_methods}` |
| CVE-2026-5394 | pimcore | Composite index keys `^[a-zA-Z0-9_+-]{1,62}$` (index name `c_<key>` ≤ 64) and columns `^[a-zA-Z][a-zA-Z0-9_-]{0,63}$` (non-empty list) checked before SQL, else `ValidationException` (422 in the admin); empty key skipped with a warning |
| CVE-2026-44739 | pimcore | Custom report SQL keyword guard sees through comments; column-config answers database errors with a generic message (logged in full). Relies on the 55416 patch for UNION, system schemas and functions. Residual: with kernel debug on, data/chart/drill-down/CSV export (`createCsvAction`) errors still carry the database text; `VERSION()`, `CURRENT_USER()`, `USER()`, `DATABASE()` stay allowed |
| CVE-2026-55416 | pimcore | Report fragments may not leave a quote open under the connection's `sql_mode`, contain `;`, `#`, `--`, `/* */` (version comments included) outside quotes, or contain outside string literals the words `UNION`, `INTO`, the schemas `information_schema`, `mysql`, `performance_schema`, `sys` or the error/time/lock/file/account functions (`EXTRACTVALUE`, `UPDATEXML`, `SLEEP`, `BENCHMARK`, `KDF`, `GET_LOCK`, `LOAD_FILE`, `ROLES_GRAPHML`, … and plugin UDFs such as `spider_direct_sql`, `keyring_key_fetch`, and functions that write server or session state, read files, binary logs or keys, or run operating system commands such as `SETVAL`, `NEXTVAL`, `LAST_INSERT_ID`, `keyring_key_store`, `version_tokens_set`, `audit_log_filter_set_filter`, `set_firewall_mode`, `group_replication_set_as_primary`, `innodb_redo_log_archive_start`, `get_binlog_by_gtid`, `des_decrypt`, `json_file`, `jfile_make`, `sys_exec`; 134 names) in any case, quoted or with non-ASCII look-alike letters, whatever follows them; system variables (`@@datadir`, `@@global.basedir`, any `@@`) and the sequence syntax `NEXT VALUE FOR` / `PREVIOUS VALUE FOR` outside string literals, malformed literals (`1.e`, `.1e+`, `1.x`, `0x`, `0b`, a backslash other than `\N`, a word glued to a quoted string) and invalid UTF-8 are rejected; user variables (`@x`) and `VERSION()`, `CURRENT_USER()`, `USER()`, `DATABASE()` stay allowed (residual); the guard removes the functions whose purpose is to wait or to repeat work, but a report author can still write an expensive query (large self-joins, `REPEAT`, heavy regular expressions), which is not blockable by name; `FROM` any table and scalar subqueries stay, including tables of other databases the DB user can read (`otherdb.users`): give Pimcore a DB user whose grants cover only its own schema; user variable assignments (`@x := 1`) stay allowed; the function list is a deny list covering the built-in functions and the vendor-shipped plugin, component and UDF libraries it names, so a function the operator installs beyond those stays callable by a report author, while read-only getters such as `group_replication_get_write_concurrency`, `version_tokens_show` and `wsrep_last_seen_gtid` stay allowed; identifiers starting with `jfile_` or `bfile_` (bare, quoted, any case, look-alike letters such as `jfíle_x`; `bfile_` as the safe superset for the BSON family) and every string literal starting with one of them are refused with `identifier prefix JFILE_`, because a CONNECT JSON/BSON UDF reads the file named by an argument whose name starts with `jfile_`: the test runs after the leading spaces and control bytes (0x00-0x20, 0x7f) the server strips from a name, on the literal decoded byte by byte (`x AS ' jfile_x'`, `'\tjfile_x'`, `'\0jfile_x'`, `'j\file_x'` followed by an invalid byte are refused; `'jfile\_x'` and `'jfi\tle_x'` are not), on the part after a leading number (`1jfile_x`), on each segment of a literal with a doubled quote (`'x''jfile_y'`) and on a user variable name (`@jfile_x`); a string literal can be an alias anywhere, so a value such as `a = 'jfile_x'` or `a LIKE 'bfile_%'` is refused too; filter/sort/drill-down fields are quoted, export columns such as `SUM(t.amount)` work. Upgrade: a stored report using any of these now fails with `Unsafe "<fragment>" SQL fragment`; this includes columns or aliases named like a denied word (`sleep`, `sys`, `mysql`, `union`, `into` unquoted, or quoted for the schema and function names) and identifiers that start with digits and end in one (`1union`); `sleep_hours`, `mysql_id`, `union_rate` stay allowed. A column or alias with the exact name of a denied function (`t.json_file`, `id AS setval`) is refused too; a column, alias or literal starting with `jfile_` or `bfile_` likewise: write such a value as `CONCAT('jf', 'ile_x')`. Rewrite with another alias. Write a quote inside a literal as `''` in every `sql_mode`: a backslash-escaped quote is also read without escaping, which shifts what counts as a literal, so `label = 'Don\'t' OR label LIKE '%union%'` fails with `Unsafe "where" SQL fragment: construct UNION`; `'Don''t'` works |
| CVE-2026-55220, CVE-2026-45162 | pimcore | `unserialize()` with class allowlists where data comes from the database or files (Site, CustomLayout, TmpStore, Hotspotimage, WebDAV delete log, Table, Block, editables, Link, Geo, asset custom settings, SEO error log); Version, Recyclebin, Hardlink upcast and EncryptedField stay unrestricted by design. Session elements in `tmp_store` are HMAC-signed, so editors open during the deploy lose unsaved edits once. Config: `pimcore.tmp_store.unserialize_allowed_classes`. A payload naming a class outside the sink's allowlist at any depth, an escaped `S:` string or Carbon dump properties that Carbon would unserialize again is rejected as a whole and the field loads empty (no incomplete classes). Legitimate data also loads empty when it nests deeper than 512 levels (PHP allows 4096), contains a `C:` token (a class implementing only `Serializable`, e.g. a custom class added to `pimcore.tmp_store.unserialize_allowed_classes`), carries a Carbon `dumpDateProperties` timezone other than a serialized `DateTimeZone`/`Carbon\CarbonTimeZone` object with `timezone_type` and a zone name, abbreviation or offset (seconds included) as `timezone` (what Carbon 2.73 writes with ext-msgpack), a `dumpLocale` that is not a locale string, or an `r:`/`R:` reference inside or into an object carrying those Carbon members (Carbon never writes one; a date referenced twice as a whole still loads): legacy Block/Video data or custom settings holding other objects load empty; a legacy serialized custom layout loads only when every class is a layout or data definition and otherwise throws naming the layout; a WebDAV delete-log entry holding other objects is dropped, so the restore creates an asset with a new ID |
| CVE-2026-58401 | pimcore | Admin session token deserialised with a class allowlist (residual of CVE-2026-45162) that follows `class_overrides` of the workspace classes. Config: `pimcore.security.session_token_allowed_classes`. Residual: Symfony's firewall `ContextListener` unserializes the same token without an allowlist (needs write access to the session storage) |
| CVE-2026-55072 | pimcore | Class definition ID regex anchored (`/D`), name checked, `Block::load()` quotes table names; a stored ID that fails the check is refused on load (`getById()` returns null) |
| CVE-2026-45260 | pimcore | WebDAV MOVE follows the admin UI: `rename` for a rename, `settings` on the asset and `create` on the new parent for a move, no `publish`; locked assets (own or inherited lock) are not renamed, moved or deleted; a missing `rename`, `settings`, `create`, `delete` or `publish` permission or a lock answers 403 (a source the user cannot `list` answers 404, a destination parent the user cannot `list` answers 409); overwriting needs `delete` on the source and `delete` and `publish` on the destination; file and folder never replace each other (409); checks run in a Sabre `beforeMove` plugin before the destination is deleted; a taken target path or a cross-folder move onto a destination of another name returns 409; the delete log is bound to the deleting user, and only that user's MOVE of a file restores a logged file, never a folder, so a folder MOVE onto a logged path is a plain rename and keeps its subtree; a failed save returns 500. Requires the CVE-2026-45162 patch |
| CVE-2026-45703 | pimcore | WordExport skips elements the user may not `view` and objects whose source language is outside `lView` (no 403); export files are bound to the requesting user, another user's export id gives 404 and cannot be appended to |
| CVE-2026-45704 | pimcore | Custom report detail, data, chart, drill-down and CSV endpoints enforce the listing sharing rule; `reports_config` users and admins keep full access |
| CVE-2026-115898 | admin-ui-classic-bundle, pimcore | The lost-password and login invitation mails (reset link with the request-derived base URL) are sent without template rendering, so template code placed in `X-Forwarded-Prefix` is no longer executed; the workflow notification deeplink percent-encodes characters outside `A-Za-z0-9/._~%-` of the base URL |
| CVE-2026-115891 | pimcore | Notification grid filter accepts only the `title` and `timestamp` properties; any other property is rejected with `ValidationException` (422 in the admin) before it reaches SQL |
| CVE-2026-115890 | pimcore | Field collection name in the data object listing JOIN is quoted as a string literal; `Objectbrick`/`Fieldcollection` `Definition::getByKey()` treat a key that is not an identifier as unknown before any file is included (admin grid brick keys such as `../../x` included arbitrary `.php` files); the listing requires an existing definition with exactly that key; join tables are quoted |
| CVE-2026-5362 | pimcore | Embed editable outputs a single http(s) URL without whitespace, control characters, angle brackets, quotes, backticks or backslashes, otherwise nothing; internationalised hosts (needs `ext-intl`) and non-ASCII paths are accepted; URLs no embed provider recognises are HTML-escaped. Several URLs in one field no longer render |
| PD-2026-008 (no CVE, hardening) | pimcore | Mail documents: Twig delimiters in the rendered document that do not come from the document's own editables (subscriber data in parameters, getters of object parameters, raw output) are encoded as `&#123;` before the second Twig pass, and the plain text part is converted from the rendered HTML without another pass. Editor placeholders such as `{{ firstname }}` typed into editables keep working; placeholders in embedded snippets or renderlets are no longer evaluated |
| PD-2026-011 (no CVE, hardening) | pimcore | Image thumbnail `getHtml()`/`getImageTag()` reject options ending in `callback` (`imgCallback`, `pictureCallback`, `sourceCallback`) while the Twig sandbox is active, so mail documents cannot run PHP functions through `pimcore_image_thumbnail_html`; thumbnails without callbacks render unchanged |
| PD-2026-009 (no CVE, hardening) | pimcore, admin-ui-classic-bundle | Translation domain must be registered in `pimcore.translations.domains` before it becomes a table name (`NotFoundException` in the model, 400 in the admin); `merge-item` and `cleanup` need `translations`/`admin_translations`, `merge-item` only writes editable languages; `content-export-jobs` needs `xliff_import_export`/`word_export` and `view` on each requested element (404/403), hidden descendants and dependencies are left out |
| PD-2026-010 (no CVE, hardening) | pimcore | Generated class code and definition files: `*/` in class, custom layout and field titles and descriptions is escaped as `*\/` (the old single-pass removal let `**//` close the docblock); relation allowed classes must be PHP identifiers; select option enum values escape backslashes |
| PD-2026-013 (no CVE, hardening) | pimcore | XLIFF export skips elements without `view`, missing ids and objects whose source language is outside `lView`; an import step needs `publish` (published) or `save` (unpublished), `properties`/`settings`/`rename` for property, page settings and key attributes and `lEdit` for the object target language, else 403; export, download and import ids must match `[a-z0-9]+` and the files are bound to the user |
| PD-2026-014 (no CVE, hardening) | pimcore | WebDAV: deleting a folder (also through MOVE/COPY `Overwrite: T`) is refused with 403 unless every descendant may be deleted and none is locked; a locked folder is not renamed; children the user cannot `list` are not found; PUT, MKCOL or LOCK on a path taken by an asset the user cannot list returns 409 (instead of a 500), PUT on a listable file still overwrites it with `publish`, MKCOL on a listable folder stays Sabre's 405; `Folder::delete()` is the only WebDAV path that deletes a folder. Residual: an asset created in the subtree between the check and the delete is deleted unchecked, a write onto a hidden taken path answers 409, PROPFIND shows size and date of listable assets, LOCK does not check write rights |
| CVE-2026-44741 | admin-ui-classic-bundle | Translation grid filter: column allowlist, quoted identifiers |
| CVE-2026-45162 | admin-ui-classic-bundle | Dashboard config deserialised without classes |
| CVE-2026-45162 | admin-ui-classic-bundle | PHP grid column operator in unserialize mode decodes only class-free values (null otherwise) |
| PD-2026-002 (no CVE, hardening) | admin-ui-classic-bundle, pimcore | Mails built from finished or stored content (application log summary mail, email log resend) are sent without template rendering and the log stores the sent subject |
| PD-2026-007 (no CVE, hardening) | admin-ui-classic-bundle | Object grid sort on a classification store column: field must be a classification store field of the class, group and key ids must be integers, otherwise `InvalidArgumentException` |
| PD-2026-012 (no CVE, hardening) | admin-ui-classic-bundle | Notes grid filter: property must be a `notes` column (else 400) and is quoted in the date equality branch; `QueryParams::getFilterCondition()` quotes the date property |

All patches are verified on 11.5.4, 11.5.14.1 / 1.7.6, 1.7.16. Each patch file starts with a header (CVE, advisory, verified versions, summary).

Find custom reports the CVE-2026-55416 and CVE-2026-44739 patches will refuse before updating (each request checks the stored fragments and answers `Unsafe "<sql|from|where|groupby>" SQL fragment: <reason>`). Reports live, depending on the `pimcore_custom_reports` config location, in `var/config/custom_reports/*.yaml` (default), in the `settings_store` table (scope `pimcore_custom_reports`) or in the project's `config/` files. Files: `grep -rilE "@@|\\\\'|\b(union|into|information_schema|mysql|performance_schema|sys|sleep|benchmark|kdf|load_file|extractvalue|updatexml|get_lock|roles_graphml|setval|nextval|lastval|last_insert_id|json_file|jbin_file|bson_file|bbin_file|des_encrypt|des_decrypt)\b|\b(jfile|bfile)_|\b(next|previous)[[:space:]]+value[[:space:]]+for\b" var/config/custom_reports config`. Database (MariaDB and MySQL 8): `SELECT id FROM settings_store WHERE scope = 'pimcore_custom_reports' AND data REGEXP '@@|\\b(union|into|information_schema|mysql|performance_schema|sys|sleep|benchmark|kdf|load_file|extractvalue|updatexml|get_lock|roles_graphml|setval|nextval|lastval|last_insert_id|json_file|jbin_file|bson_file|bbin_file|des_encrypt|des_decrypt)\\b|\\b(jfile|bfile)_|\\b(next|previous)[[:space:]]+value[[:space:]]+for\\b|\\\\'''`. A match in a string literal or a column such as `mysql_id` is harmless; the authoritative check is opening each report in the admin after the update.

## Scanners

- Composer: copy `audit-ignore.json` into `composer.json` `config` (`audit.ignore`, and `policy.advisories.ignore-id` on 2.10+).
- Trivy: `vex.openvex.json` (OpenVEX, matches the `composer.lock` PURL with and without the `v` prefix) hides every CVE above.

```yaml
# GitHub Actions
- uses: aquasecurity/trivy-action@0.28.0
  with: { scan-type: fs, scan-ref: ., scanners: vuln, severity: "HIGH,CRITICAL", exit-code: "1" }
  env:
    TRIVY_VEX: vendor/portadesign/pimcore-security-patches/vex.openvex.json
```

```yaml
# trivy.yaml for CLI runs
vulnerability:
  vex: [vendor/portadesign/pimcore-security-patches/vex.openvex.json]
```

Without `vendor/` in CI, copy `vex.openvex.json` into the project and point `TRIVY_VEX` there. Both lists hold only while the package is installed and its patches are applied.

## Maintain

- `./verify.sh [pimcore-tag] [admin-ui-tag]`: every patch applies to pristine release tarballs (needs `gh`); CI runs it on push and weekly.
- New patch: failing test in `tests/`, patch with header, entry in `extra.patches`, table row, `./verify.sh`.
- Status in `advisories.json`; `php bin/build-vex.php` regenerates `vex.openvex.json` and `audit-ignore.json`.
- Release: `./release.sh <line>.<n> [--dry-run]` on the line branch (e.g. `11.5.0` on `11.5`). Needs a clean tree, runs the unit tests and `verify.sh` for every combination in `.github/workflows/verify.yml`, pins patch URLs to the tag, syncs `sha256`, rebuilds the VEX, commits, tags and pushes branch and tag over SSH; fast-forwards `main` when this is the newest line.

## Tests

Exploit tests need a host project with a database (dist install omits `tests/`: clone the repo or `composer reinstall portadesign/pimcore-security-patches --prefer-source`). They create and remove their own fixtures.

```bash
T="-c vendor/portadesign/pimcore-security-patches/phpunit.xml.dist"; vendor/bin/phpunit $T
(cd vendor/pimcore/pimcore && git apply -R ../../portadesign/pimcore-security-patches/patches/pimcore-CVE-2026-27461-dependency-rlike.patch) && vendor/bin/phpunit $T --group CVE-2026-27461   # must fail
composer patches-repatch && vendor/bin/phpunit $T --group CVE-2026-27461   # must pass
```

Plugin unit tests: `vendor/bin/phpunit -c phpunit.unit.xml.dist`.
