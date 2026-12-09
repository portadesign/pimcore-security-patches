# pimcore-security-patches

Security patches for `pimcore/pimcore` 10.6.9 (Pimcore 10, PHP 8.1), its two-factor dependency `spomky-labs/otphp` 10.0.3 and `firebase/php-jwt` 6.11.1 (pulled in by `google/auth` and `google/apiclient`), applied by [cweagans/composer-patches](https://github.com/cweagans/composer-patches) 2.

## Install

Needs Composer 2 and PHP ≥ 8.1. Not on Packagist.

```bash
composer config repositories.pimcore-security-patches vcs https://github.com/portadesign/pimcore-security-patches
composer config allow-plugins.cweagans/composer-patches true
composer config allow-plugins.portadesign/pimcore-security-patches true
composer require portadesign/pimcore-security-patches:^10.6
bin/console cache:clear
```

Commit `composer.json`, `composer.lock` and `patches.lock.json`. Every `composer install`/`update` verifies the patches and re-applies them when needed. `pimcore/pimcore` must be 10.6.9 (`conflict` rejects older and 10.7+). `spomky-labs/otphp` must be 10.0.3, the last release the two-factor bundle of Pimcore 10.6.9 allows (`conflict` rejects every other version). `firebase/php-jwt`, where a project has it, must be 6.11.1, the last 6.x (`conflict` rejects every other version; a project without it is not affected). `conflict` also rejects `phpoffice/phpspreadsheet <1.30.7` and `twig/twig <3.27.0` (GitHub advisories up to 3.26.0); if `composer require` reports one, run `composer update phpoffice/phpspreadsheet twig/twig spomky-labs/otphp firebase/php-jwt` first.

- Set `general.domain` (System Settings) before use: lost-password and invitation links are built on it (or on the request host when `framework.trusted_hosts` is set); without either, the reset and invitation mails are not sent.
- Composer 2.10+ blocks `pimcore/pimcore`, `spomky-labs/otphp` and `firebase/php-jwt` because of open advisories: put the `config.policy` part of `audit-ignore.json` into `composer.json` before `composer require`.
- Updating from v10.6.0: `composer update portadesign/pimcore-security-patches spomky-labs/otphp`, commit `composer.lock` and `patches.lock.json`, copy `audit-ignore.json` again and drop hand-written ignores of the otphp advisories (PKSA-qv5y-crcz-9nxw, PKSA-kbc7-dq62-pt7d, PKSA-t85t-2sdq-9qvz).
- Updating from v10.6.1: `composer update portadesign/pimcore-security-patches firebase/php-jwt`, commit `composer.lock` and `patches.lock.json`, copy `audit-ignore.json` again and drop a hand-written ignore of the php-jwt advisory (PKSA-y2cr-5h3j-g3ys).
- `league/csv` 9.11.0 and later breaks pristine Pimcore 10.6.9 (compile error: `Pimcore\Helper\CsvFormulaFormatter::unEscapeField()` clashes with `EscapeFormula::unescapeField()`), unrelated to these patches. Keep it at `>=9.7 <9.11`: `composer require 'league/csv:>=9.7 <9.11' -W`.

### Project on `cweagans/composer-patches` 1.x

Pimcore 10 projects often still use 1.x. This package requires 2.x, so Composer cannot resolve it next to a `^1` constraint.

1. Remove the 1.x pin: `composer remove cweagans/composer-patches`.
2. Keep your `extra.patches`: the compact `"description": "url"` format works in 2.x unchanged.
3. Delete `extra.enable-patching` and `extra.composer-exit-on-patch-failure`; they are 1.x only. A 1.x `extra.patches-file` becomes `extra.composer-patches.patches-file` (default `patches.json`).
4. Run the `composer require` above; it installs 2.x. Then `composer patches-relock && composer patches-repatch` and commit the new `patches.lock.json`.

## Versions

One branch and one tag series per Pimcore line; the version is the line: `^10.6` never installs an 11.5 patch set.

| Pimcore | Branch | Tags | Require |
| --- | --- | --- | --- |
| 10.6.x | `10.6` | `v10.6.<n>` | `^10.6` |
| 11.5.x | `11.5` | `v11.5.<n>` | `^11.5` |

## Patches

| CVE | Package | What changes |
| --- | --- | --- |
| CVE-2026-23492 | pimcore | Admin search validates and quotes object brick names in the filter join |
| CVE-2023-47637 | pimcore | Multiselect grid filter quotes the value and escapes LIKE wildcards |
| CVE-2025-27617 | pimcore | Relation, image and hotspotimage grid filters quote value and column |
| CVE-2026-44741 | pimcore | Translation grid filters accept only known columns and quote them |
| CVE-2026-44739 | pimcore | Custom report keyword guard sees through whitespace and comments; column-config answers database errors with `Database error, see logs for details` (logged in full). Relies on the 55416 patch for `UNION`, system schemas and functions. Residual: with kernel debug on, the custom report data, chart, drill-down options and CSV export (`createCsvAction`) endpoints and the newsletter calculate and send-test endpoints with a report address source still return the database error text; `VERSION()`, `CURRENT_USER()`, `USER()`, `DATABASE()` stay allowed |
| CVE-2026-55416 | pimcore | Report fragments may not leave a quote open under the connection's `sql_mode`, contain `;`, `#`, `--`, `/* */` (version comments included) outside quotes under any of the three MySQL quoting rules, or contain outside string literals the words `UNION`, `INTO`, the schemas `information_schema`, `mysql`, `performance_schema`, `sys` or the error/time/lock/file/account functions (`EXTRACTVALUE`, `UPDATEXML`, `SLEEP`, `BENCHMARK`, `KDF`, `GET_LOCK`, `LOAD_FILE`, `ROLES_GRAPHML`, … and plugin UDFs such as `spider_direct_sql`, `keyring_key_fetch`, and functions that write server or session state such as `SETVAL`, `NEXTVAL`, `LAST_INSERT_ID`, `keyring_key_store`, `version_tokens_set`, `audit_log_filter_set_filter`, `set_firewall_mode`, `group_replication_set_as_primary`, `innodb_redo_log_archive_start`, `get_binlog_by_gtid`, `des_decrypt`, `jfile_make`, `sys_exec`; full list in the patch header) in any case, quoted or with non-ASCII look-alike letters, whatever follows them; system variables (`@@datadir`, `@@global.basedir`, any `@@`), the sequence syntax `NEXT VALUE FOR` / `PREVIOUS VALUE FOR` outside string literals, malformed literals (`1.e`, `.1e+`, `1.x`, `0x`, `0b`, a backslash other than `\N`, a word glued to a quoted string) and invalid UTF-8 are rejected; a fragment may not start with a write statement. Residual: user variables (`@x`) and `VERSION()`, `CURRENT_USER()`, `USER()`, `DATABASE()` stay allowed; the guard removes the functions whose purpose is to wait or to repeat work, but a report author can still write an expensive query (large self-joins, `REPEAT`, heavy regular expressions), which is not blockable by name; `FROM` any table and scalar subqueries stay, including tables of other databases the DB user can read (`otherdb.users`): give Pimcore a DB user whose grants cover only its own schema; user variable assignments (`@x := 1`) stay allowed; the function list is a deny list: it covers the built-in functions and the vendor-shipped plugin, component and UDF libraries named in it, a function the operator installs beyond those stays callable by a report author, identifiers starting with `jfile_` or `bfile_` (bare, quoted, look-alike; `bfile_` as the safe superset for the BSON family) and every string literal starting with one of them (after the leading spaces and control characters the server strips from a name, so `x AS ' jfile_a'` and `'\tjfile_a'` count) are refused; a string literal can be an alias anywhere, so a value such as `a = 'jfile_x'` or `a LIKE 'bfile_%'` is refused too (`identifier prefix JFILE_`), because a CONNECT JSON/BSON UDF reads the file named by an argument whose name starts with `jfile_`, and read-only getters such as `group_replication_get_write_concurrency`, `version_tokens_show` and `wsrep_last_seen_gtid` stay allowed. Filter/sort/drill-down fields with a backtick are rejected, export columns such as `SUM(t.amount)` work, offset and limit are cast to integers. Stored reports can break: see the upgrade notes below |
| PD-2026-003 | pimcore | Select-type grid filters quote the value and escape LIKE wildcards |
| PD-2026-006 | pimcore | Note list filter accepts only notes columns (400 otherwise) and quotes them; `QueryParams::getFilterCondition()` quotes the date-branch property |
| PD-2026-010 | pimcore | Generated class code escapes `*/` in class and custom layout descriptions and field titles; relation allowed classes must be identifiers |
| PD-2026-015 | pimcore | Translation domain must match `^[a-zA-Z0-9_]{1,51}$` before it names a table; the admin translation actions accept only existing domains (400), merge-item and cleanup need `translations`/`admin_translations`, merge-item checks data and editable languages |
| PD-2026-007 | pimcore | Grid classification store sort accepts only existing fields and quotes the join alias |
| CVE-2026-55634 | pimcore | DataObject field names must match an identifier allowlist; field-name DDL is quoted |
| CVE-2026-55072 | pimcore | Class id and name are validated with anchored patterns before DDL and before any generated PHP; `ClassDefinition::getById()`/`getByIdIgnoreCase()` return null for a stored id that fails the check; table names from the class id are quoted |
| CVE-2026-5394 | pimcore | Composite index keys (at most 62 characters) and columns (non-empty list) are validated and quoted |
| CVE-2026-55220 | pimcore | Serialized data is checked by walking its grammar before `unserialize()`: a class outside the sink's allowlist at any depth, `C:` and escaped `S:` tokens, negative or oversized lengths and counts, nesting deeper than 512 levels, trailing data and Carbon dump members that are not the shape Carbon 2 writes reject the whole value. Hotspotimage, ImageGallery, Block, Video, Site and TmpStore (`pimcore.tmp_store.unserialize_allowed_classes`) |
| CVE-2026-45162 | pimcore | Remaining unserialize() paths go through the same walker; ecommerce pricing rules, carts and mockups accept project subclasses of the bundle base types only; element session data in tmp_store is HMAC-signed; the WebDAV delete-log allowlist is part of the CVE-2026-45260 patch. Not restricted (need any model class or re-read their own output): versions, recycle bin, hardlink and `Tool\Cast` copies, the deep layout clone, `EncryptedField` |
| CVE-2026-23493 | pimcore | HTTP error log stores no cookies or server variables; run `UPDATE http_error_log SET cookies = 'a:0:{}', serverVars = 'a:0:{}';` once for old rows |
| CVE-2026-11407 | pimcore | Twig sandbox policy: blocked classes (user, token, session, request bags, CSRF and CSP handler, DAO, listings, DBAL, PDO, container, kernel, process, Twig, class/brick/field-collection/custom-layout definitions), blocked `pimcore_*` functions that read files, dump or instantiate classes, render templates, run editables or change render state (incl. `pimcore_minimize_scripts`, navigation, editables), no static, magic or `__call`-forwarded methods on models, hard-blocked mutators (`save*`, `delete*`, `set*`, ...), secret getters, request input readers (body, query, URI, credentials, client IP, session, accept headers), workflow transitions, translator, message catalogue, device detector and app state changes; the admin `csrfToken` Twig global is nulled in every sandboxed render. Needs Twig >= 3.27.0. `objectTypes` arguments restricted to object/variant/folder; array thumbnail configs rejected in a sandbox; asset methods that read a server path given as argument (`handleEmbeddedMetaData`, `getXMPData`, `getEXIFData`, `getIPTCData`, `Image::getDimensions()`, `Video::getDurationFromBackend()`) throw in a sandbox when a path is passed, without one they read the asset's own file as before. Config: `pimcore.templating_engine.twig.sandbox_security_policy.{blocked_classes,allowed_classes,blocked_functions,hard_blocked_methods}` |
| PD-2026-002 (no CVE, hardening) | pimcore | Resent logged mails, the application log summary mail and workflow notification template mails are sent without template rendering; the mail log stores the subject that was sent. The log summary mail and workflow notification mails keep a plain-text part |
| PD-2026-005 (no CVE, hardening) | pimcore | Default mail sender `no-reply@<host>`, links/files in mail bodies and the workflow notification deeplink use `general.domain` before the request host |
| CVE-2026-45260 | pimcore | WebDAV MOVE follows the admin UI rules: `rename` for a rename, `settings` on the asset and `create` on the new parent for a move, no `publish`; overwriting a file needs `delete` on the source and `delete` + `publish` on the destination; locked assets (own or inherited lock) are not renamed, moved, overwritten or deleted (403); a source the user cannot list is 404, a destination the user cannot list or a file/folder replacement is 409; checked in a `beforeMove` plugin before the destination is deleted, `Tree::move()` reuses that decision; a taken cross-folder target or an existing destination of another name is 409; delete-log entries record the deleting user and only that user's MOVE of a file restores a logged file, never a folder (needs `delete` on the source and `create` on the folder); a failed save returns 500; the delete-log allowlist of CVE-2026-45162 (`Tree::move()`, including `class_overrides` targets) is in the same patch |
| CVE-2026-45703 | pimcore | Word/XLIFF export return 403 for elements the user may not `view` and skip data objects whose source language is outside `lView`; the export job list omits non-viewable elements; Word export files are per user (`<userId>_<id>.html`, id `^[a-z0-9]+$` without trailing newline); the job list and the Word routes need `translations`; the job list answers 400 for a `type` other than `xliff`/`word` and for non-scalar parameters |
| CVE-2026-45704 | pimcore | Custom report detail, data, chart, drill-down, CSV and newsletter report picker endpoints enforce the listing sharing rule; `reports_config` users and admins keep access; CSV exports are bound to the creating user |
| CVE-2026-23494 | pimcore | Static routes list needs `routes` |
| CVE-2026-23495 | pimcore | Predefined properties list needs `predefined_properties` |
| CVE-2024-24822 | pimcore | Tag add/delete/update need `tags_configuration`, element tags and assignment need `tags_assignment`, the tag tree needs one of `tags_configuration`, `tags_assignment`, `tags_search` |
| CVE-2024-41109 | pimcore | `/admin/index/statistics` needs `system_settings` |
| PD-2026-004 | pimcore | Export download 404s (word, XLIFF, report CSV) no longer contain filesystem paths; XLIFF export and download ids must match `^[a-z0-9]+$` and are bound to the user; the XLIFF download needs `translations` (hardening, no public advisory) |
| PD-2026-013 | pimcore | 10.6.9 checks no permission on Word/XLIFF export and import: all of them need `translations`; an XLIFF import step needs `publish` (`save` when unpublished), `properties`/`settings`/`rename` for those attributes and `lEdit` for the target language of a data object (403); upload ids are per user, a foreign import id is 404 (hardening, no public advisory) |
| PD-2026-014 | pimcore | WebDAV folder delete (also MOVE/COPY with `Overwrite: T` onto a folder) is 403 when any descendant lacks `delete` or is locked, walked by `parentId`; children without `list` are not found; PUT/MKCOL on a path taken by an asset the user cannot list is 409 (instead of a 500); locked folders are not renamed. Residual: assets created between the check and the delete; 409 reveals a hidden taken path; PROPFIND shows size and date of listable assets; LOCK checks no write permission (hardening, no public advisory) |
| CVE-2024-23648, CVE-2024-25625 | pimcore | Reset and invitation links use general.domain (or the request host under framework.trusted_hosts); no link without either |
| CVE-2025-24980 | pimcore | Lost-password answer identical for every username |
| CVE-2023-5844 | pimcore | Own password cannot be changed to the current one |
| CVE-2025-30166 | pimcore | HTML of the admin test mail is sanitized |
| CVE-2023-46722, CVE-2023-5873 | pimcore | PDF preview served inline with nosniff and script-src 'none' (needs the image editor CSP patch for `_pimcore_own_csp`) |
| CVE-2023-42817 | pimcore | Admin sprintf() substitutes in one pass (run assets:install) |
| CVE-2026-115898 | pimcore | Lost-password and invitation mails are sent without template rendering; the workflow notification deeplink percent-encodes characters outside `A-Za-z0-9/._~%-` of the router base URL (`X-Forwarded-Prefix`) |
| CVE-2026-115891 | pimcore | Notification grid filter accepts only the `title` and `date` properties (`ValidationException` otherwise) |
| CVE-2026-115890 | pimcore | Field collection field name in the data object listing JOIN is quoted as a string literal; object brick and field collection keys are validated before a definition file is included (admin grid `../` keys included PHP files); listing join tables are quoted |
| CVE-2026-5362 | pimcore | Embed editable outputs a single http(s) URL without whitespace (Unicode separators included), control or format characters, angle brackets, quotes, backticks, backslashes or invalid UTF-8, otherwise nothing; internationalised hosts and non-ASCII paths are accepted; URLs no embed provider recognises are HTML-escaped. Several URLs in one field no longer render (advisory lists 12.3.3; 10.6.9 is exploitable as well) |
| CVE-2026-115894 | pimcore | Model getters in sandboxed Twig (`user.getPassword()`, `pimcore_user(1).getPassword()`, `asset.getData()`) are blocked by the CVE-2026-11407 sandbox patch |
| PD-2026-008 (no CVE, hardening) | pimcore | Mail documents: template syntax outside the document's own editables is encoded as `&#123;` before the second render, so mail parameters (newsletter subscriber data, workflow deeplink) are not evaluated as Twig; the plain-text part is converted from the rendered HTML without another pass. Placeholders inside embedded snippets or renderlets are no longer evaluated |
| PD-2026-011 (no CVE, hardening) | pimcore | Image thumbnail `getHtml()`/`getImageTag()` reject options ending in `callback` (`imgCallback`, `pictureCallback`, `sourceCallback`, any case) and `getHtml()` options that are not an array while the Twig sandbox is active, so mail documents, Text layouts and print templates cannot run PHP functions through `pimcore_image_thumbnail_html`; thumbnails without callbacks render unchanged, callbacks passed from PHP outside the sandbox still run |
| GHSA-hq76-662x-7mw4 | pimcore | `conflict` `phpoffice/phpspreadsheet <1.30.7`: advisory fix is 1.29.1 (CVE-2024-45048), the floor is the first 1.x release without a published 1.x advisory and so also covers the 28 advisories fixed after 1.29.1 and the two fixed in 1.29.1 itself (CVE-2024-45293, CVE-2024-45046); run `composer update phpoffice/phpspreadsheet` once |
| GHSA-2jx3-65f3-xr8r | otphp | `OTP::setParameter()` no longer writes object properties by name: `label` and `issuer` are routed explicitly, `parameters` and `issuer_included_as_parameter` are rejected; `Factory::loadFromProvisioningUri()` accepts only string query values, no `label` key and no numeric key, so a URI loads or fails with `InvalidArgumentException` |
| GHSA-g7m4-839x-ch6v | otphp | `digits` must be an integer between 1 and 10 (URI, `TOTP::create()`, `HOTP::create()`, `setParameter()`) |
| GHSA-526c-px8p-72x8 | otphp | `HOTP::verify()` bounds its window at `PHP_INT_MAX - 1` without integer overflow and returns `false` for an exhausted counter; a window of `PHP_INT_MIN` is rejected |
| PD-2026-009 (no CVE, hardening) | otphp | OTP generation rejects a negative input instead of exhausting memory (TOTP timestamp before an `epoch` from a URI, negative HOTP counter); `TOTP::verify()` returns `false` for a timestamp before the epoch and with a window skips slots before the epoch or beyond the integer range (huge `period` from a URI); `algorithm` must be an HMAC digest (`crc32` and similar are rejected on load) |
| CVE-2025-45769 | php-jwt | `JWT::sign()`, `JWT::encode()` and `JWT::decode()` throw `DomainException` for an HMAC key shorter than the hash output (32, 48, 64 bytes for HS256, HS384, HS512), an RSA key below 2048 bits and an EC key below 256 bits (ES256, ES256K) or 384 bits (ES384) |
| GHSA-jmh9-6rjq-gjh9 | pimcore | image editor: `jQuery.htmlPrefilter` becomes an identity function (bundle patch), and the editor response carries a Content-Security-Policy (no `unsafe-inline`/`unsafe-eval` for scripts, nonce for the inline config script, hashes for the fixed dialog handlers) so handlers created by HTML parsing are inert (CVE-2020-11022, CVE-2020-11023); run `bin/console assets:install` and `bin/console cache:clear` |

Browser behaviour of the PDF preview headers (CSP and nosniff in the native PDF viewers) is pending a manual check; the tests assert the response headers only.

The pimcore patches are verified on 10.6.9, the otphp patches on 10.0.3, the php-jwt patch on 6.11.1. Each patch file starts with a header: `CVE:` and `Advisory:` for a published advisory with a CVE, `Advisory:` alone for the otphp advisories (no CVE assigned) or `ID:` for Portadesign hardening without a public advisory, then `Package:`, `Requires:` where another patch must be applied first, `Verified:` and `Summary:`.

The otphp advisories have no CVE; Pimcore's two-factor login (`TOTP::create()`, `setLabel()`, `setIssuer()`, `verify()` with a window) behaves as before. Code that loads provisioning URIs now gets `InvalidArgumentException` for `digits` above 10, a `label` query key, a numeric query key, array values and the two reserved parameter names; `TOTP::verify()` returns `false` for a timestamp before the `epoch`.

CVE-2025-45769 is disputed (key lengths are the application's choice); the patch enforces the RFC 7518 minimums anyway. `google/auth` and `google/apiclient` behave as before with Google's 2048-bit keys: service account assertions, self-signed tokens and ID token verification. Code that signs or verifies with a shorter key now gets `DomainException` from `firebase/php-jwt` (`Google\AccessToken\Verify::verifyIdToken()` returns `false`): an HS256 secret below 32 bytes, an RSA key below 2048 bits. Replace the key; there is no switch.

Upgrade notes for the definition, listing and filter patches: a composite index key longer than 62 characters, an empty column list (CVE-2026-5394) and an unknown notification filter property (CVE-2026-115891) throw `Pimcore\Model\Element\ValidationException` (422 for XHR admin requests) instead of `InvalidArgumentException`; the note list filter answers 400 for an unknown property instead of ignoring it (PD-2026-006); `Listing\Concrete::addObjectbrick()`/`addFieldCollection()` throw `InvalidArgumentException` for a key that names no definition, so a saved grid configuration naming a removed object brick fails instead of showing an empty column (CVE-2026-115890); translation domains with characters outside `[a-zA-Z0-9_]` are refused, and the admin no longer creates a translation table for an unknown domain (PD-2026-015).

Upgrade notes for the WebDAV and translation export patches (CVE-2026-45260, PD-2026-014, CVE-2026-45703, PD-2026-013): a WebDAV move to another folder needs `settings` on the asset (as in the asset tree) and no longer `publish`; overwriting a file needs `publish` and `delete` on the destination; locked assets refuse rename, move, overwrite and delete, and a folder delete is refused when any descendant cannot be deleted; a save flow that deletes and re-creates a file (delete log) keeps the asset id only when the same user deletes and moves, otherwise a new asset replaces it; PUT/MKCOL on a path taken by an asset the user cannot list answers 409 (PUT on a listable file still overwrites it with `publish`, MKCOL on a listable folder stays Sabre's 405). Word and XLIFF export and import need the `translations` permission; export and upload ids are bound to the user, so an export id cannot be downloaded by another account. The rename/overwrite outcome when the delete-log entry is lost after Sabre deleted the destination (source renamed onto the destination path, destination id not kept) needs `delete` on both and `publish` on the destination, so it grants nothing beyond DELETE plus rename.

Upgrade notes for the deserialization patches (CVE-2026-55220, CVE-2026-45162, CVE-2026-23493): a stored value that names a class outside the allowlist of its sink, or that the walker cannot read safely, now loads empty instead of partly; before, `unserialize()` left a `__PHP_Incomplete_Class` in place of each foreign object and kept the rest. Sinks and what they allow: object fields Block (`Carbon\Carbon`, `Carbon\CarbonImmutable`, `MarkerHotspotItem`), Hotspotimage and the Image editable (`MarkerHotspotItem`), Link (`DataObject\Data\Link`), Geopolygon/Geopolyline (`GeoCoordinates`), encrypted Geo and RgbaColor values (their data classes), ImageGallery, Video, Table and the classification store Table marshaller (no classes); date properties (`Carbon`, `CarbonImmutable`, `DateTime`, `DateTimeImmutable`); asset custom settings (`stdClass`); document editables, page meta data, sites, targeting rules and target groups, dashboards, object grid configurations, print options, the HTTP error log detail and ecommerce pricing rule labels and index queue rows (no classes); the WebDAV delete log (asset classes, their `pimcore.models.class_overrides` replacements, `Property`, `Dependency`, the date classes, `stdClass`); TmpStore (thumbnail and video job classes). Only TmpStore is configurable: add project classes under `pimcore.tmp_store.unserialize_allowed_classes` (a leading backslash is ignored). Pricing rule conditions and actions, session carts with their items and checkout data, and cached product mockups still load project subclasses of `ConditionInterface`, `ActionInterface`, `CartInterface`, `CartItemInterface`, `AbstractCartCheckoutData` and `DefaultMockup`; any other class rejects the whole value (the rule keeps its previous condition, the cart is skipped, the mockup is rebuilt). Values written by Pimcore 10.6.9 itself load unchanged, including Carbon 2 dates written with ext-msgpack. A rejection is logged as a warning (`Rejected serialized data ...`).

Upgrade notes for the custom report patches (CVE-2026-55416, CVE-2026-44739): the fragments of every stored SQL report are checked on each request, so a report that used one of the refused constructs fails after the update with `Unsafe "<sql|from|where|groupby>" SQL fragment: <reason>` (column configuration, grid, chart, CSV export, newsletter address source). Rewrite it:

- Write a quote inside a string literal as `''`, never `\'`: the check reads every fragment with and without backslash escapes, and a backslash-escaped quote shifts what counts as a literal. `label = 'Don\'t' OR label LIKE '%union%'` fails with `Unsafe "where" SQL fragment: construct UNION`; `label = 'Don''t' OR label LIKE '%union%'` works.
- No system variables: `@@version`, `@@datadir`, `@@session.sql_mode` (any `@@`) fail with `system variable`; user variables (`@x`) stay allowed.
- No sequence or state-changing functions: `NEXT VALUE FOR s`, `PREVIOUS VALUE FOR s`, `SETVAL()`, `NEXTVAL()`, `LASTVAL()`, `LAST_INSERT_ID()` and the plugin functions listed in the patch header fail with `construct <NAME>`.
- Tables of other databases stay readable when the DB user is allowed to read them; the guard does not block a schema-qualified name other than the system schemas. Limit the Pimcore DB user's grants to the Pimcore schema.
- No `INTO` at all (`INTO OUTFILE`, `INTO DUMPFILE`, `INTO @var`) and no `UNION`/`UNION ALL` outside string literals: `construct INTO`, `construct UNION`. Put alternatives into a derived table or a second report.
- Columns or aliases named like a denied word fail too: `sleep`, `sys`, `mysql`, `union`, `into` unquoted, the schema and function names also in backticks, and names that start with digits and end in one (`1union`). Rename the alias (`sleep_hours`, `mysql_id`, `union_rate` are allowed). A column or alias with the exact name of a denied function (`t.json_file`, `` `json_file` ``, `id AS setval`, `lastval`) is refused too: alias it to another name, or rename it in a view the report selects from. A column, alias or string literal starting with `jfile_` or `bfile_` is refused the same way (`identifier prefix JFILE_`); write such a value as `CONCAT('jf', 'ile_x')`.
- Find candidates before updating. Custom reports on Pimcore 10.6 live, depending on `pimcore.storage.custom_reports` and `PIMCORE_WRITE_TARGET_CUSTOM_REPORTS`, in `var/config/custom_reports/*.yaml` (default), in the `settings_store` table (scope `pimcore_custom_reports`), in `pimcore.custom_report.definitions` of the project's `config/` files, or in the legacy `var/config/custom-reports.php`. Files: `grep -rilE "@@|\\\\'|\b(union|into|information_schema|mysql|performance_schema|sys|sleep|benchmark|kdf|load_file|extractvalue|updatexml|get_lock|roles_graphml|setval|nextval|lastval|last_insert_id|json_file|jbin_file|bson_file|bbin_file|des_encrypt|des_decrypt)\b|\b(jfile|bfile)_|\b(next|previous)[[:space:]]+value[[:space:]]+for\b" var/config/custom_reports config var/config/custom-reports.php`. Database (MariaDB and MySQL 8): `SELECT id FROM settings_store WHERE scope = 'pimcore_custom_reports' AND data REGEXP '@@|\\b(union|into|information_schema|mysql|performance_schema|sys|sleep|benchmark|kdf|load_file|extractvalue|updatexml|get_lock|roles_graphml|setval|nextval|lastval|last_insert_id|json_file|jbin_file|bson_file|bbin_file|des_encrypt|des_decrypt)\\b|\\b(jfile|bfile)_|\\b(next|previous)[[:space:]]+value[[:space:]]+for\\b|\\\\'''`. A match in a string literal or a column name such as `mysql_id` is harmless; the authoritative check is opening each report in the admin after the update.

### Not affected on 10.6.9

The vulnerable code is absent; the VEX lists these as `not_affected`.

- CVE-2026-27461: the dependency listing has no filter input and no `RLIKE`.
- CVE-2024-23646: both asset zip actions quote every `selectedId`.
- CVE-2023-49075: `PimcoreUserTwoFactorCondition` does not exist; two-factor runs through `TwoFactorListener` and `scheb/2fa-bundle`.
- CVE-2023-37280: the `/admin/login/2fa-setup` route does not exist.
- CVE-2026-58401: `Authentication::safelyUnserialize()` does not exist; `lib/Tool/Authentication.php` reads the session's `user` attribute, accepts only `Pimcore\Model\User` and deserialises no token.
- CVE-2023-47636: the advisory's `fopen()` of `var/tmp/export-<id>.csv` has no counterpart (grid exports use the storage API); the related hardening of error messages carrying paths is PD-2026-004.

CVE-2023-1247 is withdrawn by GitHub and not listed.

## Scanners

- Composer: copy `audit-ignore.json` into `composer.json` `config` (`audit.ignore`, and `policy.advisories.ignore-id` on 2.10+).
- Trivy: `vex.openvex.json` (OpenVEX, matches the `composer.lock` PURL with and without the `v` prefix) hides every CVE in the table above.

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

- `./verify.sh [pimcore-tag] [otphp-tag] [php-jwt-tag]` (defaults `v10.6.9`, `v10.0.3`, `v6.11.1`): every patch applies in composer order to the pristine release tarball of its package (needs `gh`); CI runs it on push and weekly.
- New patch: failing test in `tests/` (`tests/ThirdParty/` for a package other than Pimcore), patch with header, entry in `extra.patches` under its package, table row, `./verify.sh`.
- Status in `advisories.json`; `php bin/build-vex.php` regenerates `vex.openvex.json` and `audit-ignore.json`.
- Release: `./release.sh <line>.<n> [--dry-run]` on the line branch (`10.6.0` on `10.6`). Needs a clean tree, runs the unit tests and `verify.sh` for every tag in `.github/workflows/verify.yml`, pins patch URLs to the tag, syncs `sha256`, rebuilds the VEX, commits, tags and pushes branch and tag over SSH; fast-forwards `main` when this is the newest line.

## Tests

Exploit tests need a host project with a database (dist install omits `tests/`: clone the repo or `composer reinstall portadesign/pimcore-security-patches --prefer-source`). They create and remove their own fixtures.

```bash
T="-c vendor/portadesign/pimcore-security-patches/phpunit.xml.dist"; vendor/bin/phpunit $T
```

The third-party tests (`tests/ThirdParty`) need no database, only the patched packages and PHPUnit 10.5 in the directory they run from: `spomky-labs/otphp` 10.0.3, and `firebase/php-jwt` 6.11.1 with `google/auth`, `google/apiclient` and `phpseclib/phpseclib` for the php-jwt tests, which skip when their package is missing. The run above includes them.

```bash
vendor/bin/phpunit -c vendor/portadesign/pimcore-security-patches/phpunit.thirdparty.xml.dist
```

Plugin unit tests: `vendor/bin/phpunit -c phpunit.unit.xml.dist`.
