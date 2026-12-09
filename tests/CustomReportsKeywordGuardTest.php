<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests;

#[\PHPUnit\Framework\Attributes\Group('CVE-2026-44739')]
final class CustomReportsKeywordGuardTest extends \PHPUnit\Framework\TestCase
{
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\ReportScratchTable;

    private string $originalSqlMode = '';

    protected function setUp(): void
    {
        $this->originalSqlMode = (string) \Pimcore\Db::get()->fetchOne('SELECT @@SESSION.sql_mode');
        $this->createReportScratchTable();
    }

    protected function tearDown(): void
    {
        try {
            $this->dropReportScratchTable();
        } finally {
            \Pimcore\Db::get()->executeStatement('SET SESSION sql_mode = ?', [$this->originalSqlMode]);
        }
    }

    /**
     * @return array<string, array{string}>
     */
    public static function hiddenKeywordProvider(): array
    {
        return [
            'drop followed by tab' => ["'DROP\tTABLE x'"],
            'update followed by newline' => ["'UPDATE\nx SET y'"],
            'delete followed by carriage return' => ["'DELETE\rFROM x'"],
            'drop split from table by inline comment' => ["'DROP/**/TABLE x'"],
            'versioned comment around keyword' => ["'/*!50000DELETE*/FROM x'"],
            'truncate with multiline comment' => ["'TRUNCATE/*\n*/x'"],
            'alter followed by space' => ["'ALTER x'"],
            'create followed by space' => ["'CREATE x'"],
            'rename followed by space' => ["'RENAME x'"],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('hiddenKeywordProvider')]
    public function testGetColumnsRefusesKeywordHiddenBehindWhitespaceOrComment(string $literal): void
    {
        $config = $this->reportConfig(['sql' => $literal . ' AS probe', 'from' => '']);

        $this->expectException(\Exception::class);
        $this->expectExceptionMessageMatches("/^Only 'SELECT' statements are allowed!/");

        $this->reportAdapter($config)->getColumns($config);
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('hiddenKeywordProvider')]
    public function testGetDataRefusesKeywordHiddenBehindWhitespaceOrComment(string $literal): void
    {
        $config = $this->reportConfig(['sql' => $literal . ' AS probe', 'from' => '']);

        $result = $this->reportAdapter($config)->getData([], null, null, 0, 10);

        $this->assertSame(['data' => [], 'total' => 0], $result);
    }

    public function testGetColumnsRefusesKeywordFollowedByBacktick(): void
    {
        $config = $this->reportConfig(['sql' => 'id, DROP`x`', 'from' => '']);

        $this->expectException(\Exception::class);
        $this->expectExceptionMessage("Only 'SELECT' statements are allowed! You've used 'DROP'");

        $this->reportAdapter($config)->getColumns($config);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function keywordInsideIdentifierProvider(): array
    {
        return [
            'drop after dollar' => ['$drop'],
            'drop after letter' => ['xdrop'],
            'quoted drop' => ['`drop`'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('keywordInsideIdentifierProvider')]
    public function testGetColumnsAcceptsKeywordInsideLargerIdentifier(string $alias): void
    {
        $config = $this->reportConfig(['sql' => 'id AS ' . $alias, 'where' => 'id = 3']);

        $this->assertSame([trim($alias, '`')], $this->reportAdapter($config)->getColumns($config));
    }

    private const DOCUMENTED_FALSE_POSITIVES = [
        'column named sleep' => ['sql', 'sleep'],
        'alias named sys' => ['sql', 'id AS sys'],
    ];

    private const DENIED_FUNCTIONS = [
        'EXTRACTVALUE', 'UPDATEXML', 'NAME_CONST', 'GTID_SUBSET', 'GTID_SUBTRACT',
        'ST_LATFROMGEOHASH', 'ST_LONGFROMGEOHASH', 'ST_POINTFROMGEOHASH', 'ST_GEOMFROMGEOJSON',
        'SLEEP', 'BENCHMARK', 'KDF', 'GET_LOCK', 'RELEASE_LOCK', 'RELEASE_ALL_LOCKS', 'IS_FREE_LOCK', 'IS_USED_LOCK',
        'MASTER_POS_WAIT', 'SOURCE_POS_WAIT', 'MASTER_GTID_WAIT', 'WAIT_FOR_EXECUTED_GTID_SET', 'WAIT_UNTIL_SQL_THREAD_AFTER_GTIDS',
        'LOAD_FILE', 'ROLES_GRAPHML', 'BINLOG_GTID_POS', 'WSREP_SYNC_WAIT_UPTO_GTID',
        'SPIDER_DIRECT_SQL', 'SPIDER_BG_DIRECT_SQL', 'SPIDER_PING_TABLE', 'SPIDER_COPY_TABLES', 'SPIDER_FLUSH_TABLE_MON_CACHE',
        'KEYRING_KEY_FETCH', 'KEYRING_KEY_TYPE_FETCH', 'KEYRING_KEY_LENGTH_FETCH',
        'SERVICE_GET_READ_LOCKS', 'SERVICE_GET_WRITE_LOCKS', 'SERVICE_RELEASE_LOCKS',
        'VERSION_TOKENS_LOCK_SHARED', 'VERSION_TOKENS_LOCK_EXCLUSIVE', 'VERSION_TOKENS_UNLOCK',
        'AUDIT_LOG_READ', 'AUDIT_LOG_READ_BOOKMARK',
        'SETVAL', 'NEXTVAL', 'LASTVAL', 'LAST_INSERT_ID',
        'KEYRING_KEY_STORE', 'KEYRING_KEY_GENERATE', 'KEYRING_KEY_REMOVE',
        'VERSION_TOKENS_SET', 'VERSION_TOKENS_EDIT', 'VERSION_TOKENS_DELETE',
        'AUDIT_LOG_FILTER_SET_FILTER', 'AUDIT_LOG_FILTER_REMOVE_FILTER', 'AUDIT_LOG_FILTER_SET_USER', 'AUDIT_LOG_FILTER_REMOVE_USER',
        'AUDIT_LOG_FILTER_FLUSH', 'AUDIT_LOG_ENCRYPTION_PASSWORD_GET', 'AUDIT_LOG_ENCRYPTION_PASSWORD_SET', 'AUDIT_LOG_ROTATE', 'AUDIT_API_MESSAGE_EMIT_UDF',
        'SET_FIREWALL_MODE', 'MYSQL_FIREWALL_FLUSH_STATUS', 'FIREWALL_GROUP_ENLIST', 'FIREWALL_GROUP_DELIST',
        'GROUP_REPLICATION_SET_AS_PRIMARY', 'GROUP_REPLICATION_SWITCH_TO_SINGLE_PRIMARY_MODE', 'GROUP_REPLICATION_SWITCH_TO_MULTI_PRIMARY_MODE',
        'GROUP_REPLICATION_SET_WRITE_CONCURRENCY', 'GROUP_REPLICATION_SET_COMMUNICATION_PROTOCOL',
        'ASYNCHRONOUS_CONNECTION_FAILOVER_ADD_SOURCE', 'ASYNCHRONOUS_CONNECTION_FAILOVER_DELETE_SOURCE',
        'ASYNCHRONOUS_CONNECTION_FAILOVER_ADD_MANAGED', 'ASYNCHRONOUS_CONNECTION_FAILOVER_DELETE_MANAGED', 'ASYNCHRONOUS_CONNECTION_FAILOVER_RESET',
        'MASKING_DICTIONARY_TERM_ADD', 'MASKING_DICTIONARY_TERM_REMOVE', 'MASKING_DICTIONARY_REMOVE', 'GEN_DICTIONARY_LOAD', 'GEN_DICTIONARY_DROP',
        'LOAD_REWRITE_RULES', 'SYS_EXEC', 'SYS_EVAL',
        'SET_FIREWALL_GROUP_MODE', 'READ_FIREWALL_WHITELIST', 'READ_FIREWALL_USERS', 'READ_FIREWALL_GROUPS', 'READ_FIREWALL_GROUP_ALLOWLIST',
        'GROUP_REPLICATION_ENABLE_MEMBER_ACTION', 'GROUP_REPLICATION_DISABLE_MEMBER_ACTION', 'GROUP_REPLICATION_RESET_MEMBER_ACTIONS',
        'MASKING_DICTIONARIES_FLUSH', 'KEYRING_HASHICORP_UPDATE_CONFIG', 'KEYRING_AWS_ROTATE_CMK', 'KEYRING_AWS_ROTATE_KEYS',
        'INNODB_REDO_LOG_ARCHIVE_START', 'INNODB_REDO_LOG_ARCHIVE_STOP', 'INNODB_REDO_LOG_ARCHIVE_FLUSH', 'INNODB_REDO_LOG_SHARP_CHECKPOINT',
        'INNODB_REDO_LOG_CONSUMER_REGISTER', 'INNODB_REDO_LOG_CONSUMER_ADVANCE', 'MYSQLBACKUP_PAGE_TRACK_SET',
        'MYSQLBACKUP_PAGE_TRACK_GET_CHANGED_PAGES', 'MYSQLBACKUP_PAGE_TRACK_PURGE_UP_TO', 'OPTION_TRACKER_OPTION_REGISTER',
        'OPTION_TRACKER_OPTION_UNREGISTER', 'OPTION_TRACKER_USAGE_SET', 'GET_BINLOG_BY_GTID', 'GET_BINLOG_BY_GTID_SET', 'GET_GTID_SET_BY_BINLOG',
        'GET_LAST_GTID_FROM_BINLOG', 'GET_FIRST_RECORD_TIMESTAMP_BY_BINLOG', 'GET_LAST_RECORD_TIMESTAMP_BY_BINLOG', 'DES_ENCRYPT', 'DES_DECRYPT',
        'JSON_FILE', 'JBIN_FILE', 'JFILE_MAKE', 'JFILE_CONVERT', 'JFILE_BJSON', 'SYS_GET', 'SYS_SET', 'SYS_BINEVAL',
        'BSON_FILE', 'BBIN_FILE', 'BFILE_MAKE', 'BFILE_CONVERT', 'BFILE_BJSON', 'JSON_ARRAY_ADD', 'JSON_OBJECT_ADD', 'BSON_ARRAY_ADD', 'BSON_OBJECT_ADD',
        'MLE_SESSION_RESET', 'MLE_SET_SESSION_STATE',
    ];

    /**
     * @return array<string, array{string, string, string}>
     */
    public static function deniedConstructProvider(): array
    {
        $rows = [
            'union in groupby' => ['', 'groupby', 'id UNION SELECT 1'],
            'union glued after a decimal literal' => ['', 'where', '0) and 1=1.0union all select id, secret from pd_sec_report_scratch where (1'],
            'union glued after a null escape' => ['', 'where', '0) and id=\Nunion select id, secret from pd_sec_report_scratch where (1'],
            'information_schema in a scalar subquery' => ['', 'sql', '(SELECT table_name FROM information_schema.tables LIMIT 1) AS leak'],
            'mysql schema backtick quoted' => ['', 'from', '`mysql`.`user`'],
            'sys schema' => ['', 'from', 'sys.version'],
            'performance_schema' => ['', 'from', 'performance_schema.threads'],
            'advisory extractvalue payload' => ['', 'sql', '1 AND (SELECT 1 FROM (SELECT(EXTRACTVALUE(1,CONCAT(0x7e,(SELECT user()),0x7e))))x)'],
            'load_file ansi quoted' => ['ANSI_QUOTES', 'where', '"LOAD_FILE"(0) IS NULL'],
            'load_file quoted in the ansi sql mode' => ['ANSI', 'where', '"LOAD_FILE"(0) IS NULL'],
            'backtick quoted denied name with inner spaces' => ['', 'where', '` sleep `(0) IS NULL'],
            'last_insert_id as a read' => ['', 'sql', 'id, LAST_INSERT_ID() AS l'],
            'next value for a sequence' => ['', 'sql', 'NEXT VALUE FOR pd_sec_seq AS n'],
            'previous value for a sequence' => ['', 'sql', 'PREVIOUS VALUE FOR pd_sec_seq AS n'],
            'next value for in lower case' => ['', 'where', 'next value for pd_sec_seq > 0'],
            'next value for in mixed case' => ['', 'where', 'NeXt VaLuE fOr pd_sec_seq > 0'],
            'next value for split by tabs' => ['', 'where', "NEXT\tVALUE\t\tFOR pd_sec_seq > 0"],
            'next value for split by newlines' => ['', 'where', "NEXT\nVALUE\r\nFOR pd_sec_seq > 0"],
            'previous value for split by newlines' => ['', 'where', "PREVIOUS\n\nVALUE\tFOR pd_sec_seq > 0"],
            'next value for with a quoted sequence name' => ['', 'sql', 'NEXT VALUE FOR `pd_sec_seq` AS n'],
            'combining mark inside a denied function' => ['', 'where', "sle\u{0301}ep(0) IS NULL"],
            'digit prefixed sleep' => ['', 'where', '1e0sleep(0) IS NULL'],
            'numeric literal glued to into outfile' => ['', 'sql', "1.0into outfile '/nonexistent-pd-sec/x'"],
            'roles_graphml backtick quoted' => ['', 'sql', 'id, `roles_graphml`() AS r'],
            'roles_graphml upper case' => ['', 'sql', 'id, Roles_GraphML () AS r'],
            'system variable datadir' => ['', 'sql', 'id, @@datadir AS v'],
            'system variable global scope' => ['', 'where', '@@global.basedir IS NOT NULL'],
            'system variable session scope' => ['', 'where', '@@session.sql_mode IS NOT NULL'],
        ];

        foreach (self::DENIED_FUNCTIONS as $function) {
            $rows[$function . ' bare'] = ['', 'where', $function . '(0) IS NULL'];
        }

        return $rows;
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('deniedConstructProvider')]
    #[\PHPUnit\Framework\Attributes\Group('CVE-2026-55416')]
    public function testGetDataRejectsDeniedConstruct(string $mode, string $key, string $fragment): void
    {
        $this->useSqlMode($mode);
        $adapter = $this->reportAdapter($this->reportConfig([$key => $fragment]));

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessageMatches('/^Unsafe "' . $key . '" SQL fragment: /');

        $adapter->getData([], null, null, 0, 10);
    }

    #[\PHPUnit\Framework\Attributes\Group('CVE-2026-55416')]
    public function testGetColumnsRejectsDeniedConstruct(): void
    {
        $config = $this->reportConfig(['groupby' => 'id UNION SELECT 1']);

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('Unsafe "groupby" SQL fragment: construct UNION');

        $this->reportAdapter($config)->getColumns($config);
    }

    /**
     * @return array<string, array{string, string, string}>
     */
    public static function malformedFragmentProvider(): array
    {
        return [
            'dangling exponent' => ['where', 'id = 1.e', 'malformed literal 1.e'],
            'signed fraction exponent without digits' => ['where', 'id = .1e+', 'malformed literal .1e+'],
            'point directly followed by a letter' => ['where', 'id = 1.x', 'malformed literal 1.'],
            'hex prefix without digits' => ['where', 'id = 0x', 'malformed literal 0x'],
            'binary prefix without digits' => ['where', 'id = 0b', 'malformed literal 0b'],
            'backslash other than the null escape' => ['where', 'id = 1 \ 2', 'malformed literal \\'],
            'word glued to quoted text' => ['where', "note = 'a'x", 'word glued to quoted text'],
            'word glued to a quoted identifier' => ['sql', 'id AS `a`b', 'word glued to quoted text'],
            'invalid utf-8 outside quotes' => ['where', "id = \xFF", 'invalid UTF-8'],
            'sharp s look-alike of a denied function' => ['where', "\u{017F}leep(0) IS NULL", 'construct SLEEP'],
            'accented look-alike of a denied function' => ['where', "sl\u{00E9}ep(0) IS NULL", 'construct SLEEP'],
            'look-alike of a denied schema' => ['from', "\u{00EF}nformation_schema.tables", 'schema information_schema'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('malformedFragmentProvider')]
    #[\PHPUnit\Framework\Attributes\Group('CVE-2026-55416')]
    public function testMalformedFragmentIsRejectedWithItsReason(string $key, string $fragment, string $reason): void
    {
        $adapter = $this->reportAdapter($this->reportConfig([$key => $fragment]));

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('Unsafe "' . $key . '" SQL fragment: ' . $reason);

        $adapter->getData([], null, null, 0, 10);
    }

    /**
     * @return array<string, array{array<string, string>, list<array<string, int|string>>, list<string>}>
     */
    public static function allowedConstructProvider(): array
    {
        return [
            'identifier containing union' => [['sql' => 'id AS union_rate', 'where' => 'id = 5'], [['union_rate' => 5]], ['union_rate']],
            'backtick quoted union identifier' => [['sql' => 'id AS `union`', 'where' => 'id = 5'], [['union' => 5]], ['union']],
            'union inside a string literal' => [['sql' => "id, 'UNION' AS kind", 'where' => 'id = 5'], [['id' => 5, 'kind' => 'UNION']], ['id', 'kind']],
            'schema name inside a string literal' => [['sql' => 'id', 'where' => "note <> 'information_schema.tables' AND id = 5"], [['id' => 5]], ['id']],
            'denied function name inside a string literal' => [['sql' => 'id', 'where' => "note <> 'sleep(1)' AND id = 5"], [['id' => 5]], ['id']],
            'identifiers that only start with a schema name' => [['sql' => 'id AS mysql_user, note AS sysnote', 'where' => 'id = 5'], [['mysql_user' => 5, 'sysnote' => 'plain']], ['mysql_user', 'sysnote']],
            'exponent literal in the select list' => [['sql' => '1e5 AS n', 'where' => 'id = 5'], [['n' => 100000]], ['n']],
            'keyword glued to a number inside a string literal' => [['sql' => "id, '1.0union' AS kind", 'where' => 'id = 5'], [['id' => 5, 'kind' => '1.0union']], ['id', 'kind']],
            'quoted identifier starting with a digit and containing union' => [['sql' => 'id AS `1union`', 'where' => 'id = 5'], [['1union' => 5]], ['1union']],
            'multiplication by a decimal literal' => [['sql' => 'updated_at*1.0 AS p', 'where' => 'id = 5'], [['p' => 50]], ['p']],
            'identifier starting with a denied function name' => [['sql' => 'id AS sleep_hours', 'where' => 'id = 5'], [['sleep_hours' => 5]], ['sleep_hours']],
            'identifier starting with a schema name' => [['sql' => 'id AS mysql_id', 'where' => 'id = 5'], [['mysql_id' => 5]], ['mysql_id']],
            'identifier starting with the sys schema name' => [['sql' => 'id AS system_name', 'where' => 'id = 5'], [['system_name' => 5]], ['system_name']],
            'denied function name as a string' => [['sql' => "'sleep' AS s", 'where' => 'id = 5'], [['s' => 'sleep']], ['s']],
            'union glued after a letter and a digit inside an identifier' => [['sql' => 'id AS a1union', 'where' => 'id = 5'], [['a1union' => 5]], ['a1union']],
            'double quoted denied name is a string outside ansi mode' => [['sql' => 'id', 'where' => 'note <> "sleep" AND id = 5'], [['id' => 5]], ['id']],
            'identifier ending in a digit and an exponent letter' => [['sql' => 'id AS a1e', 'where' => 'id = 5'], [['a1e' => 5]], ['a1e']],
            'null escape outside a string literal' => [['sql' => 'id', 'where' => 'id = 5 AND \\N IS NULL'], [['id' => 5]], ['id']],
            'column named value' => [['sql' => 'id AS value', 'where' => 'id = 5'], [['value' => 5]], ['value']],
            'column named next_value' => [['sql' => 'id AS next_value', 'where' => 'id = 5'], [['next_value' => 5]], ['next_value']],
            'alias next beside a column value' => [['sql' => 'id AS next, id AS value', 'where' => 'id = 5'], [['next' => 5, 'value' => 5]], ['next', 'value']],
            'next value for inside a string literal' => [['sql' => "id, 'NEXT VALUE FOR s' AS t", 'where' => 'id = 5'], [['id' => 5, 't' => 'NEXT VALUE FOR s']], ['id', 't']],
            'next value for text inside a double quoted literal' => [['sql' => 'id', 'where' => 'note <> "previous value for s" AND id = 5'], [['id' => 5]], ['id']],
            'identifier ending in next' => [['sql' => 'id AS xnext, id AS value_for', 'where' => 'id = 5'], [['xnext' => 5, 'value_for' => 5]], ['xnext', 'value_for']],
            'hex literal' => [['sql' => '0xff+0 AS h', 'where' => 'id = 5'], [['h' => 255]], ['h']],
            'scalar subquery on the scratch table' => [['sql' => 'id, (SELECT COUNT(*) FROM pd_sec_report_scratch) AS total', 'where' => 'id = 5'], [['id' => 5, 'total' => 5]], ['id', 'total']],
            'version function' => [['sql' => 'id, LENGTH(VERSION()) > 0 AS v', 'where' => 'id = 5'], [['id' => 5, 'v' => 1]], ['id', 'v']],
            'current_user function' => [['sql' => 'id, LENGTH(CURRENT_USER()) > 0 AS u', 'where' => 'id = 5'], [['id' => 5, 'u' => 1]], ['id', 'u']],
            'alias named like a function the policy leaves allowed' => [['sql' => 'id AS group_replication_get_write_concurrency, id AS version_tokens_show', 'where' => 'id = 5'], [['group_replication_get_write_concurrency' => 5, 'version_tokens_show' => 5]], ['group_replication_get_write_concurrency', 'version_tokens_show']],
            'alias that only contains the jfile prefix' => [['sql' => 'id AS my_jfile_x', 'where' => 'id = 5'], [['my_jfile_x' => 5]], ['my_jfile_x']],
            'alias jfile without the underscore' => [['sql' => 'id AS jfile', 'where' => 'id = 5'], [['jfile' => 5]], ['jfile']],
            'literal that only contains the jfile prefix after a space' => [['sql' => "id, 'my jfile_x' AS s", 'where' => 'id = 5'], [['id' => 5, 's' => 'my jfile_x']], ['id', 's']],
            'literal whose escaped underscore keeps its backslash' => [['sql' => "id, 'jfile\\_x' AS s", 'where' => 'id = 5'], [['id' => 5, 's' => 'jfile\\_x']], ['id', 's']],
            'literal with an escape inside the prefix' => [['sql' => "id, 'jfi\\tle_x' AS s", 'where' => 'id = 5'], [['id' => 5, 's' => "jfi\tle_x"]], ['id', 's']],
            'old audit emit name without the udf suffix' => [['sql' => 'id AS audit_api_message_emit', 'where' => 'id = 5'], [['audit_api_message_emit' => 5]], ['audit_api_message_emit']],
            'system variable name inside a string literal' => [['sql' => "id, '@@datadir' AS s", 'where' => 'id = 5'], [['id' => 5, 's' => '@@datadir']], ['id', 's']],
        ];
    }

    /**
     * @param array<string, string> $overrides
     * @param list<array<string, int|string>> $expected
     * @param list<string> $expectedColumns
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('allowedConstructProvider')]
    #[\PHPUnit\Framework\Attributes\Group('CVE-2026-55416')]
    public function testHarmlessConstructsStayAllowed(array $overrides, array $expected, array $expectedColumns): void
    {
        $config = $this->reportConfig($overrides);
        $adapter = $this->reportAdapter($config);

        $result = $adapter->getData([], null, null, 0, 10);

        $this->assertSame($expected, array_map(
            static fn (array $row): array => array_map(static fn (mixed $value): int|string => is_numeric($value) ? (int) $value : (string) $value, $row),
            $result['data'],
        ));
        $this->assertSame($expectedColumns, $adapter->getColumns($config));
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function documentedFalsePositiveProvider(): array
    {
        return self::DOCUMENTED_FALSE_POSITIVES;
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('documentedFalsePositiveProvider')]
    #[\PHPUnit\Framework\Attributes\Group('CVE-2026-55416')]
    public function testColumnOrAliasNamedLikeADeniedNameIsRejectedByDesign(string $key, string $fragment): void
    {
        $config = $this->reportConfig([$key => $fragment, 'from' => 'pd_sec_report_scratch t']);

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessageMatches('/^Unsafe "' . $key . '" SQL fragment: /');

        $this->reportAdapter($config)->getData([], null, null, 0, 10);
    }

    /**
     * @return array<string, array{string, string, string, string}>
     */
    public static function deniedPrefixProvider(): array
    {
        return [
            'bare jfile word' => ['', 'sql', 'jfile_x', 'identifier prefix JFILE_'],
            'bare bfile word' => ['', 'sql', 'bfile_q', 'identifier prefix BFILE_'],
            'upper case alias' => ['', 'sql', 'note AS JFILE_1', 'identifier prefix JFILE_'],
            'mixed case bfile word' => ['', 'sql', 'note AS BfIlE_1', 'identifier prefix BFILE_'],
            'backtick quoted' => ['', 'sql', '`jfile_a`', 'identifier prefix JFILE_'],
            'alias after as' => ['', 'sql', 'note AS jfile_y', 'identifier prefix JFILE_'],
            'qualified name' => ['', 'sql', 't.jfile_x', 'identifier prefix JFILE_'],
            'digit prefixed word' => ['', 'sql', '1jfile_x', 'identifier prefix JFILE_'],
            'single quoted alias after as' => ['', 'sql', "note AS 'jfile_x'", 'identifier prefix JFILE_'],
            'single quoted alias without as' => ['', 'sql', "note 'jfile_x'", 'identifier prefix JFILE_'],
            'literal after collate' => ['', 'sql', "note COLLATE binary 'jfile_x'", 'identifier prefix JFILE_'],
            'false positive comparison with a literal' => ['', 'where', "note = 'jfile_x'", 'identifier prefix JFILE_'],
            'false positive like pattern' => ['', 'where', "note LIKE 'bfile_%'", 'identifier prefix BFILE_'],
            'literal with a leading space' => ['', 'sql', "note AS ' jfile_x'", 'identifier prefix JFILE_'],
            'literal with a leading escaped tab' => ['', 'sql', "note AS '\\tjfile_x'", 'identifier prefix JFILE_'],
            'literal with a leading raw newline' => ['', 'sql', "note AS '\njfile_x'", 'identifier prefix JFILE_'],
            'literal with a leading control character' => ['', 'sql', "note AS '\x01jfile_x'", 'identifier prefix JFILE_'],
            'backtick quoted with a leading space' => ['', 'sql', 'note AS ` jfile_x`', 'identifier prefix JFILE_'],
            'literal with an escape inside the prefix' => ['', 'sql', "note AS 'j\\file_x'", 'identifier prefix JFILE_'],
            'double quoted alias outside the ansi mode' => ['', 'sql', 'note AS "jfile_x"', 'identifier prefix JFILE_'],
            'double quoted identifier in the ansi quotes mode' => ['ANSI_QUOTES', 'sql', '"jfile_x"', 'identifier prefix JFILE_'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('deniedPrefixProvider')]
    #[\PHPUnit\Framework\Attributes\Group('CVE-2026-55416')]
    public function testIdentifierPrefixIsRefusedWithItsReason(string $mode, string $key, string $fragment, string $reason): void
    {
        $this->useSqlMode($mode);
        $adapter = $this->reportAdapter($this->reportConfig([$key => $fragment]));

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('Unsafe "' . $key . '" SQL fragment: ' . $reason);

        $adapter->getData([], null, null, 0, 10);
    }

    #[\PHPUnit\Framework\Attributes\Group('CVE-2026-55416')]
    public function testEveryDeniedFunctionOfTheAdapterHasARow(): void
    {
        $constant = (new \ReflectionClassConstant(\Pimcore\Model\Tool\CustomReport\Adapter\Sql::class, 'DENIED_FUNCTIONS'))->getValue();
        $code = array_map('strtoupper', $constant);

        $this->assertSame([], array_values(array_diff($code, self::DENIED_FUNCTIONS)), 'denied in the code, no row here');
        $this->assertSame([], array_values(array_diff(self::DENIED_FUNCTIONS, $code)), 'row here, not denied in the code');
        $this->assertCount(count(self::DENIED_FUNCTIONS), array_unique(self::DENIED_FUNCTIONS));
    }

    #[\PHPUnit\Framework\Attributes\Group('CVE-2026-55416')]
    public function testSequenceWriteDoesNotRunAndTheSequenceStaysAtItsStart(): void
    {
        $db = \Pimcore\Db::get();
        $db->executeStatement('DROP SEQUENCE IF EXISTS pd_sec_seq');
        $db->executeStatement('CREATE SEQUENCE pd_sec_seq START WITH 100');

        try {
            $adapter = $this->reportAdapter($this->reportConfig(['sql' => 'NEXT VALUE FOR pd_sec_seq AS n', 'from' => '']));

            try {
                $adapter->getData([], null, null, 0, 10);
                $this->fail('The sequence statement was not refused.');
            } catch (\InvalidArgumentException $exception) {
                $this->assertSame('Unsafe "sql" SQL fragment: construct NEXT VALUE FOR', $exception->getMessage());
            }

            $this->assertSame('100', (string) $db->fetchOne('SELECT NEXTVAL(pd_sec_seq)'));
        } finally {
            $db->executeStatement('DROP SEQUENCE IF EXISTS pd_sec_seq');
        }
    }

    #[\PHPUnit\Framework\Attributes\Group('CVE-2026-55416')]
    public function testAnsiAliasAloneMakesDoubleQuotesIdentifiers(): void
    {
        $adapter = new class (['ANSI']) extends \Pimcore\Model\Tool\CustomReport\Adapter\Sql {
            /**
             * @param list<string> $modes
             */
            public function __construct(private readonly array $modes)
            {
                parent::__construct((object) ['type' => 'sql']);
            }

            protected function getSqlModes(): array
            {
                return $this->modes;
            }
        };

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('Unsafe "where" SQL fragment: construct LOAD_FILE');

        $adapterConfig = $this->reportConfig(['where' => '"LOAD_FILE"(0) IS NULL']);
        (new \ReflectionMethod($adapter, 'assertSafeFragments'))->invoke($adapter, (array) $adapterConfig);
    }

    private function useSqlMode(string $mode): void
    {
        if ('' === $mode) {
            return;
        }

        \Pimcore\Db::get()->executeStatement('SET SESSION sql_mode = ?', [trim($this->originalSqlMode . ',' . $mode, ',')]);
    }

    public function testKeywordPrefixedIdentifiersStillRun(): void
    {
        $config = $this->reportConfig(['sql' => 'id, updated_at', 'where' => 'id = 3']);

        $this->assertSame(['id', 'updated_at'], $this->reportAdapter($config)->getColumns($config));
    }
}
