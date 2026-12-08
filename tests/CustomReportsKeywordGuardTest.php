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
            'drop split from table by inline comment' => ["'DROP/**/TABLE x'"],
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
        'UPDATEXML', 'NAME_CONST', 'GTID_SUBSET', 'GTID_SUBTRACT', 'ST_LATFROMGEOHASH',
        'ST_LONGFROMGEOHASH', 'ST_POINTFROMGEOHASH', 'ST_GEOMFROMGEOJSON', 'SLEEP', 'BENCHMARK', 'GET_LOCK',
        'RELEASE_LOCK', 'RELEASE_ALL_LOCKS', 'IS_FREE_LOCK', 'IS_USED_LOCK', 'MASTER_POS_WAIT', 'SOURCE_POS_WAIT',
        'MASTER_GTID_WAIT', 'WAIT_FOR_EXECUTED_GTID_SET', 'WAIT_UNTIL_SQL_THREAD_AFTER_GTIDS',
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
            'numeric literal glued to into outfile' => ['', 'sql', "1.0into outfile '/nonexistent-pd-sec/x'"],
            'kdf as a stand-in for benchmark' => ['', 'sql', "id, KDF('a','b',1000,'pbkdf2_hmac') AS k"],
            'roles_graphml bare' => ['', 'sql', 'id, ROLES_GRAPHML() AS r'],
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
    public function testGetDataRejectsDeniedConstruct(string $mode, string $key, string $fragment): void
    {
        $this->useSqlMode($mode);
        $adapter = $this->reportAdapter($this->reportConfig([$key => $fragment]));

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessageMatches('/^Unsafe "' . $key . '" SQL fragment: /');

        $adapter->getData([], null, null, 0, 10);
    }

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
            'hex literal' => [['sql' => '0xff+0 AS h', 'where' => 'id = 5'], [['h' => 255]], ['h']],
            'scalar subquery on the scratch table' => [['sql' => 'id, (SELECT COUNT(*) FROM pd_sec_report_scratch) AS total', 'where' => 'id = 5'], [['id' => 5, 'total' => 5]], ['id', 'total']],
            'version function' => [['sql' => 'id, LENGTH(VERSION()) > 0 AS v', 'where' => 'id = 5'], [['id' => 5, 'v' => 1]], ['id', 'v']],
            'current_user function' => [['sql' => 'id, LENGTH(CURRENT_USER()) > 0 AS u', 'where' => 'id = 5'], [['id' => 5, 'u' => 1]], ['id', 'u']],
            'system variable name inside a string literal' => [['sql' => "id, '@@datadir' AS s", 'where' => 'id = 5'], [['id' => 5, 's' => '@@datadir']], ['id', 's']],
        ];
    }

    /**
     * @param array<string, string> $overrides
     * @param list<array<string, int|string>> $expected
     * @param list<string> $expectedColumns
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('allowedConstructProvider')]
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
    public function testColumnOrAliasNamedLikeADeniedNameIsRejectedByDesign(string $key, string $fragment): void
    {
        $config = $this->reportConfig([$key => $fragment, 'from' => 'pd_sec_report_scratch t']);

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessageMatches('/^Unsafe "' . $key . '" SQL fragment: /');

        $this->reportAdapter($config)->getData([], null, null, 0, 10);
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
