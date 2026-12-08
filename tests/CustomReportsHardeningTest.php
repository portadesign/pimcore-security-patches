<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests;

#[\PHPUnit\Framework\Attributes\Group('CVE-2026-55416')]
final class CustomReportsHardeningTest extends \PHPUnit\Framework\TestCase
{
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\ReportScratchTable;

    protected function setUp(): void
    {
        $this->createReportScratchTable();
    }

    protected function tearDown(): void
    {
        $this->dropReportScratchTable();
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function fileConstructProvider(): array
    {
        return [
            'into outfile in where' => ['where', "1 = 1 INTO OUTFILE '/tmp/pd-sec-out'"],
            'into dumpfile in sql' => ['sql', "id INTO DUMPFILE '/tmp/pd-sec-out'"],
            'into outfile split by newline in from' => ['from', "pd_sec_report_scratch INTO\nOUTFILE '/tmp/pd-sec-out'"],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('fileConstructProvider')]
    public function testGetDataRejectsFileConstruct(string $key, string $fragment): void
    {
        $adapter = $this->reportAdapter($this->reportConfig([$key => $fragment]));

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessageMatches('/^Unsafe "' . $key . '" SQL fragment: construct /');

        $adapter->getData([], null, null, 0, 10);
    }

    public function testGetColumnsRejectsFileConstruct(): void
    {
        $config = $this->reportConfig(['where' => "1 = 1 INTO OUTFILE '/tmp/pd-sec-out'"]);

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('Unsafe "where" SQL fragment: construct INTO');

        $this->reportAdapter($config)->getColumns($config);
    }

    public function testQuotedFileConstructsAreNotTreatedAsUnsafe(): void
    {
        $config = $this->reportConfig([
            'sql' => 'id, note AS `into outfile`',
            'where' => "note = 'into outfile' OR note = \"load_file(x)\" OR id = 5",
        ]);

        $result = $this->reportAdapter($config)->getData([], 'id', 'ASC', 0, 10);

        $this->assertSame(['id', 'into outfile'], $this->reportAdapter($config)->getColumns($config));
        $this->assertSame(1, (int) $result['total']);
    }

    /**
     * @return array<string, array{callable(\Pimcore\Bundle\CustomReportsBundle\Tool\Adapter\Sql): mixed}>
     */
    public static function injectedIdentifierProvider(): array
    {
        return [
            'field list entry' => [static fn (\Pimcore\Bundle\CustomReportsBundle\Tool\Adapter\Sql $adapter): array => $adapter->getData(
                [],
                null,
                null,
                0,
                10,
                ['id`, (SELECT MAX(secret) FROM pd_sec_report_scratch) AS `leak'],
            )],
            'filter property' => [static fn (\Pimcore\Bundle\CustomReportsBundle\Tool\Adapter\Sql $adapter): array => $adapter->getData(
                [['type' => 'string', 'operator' => 'like', 'property' => 'note` LIKE \'%\' OR `id', 'value' => 'x']],
                null,
                null,
                0,
                10,
            )],
            'sort key' => [static fn (\Pimcore\Bundle\CustomReportsBundle\Tool\Adapter\Sql $adapter): array => $adapter->getData(
                [],
                'id` DESC, (SELECT 1) -- ',
                'ASC',
                0,
                10,
            )],
            'drill down key' => [static fn (\Pimcore\Bundle\CustomReportsBundle\Tool\Adapter\Sql $adapter): array => $adapter->getData(
                [],
                null,
                null,
                0,
                10,
                null,
                ['id` = 1 OR `id' => '1'],
            )],
            'available options field' => [static fn (\Pimcore\Bundle\CustomReportsBundle\Tool\Adapter\Sql $adapter): array => $adapter->getAvailableOptions(
                [],
                'note`, (SELECT MAX(secret) FROM pd_sec_report_scratch) AS `leak',
                [],
            )],
        ];
    }

    /**
     * @param callable(\Pimcore\Bundle\CustomReportsBundle\Tool\Adapter\Sql): mixed $call
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('injectedIdentifierProvider')]
    public function testIdentifierWithBacktickIsRejected(callable $call): void
    {
        $this->expectExceptionObject(new \InvalidArgumentException('Invalid field name.'));

        $call($this->reportAdapter($this->reportConfig()));
    }

    /**
     * @return array<string, array{string, string, string, list<array<string, string>>}>
     */
    public static function expressionFieldProvider(): array
    {
        return [
            'aggregate with table alias' => ['SUM(t.updated_at)', 'pd_sec_report_scratch t', 'SUM(t.updated_at)', [['SUM(t.updated_at)' => '150']]],
            'alias containing a dot' => ['id AS `a.b`', 'pd_sec_report_scratch t', 'a.b', [['a.b' => '1'], ['a.b' => '2'], ['a.b' => '3'], ['a.b' => '4'], ['a.b' => '5']]],
        ];
    }

    /**
     * @param list<array<string, string>> $expected
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('expressionFieldProvider')]
    public function testFieldListEntryWithDotsIsQuotedAsOneIdentifier(string $sql, string $from, string $field, array $expected): void
    {
        $adapter = $this->reportAdapter($this->reportConfig(['sql' => $sql, 'from' => $from]));

        $result = $adapter->getData([], null, null, 0, 10, [$field]);

        $this->assertSame($expected, array_map(
            static fn (array $row): array => array_map('strval', $row),
            $result['data'],
        ));
    }

    public function testLegitimateFieldListFilterAndSortStillWork(): void
    {
        $config = $this->reportConfig(['sql' => 'id, note AS `My Note`, updated_at']);
        $adapter = $this->reportAdapter($config);

        $listed = $adapter->getData([], 'id', 'DESC', 0, 2, ['id', 'My Note']);
        $filtered = $adapter->getData(
            [['type' => 'string', 'operator' => 'like', 'property' => 'My Note', 'value' => 'plain']],
            null,
            null,
            0,
            10,
        );
        $options = $adapter->getAvailableOptions([], 'My Note', []);

        $this->assertSame([['id' => 5, 'My Note' => 'plain'], ['id' => 4, 'My Note' => 'c /* x */']], $this->normalizeRows($listed['data']));
        $this->assertSame([5], array_map('intval', array_column($filtered['data'], 'id')));
        $this->assertContains('plain', array_column($options['data'], 'value'));
    }

    #[\PHPUnit\Framework\Attributes\Group('CVE-2026-44739')]
    public function testBacktickQuotedKeywordIdentifiersStillRun(): void
    {
        $config = $this->reportConfig(['sql' => 'id AS `update`, note AS `delete`', 'where' => 'id = 3']);

        $this->assertSame(['update', 'delete'], $this->reportAdapter($config)->getColumns($config));
    }

    #[\PHPUnit\Framework\Attributes\Group('CVE-2026-44739')]
    public function testKeywordAfterQuotedIdentifierIsStillRefused(): void
    {
        $config = $this->reportConfig(['sql' => 'id AS `update`, drop x', 'from' => '']);

        $this->expectException(\Exception::class);
        $this->expectExceptionMessageMatches("/^Only 'SELECT' statements are allowed! You've used 'DROP'/");

        $this->reportAdapter($config)->getColumns($config);
    }

    /**
     * @param list<array<string, mixed>> $rows
     *
     * @return list<array<string, int|string>>
     */
    private function normalizeRows(array $rows): array
    {
        return array_map(
            static fn (array $row): array => array_map(
                static fn (mixed $value): int|string => is_numeric($value) ? (int) $value : (string) $value,
                $row,
            ),
            $rows,
        );
    }
}
