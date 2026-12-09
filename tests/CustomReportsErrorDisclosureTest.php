<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests;

#[\PHPUnit\Framework\Attributes\Group('CVE-2026-44739')]
final class CustomReportsErrorDisclosureTest extends \PHPUnit\Framework\TestCase
{
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\AdminUserSession;
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\CustomReportFixture;
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\ReportScratchTable;

    private const REPORT_PREFIX = 'pd-sec-disclosure-report-';

    private const USERNAME = 'pd-sec-disclosure-user';

    private string $reportName;

    protected function setUp(): void
    {
        $this->removeFixtures();
        $this->createReportScratchTable();
        $this->reportName = self::REPORT_PREFIX . bin2hex(random_bytes(4));
        $this->storeReport($this->reportName, $this->reportConfig(), shareGlobally: true);
        $this->authenticate($this->createUser(self::USERNAME, ['reports', 'reports_config'], []));
    }

    protected function tearDown(): void
    {
        $this->authenticate(null);

        try {
            $this->removeFixtures();
        } finally {
            $this->dropReportScratchTable();
        }
    }

    /**
     * @return array<string, array{array<string, string>}>
     */
    public static function databaseErrorProvider(): array
    {
        return [
            'unknown column' => [['sql' => 'id, no_such_column']],
            'unknown table' => [['from' => 'pd_sec_no_such_table']],
            'duplicate entry key leak' => [[
                'sql' => 'COUNT(*), CONCAT((SELECT secret FROM pd_sec_report_scratch WHERE id = 1), FLOOR(RAND(0) * 2)) AS k',
                'groupby' => 'k',
            ]],
            'syntax error' => [['where' => 'id = = 1']],
        ];
    }

    /**
     * @param array<string, string> $overrides
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('databaseErrorProvider')]
    public function testColumnConfigHidesTheDatabaseErrorText(array $overrides): void
    {
        $content = (string) $this->columnConfig($overrides)->getContent();
        $payload = json_decode($content, true, 512, JSON_THROW_ON_ERROR);

        $this->assertFalse($payload['success']);
        $this->assertSame('Database error, see logs for details', $payload['errorMessage']);
        $this->assertStringNotContainsString('SQLSTATE', $content);
        $this->assertStringNotContainsString('original', $content);
        $this->assertStringNotContainsString('pd_sec_', $content);
    }

    /**
     * @return array<string, array{array<string, string>, string}>
     */
    public static function ownMessageProvider(): array
    {
        return [
            'stacked statement' => [['sql' => 'id; SELECT 1'], 'Unsafe "sql" SQL fragment: token ;'],
            'union' => [['where' => '0) UNION SELECT id, secret FROM pd_sec_report_scratch WHERE (1'], 'Unsafe "where" SQL fragment: '],
        ];
    }

    /**
     * @param array<string, string> $overrides
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('ownMessageProvider')]
    public function testColumnConfigKeepsOwnRejectionMessages(array $overrides, string $expectedPrefix): void
    {
        $payload = json_decode((string) $this->columnConfig($overrides)->getContent(), true, 512, JSON_THROW_ON_ERROR);

        $this->assertFalse($payload['success']);
        $this->assertStringStartsWith($expectedPrefix, $payload['errorMessage']);
    }

    public function testColumnConfigStillListsColumnsOfAValidReport(): void
    {
        $payload = json_decode((string) $this->columnConfig(['sql' => 'id, note'])->getContent(), true, 512, JSON_THROW_ON_ERROR);

        $this->assertSame(['success' => true, 'columns' => ['id', 'note'], 'errorMessage' => null], $payload);
    }

    /**
     * @param array<string, string> $overrides
     */
    private function columnConfig(array $overrides): \Symfony\Component\HttpFoundation\JsonResponse
    {
        return $this->controller()->columnConfigAction($this->post([
            'name' => $this->reportName,
            'configuration' => json_encode([$this->reportConfig($overrides)], JSON_THROW_ON_ERROR),
        ]));
    }

    private function removeFixtures(): void
    {
        $this->deleteStoredReports(self::REPORT_PREFIX);
        $this->deleteUserByName(self::USERNAME);
    }
}
