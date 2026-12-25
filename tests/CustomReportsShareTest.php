<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests;

#[\PHPUnit\Framework\Attributes\Group('CVE-2026-45704')]
final class CustomReportsShareTest extends \PHPUnit\Framework\TestCase
{
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\AdminUserSession;
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\CustomReportFixture;
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\ReportScratchTable;

    private const REPORT_PREFIX = 'pd-sec-share-report-';

    private const USERNAME = 'pd-sec-share-user';

    private const OTHER_USERNAME = 'pd-sec-share-other';

    private const OTHER_ROLE = 'pd-sec-share-other-role';

    private const FOREIGN_CONTENT = "pd-sec-foreign-secret\n";

    private \Pimcore\Model\User $user;

    private \Pimcore\Model\User $otherUser;

    private \Pimcore\Model\User\Role $otherRole;

    private string $reportName;

    /**
     * @var list<string>
     */
    private array $exportFiles = [];

    protected function setUp(): void
    {
        $this->removeFixtures();
        $this->createReportScratchTable();
        $this->reportName = self::REPORT_PREFIX . bin2hex(random_bytes(4));

        $this->otherRole = \Pimcore\Model\User\Role::create(['parentId' => 0, 'name' => self::OTHER_ROLE]);

        $this->user = $this->createUser(self::USERNAME, ['reports'], []);
        $this->otherUser = $this->createUser(self::OTHER_USERNAME, ['reports'], []);

        $this->authenticate($this->user);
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
     * @return array<string, array{string}>
     */
    public static function actionProvider(): array
    {
        return [
            'get' => ['get'],
            'data' => ['data'],
            'chart' => ['chart'],
            'drill-down options' => ['drillDownOptions'],
            'create csv' => ['createCsv'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('actionProvider')]
    public function testUnsharedReportIsForbidden(string $action): void
    {
        $this->createReport(shareGlobally: false, userNames: [self::OTHER_USERNAME], roleNames: [self::OTHER_ROLE]);

        $this->expectException(\Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException::class);

        $this->call($action);
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('actionProvider')]
    public function testReportSharedGloballyIsAccessible(string $action): void
    {
        $this->createReport(shareGlobally: true);

        $this->assertSame(200, $this->call($action)->getStatusCode());
    }

    public function testReportEditorAccessesUnsharedReport(): void
    {
        $this->user->setPermissions(['reports', 'reports_config']);
        $this->user->save();
        $this->authenticate($this->user);
        $this->createReport(shareGlobally: false, userNames: [self::OTHER_USERNAME]);

        $this->assertSame(200, $this->call('data')->getStatusCode());
    }

    public function testReportEditorWithoutReportsPermissionStillReadsUnsharedReport(): void
    {
        $this->user->setPermissions(['reports_config']);
        $this->user->save();
        $this->authenticate($this->user);
        $this->createReport(shareGlobally: false, userNames: [self::OTHER_USERNAME]);

        $this->assertSame(200, $this->call('get')->getStatusCode());
    }

    public function testUnknownReportIsNotFound(): void
    {
        $this->expectException(\Symfony\Component\HttpKernel\Exception\NotFoundHttpException::class);

        $this->call('get');
    }

    public function testSharedCsvExportContainsRows(): void
    {
        $this->createReport(shareGlobally: false, userNames: [self::USERNAME]);

        $response = $this->call('createCsv');

        $this->assertSame(200, $response->getStatusCode());
        $csv = (string) file_get_contents(PIMCORE_SYSTEM_TEMP_DIRECTORY . '/' . basename(end($this->exportFiles)));

        $this->assertStringContainsString('plain', $csv);
    }

    public function testForbiddenCsvExportWritesNoFile(): void
    {
        $this->createReport(shareGlobally: false, userNames: [self::OTHER_USERNAME]);
        $before = glob(PIMCORE_SYSTEM_TEMP_DIRECTORY . '/report-export-*.csv') ?: [];

        try {
            $this->call('createCsv');
            $this->fail('Unshared report was exported.');
        } catch (\Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException) {
        }

        $this->assertSame($before, glob(PIMCORE_SYSTEM_TEMP_DIRECTORY . '/report-export-*.csv') ?: []);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function foreignExportProvider(): array
    {
        return [
            'export of another user' => ['export-of-another-user'],
            'planted csv' => ['planted'],
            'export name without user id' => ['legacy-name'],
            'user id that only starts with the own id' => ['id-prefix'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\Group('CVE-2026-119792')]
    #[\PHPUnit\Framework\Attributes\DataProvider('foreignExportProvider')]
    public function testDownloadOfForeignCsvIsDenied(string $kind): void
    {
        $this->createReport(shareGlobally: true);
        $name = $this->plantForeignCsv($kind);

        $this->assertDenied(fn () => $this->downloadCsv($name));
        $this->assertSame(self::FOREIGN_CONTENT, file_get_contents($this->exportPath($name)));
    }

    #[\PHPUnit\Framework\Attributes\Group('CVE-2026-119792')]
    #[\PHPUnit\Framework\Attributes\DataProvider('foreignExportProvider')]
    public function testContinuingForeignCsvIsDeniedAndLeavesItUntouched(string $kind): void
    {
        $this->createReport(shareGlobally: true);
        $name = $this->plantForeignCsv($kind);

        $this->assertDenied(fn () => $this->createCsvExport(['exportFile' => $name]));
        $this->assertSame(self::FOREIGN_CONTENT, file_get_contents($this->exportPath($name)));
    }

    #[\PHPUnit\Framework\Attributes\Group('CVE-2026-119792')]
    public function testControlOwnExportCanBeDownloaded(): void
    {
        $this->createReport(shareGlobally: true);
        $name = $this->createCsvExport();

        $response = $this->downloadCsv($name);

        $this->assertSame(realpath($this->exportPath($name)), $response->getFile()->getRealPath());
        $this->assertStringContainsString('plain', (string) file_get_contents($this->exportPath($name)));
    }

    #[\PHPUnit\Framework\Attributes\Group('CVE-2026-119792')]
    public function testControlOwnExportCanBeContinued(): void
    {
        $this->createReport(shareGlobally: true);
        $name = $this->createCsvExport();

        $this->assertSame($name, $this->createCsvExport(['exportFile' => $name]));
        $this->assertSame(2, substr_count((string) file_get_contents($this->exportPath($name)), 'plain'));
    }

    private function plantForeignCsv(string $kind): string
    {
        $name = match ($kind) {
            'export-of-another-user' => $this->exportOfOtherUser(),
            'planted' => 'pd-sec-planted-' . bin2hex(random_bytes(4)) . '.csv',
            'legacy-name' => 'report-export-pdsec' . bin2hex(random_bytes(4)) . '.csv',
            'id-prefix' => 'report-export-' . $this->user->getId() . '0-pdsec' . bin2hex(random_bytes(4)) . '.csv',
        };

        file_put_contents($this->exportPath($name), self::FOREIGN_CONTENT);
        $this->exportFiles[] = $name;

        return $name;
    }

    private function exportOfOtherUser(): string
    {
        $this->authenticate($this->otherUser);
        $name = $this->createCsvExport();
        $this->authenticate($this->user);

        return $name;
    }

    /**
     * @param array<string, mixed> $extra
     */
    private function createCsvExport(array $extra = []): string
    {
        $response = $this->controller()->createCsvAction(new \Symfony\Component\HttpFoundation\Request(array_merge(
            ['name' => $this->reportName, 'headers' => 1, 'drillDownFilters' => '[]'],
            $extra,
        )));
        $payload = json_decode((string) $response->getContent(), true, 512, JSON_THROW_ON_ERROR);
        $this->exportFiles[] = $payload['exportFile'];

        return $payload['exportFile'];
    }

    private function downloadCsv(string $name): \Symfony\Component\HttpFoundation\BinaryFileResponse
    {
        return $this->controller()->downloadCsvAction(new \Symfony\Component\HttpFoundation\Request(['exportFile' => $name]));
    }

    private function exportPath(string $name): string
    {
        return PIMCORE_SYSTEM_TEMP_DIRECTORY . '/' . $name;
    }

    private function assertDenied(callable $action): void
    {
        try {
            $action();
        } catch (\Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException | \Symfony\Component\Security\Core\Exception\InvalidArgumentException) {
            $this->addToAssertionCount(1);

            return;
        }

        $this->fail('Access to a csv file of another user was granted.');
    }

    private function call(string $action): \Symfony\Component\HttpFoundation\JsonResponse
    {
        $controller = $this->controller();

        $response = match ($action) {
            'get' => $controller->getAction(new \Symfony\Component\HttpFoundation\Request(['name' => $this->reportName])),
            'data' => $controller->dataAction($this->post(['name' => $this->reportName, 'start' => 0, 'limit' => 10])),
            'chart' => $controller->chartAction($this->post(['name' => $this->reportName])),
            'drillDownOptions' => $controller->drillDownOptionsAction($this->post(['name' => $this->reportName, 'field' => 'note'])),
            'createCsv' => $controller->createCsvAction(new \Symfony\Component\HttpFoundation\Request(['name' => $this->reportName, 'headers' => 1, 'drillDownFilters' => '[]'])),
        };

        if ('createCsv' === $action) {
            $payload = json_decode((string) $response->getContent(), true, 512, JSON_THROW_ON_ERROR);
            $this->exportFiles[] = $payload['exportFile'];
        }

        return $response;
    }

    /**
     * @param list<string> $userNames
     * @param list<string> $roleNames
     */
    private function createReport(bool $shareGlobally, array $userNames = [], array $roleNames = []): void
    {
        $this->storeReport($this->reportName, $this->reportConfig(['sql' => 'id, note']), $shareGlobally, $userNames, $roleNames);
    }

    private function removeFixtures(): void
    {
        foreach ($this->exportFiles as $file) {
            @unlink(PIMCORE_SYSTEM_TEMP_DIRECTORY . '/' . basename($file));
        }
        $this->exportFiles = [];

        $this->deleteStoredReports(self::REPORT_PREFIX);

        foreach ([self::USERNAME, self::OTHER_USERNAME] as $name) {
            $this->deleteUserByName($name);
        }

        foreach ([self::OTHER_ROLE] as $name) {
            $role = \Pimcore\Model\User\Role::getByName($name);
            $role?->delete();
        }
    }
}
