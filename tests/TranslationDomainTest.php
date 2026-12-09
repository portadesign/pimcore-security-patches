<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests;

#[\PHPUnit\Framework\Attributes\Group('PD-2026-009')]
final class TranslationDomainTest extends \PHPUnit\Framework\TestCase
{
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\AdminUserSession;
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\AdminActionProbe;
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\AssetFolderFixture;

    private const KEY = 'PdSecDomainKey';

    private const SLASH_KEY = 'PdSec/http://x';

    private const ADMIN_KEY = 'PdSecAdminKey';

    private const EMPTY_KEY = 'PdSecCleanupKey';

    private const ORIGINAL = 'PdSecOriginalText';

    private const OVERWRITE = 'PdSecOverwrittenText';

    private const EDITOR = 'PdSecTranslationEditor';

    private const ROOT_KEY = 'PdSecExportRoot';

    /**
     * @var list<string>
     */
    private array $tablesBefore = [];

    private ?\Pimcore\Model\User $user = null;

    protected function setUp(): void
    {
        $this->authenticate(null);
        $this->removeFixtures();
        $this->tablesBefore = $this->translationTables();

        $this->createTranslation('messages', self::KEY, self::ORIGINAL);
        $this->createTranslation('messages', self::SLASH_KEY, self::ORIGINAL);
        $this->createTranslation('messages', self::EMPTY_KEY, '');
        $this->createTranslation('admin', self::ADMIN_KEY, self::ORIGINAL);
    }

    protected function tearDown(): void
    {
        $this->authenticate(null);
        $this->removeFixtures();
    }

    /**
     * @return array<string, array{string}>
     */
    public static function invalidDomainProvider(): array
    {
        return [
            'union select from the advisory' => ['messages WHERE (SELECT 1) UNION SELECT * FROM translations_messages'],
            'trailing newline' => ["messages\n"],
            'other case' => ['Messages'],
        ];
    }

    /**
     * @return array<string, array{string}>
     */
    public static function advisoryDomainProvider(): array
    {
        return [
            'union select from the advisory' => ['messages WHERE (SELECT 1) UNION SELECT * FROM translations_messages'],
        ];
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function validDomainProvider(): array
    {
        return [
            'messages' => ['messages', 'messages'],
            'admin' => ['admin', 'admin'],
            'empty falls back to messages' => ['', 'messages'],
            'zero falls back to messages' => ['0', 'messages'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('invalidDomainProvider')]
    public function testSetDomainRejectsInvalidDomain(string $domain): void
    {
        $translation = new \Pimcore\Model\Translation();

        try {
            $translation->setDomain($domain);
            $this->fail('An unregistered domain was accepted.');
        } catch (\Pimcore\Model\Exception\NotFoundException) {
            $this->assertSame('messages', $translation->getDomain());
        }
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('invalidDomainProvider')]
    public function testGetByKeyRejectsInvalidDomain(string $domain): void
    {
        $this->expectException(\Pimcore\Model\Exception\NotFoundException::class);

        \Pimcore\Model\Translation::getByKey('PdSecNoSuchKey', $domain);
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('validDomainProvider')]
    public function testSetDomainAcceptsRegisteredDomainsAndFallsBack(string $domain, string $expected): void
    {
        $translation = new \Pimcore\Model\Translation();
        $translation->setDomain($domain);

        $this->assertSame($expected, $translation->getDomain());
    }

    public function testGetByKeyLoadsKeysWithSlashesAndUrls(): void
    {
        $translation = \Pimcore\Model\Translation::getByKey(self::SLASH_KEY, 'messages');

        $this->assertInstanceOf(\Pimcore\Model\Translation::class, $translation);
        $this->assertSame(self::ORIGINAL, $translation->getTranslation('en'));
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('validTranslatorDomainProvider')]
    public function testSymfonyTranslatorKeepsServingNonPimcoreDomains(string $domain): void
    {
        $key = 'PdSec.' . $domain . '.' . bin2hex(random_bytes(6));
        $translator = \Pimcore::getContainer()->get('translator');

        $this->assertSame($key, $translator->trans($key, [], $domain));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function validTranslatorDomainProvider(): array
    {
        return [
            'validators' => ['validators'],
            'security' => ['security'],
            'unregistered custom domain' => ['pdsec_unregistered'],
            'sql shaped domain' => ['messages WHERE (SELECT 1)'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('advisoryDomainProvider')]
    public function testMergeItemRejectsInvalidDomain(string $domain): void
    {
        $this->login(['translations']);
        $rows = $this->rowCount('messages');

        $status = $this->statusOf(fn (): \Symfony\Component\HttpFoundation\Response => $this->mergeItem($domain, [$this->mergeRow(self::KEY, 'en', self::OVERWRITE)]));

        $this->assertSame(400, $status);
        $this->assertSame(self::ORIGINAL, $this->textOf('messages', self::KEY));
        $this->assertSame($rows, $this->rowCount('messages'));
        $this->assertSame($this->tablesBefore, $this->translationTables());
    }

    public function testMergeItemWithoutTranslationsPermissionIsForbiddenAndChangesNothing(): void
    {
        $this->login(['documents']);

        $status = $this->statusOf(fn (): \Symfony\Component\HttpFoundation\Response => $this->mergeItem('messages', [$this->mergeRow(self::KEY, 'en', self::OVERWRITE)]));

        $this->assertSame(403, $status);
        $this->assertSame(self::ORIGINAL, $this->textOf('messages', self::KEY));
    }

    public function testMergeItemOnAdminDomainNeedsAdminTranslationsPermission(): void
    {
        $this->login(['translations']);

        $status = $this->statusOf(fn (): \Symfony\Component\HttpFoundation\Response => $this->mergeItem('admin', [$this->mergeRow(self::ADMIN_KEY, 'en', self::OVERWRITE)]));

        $this->assertSame(403, $status);
        $this->assertSame(self::ORIGINAL, $this->textOf('admin', self::ADMIN_KEY));
    }

    public function testMergeItemOnAdminDomainWithAdminTranslationsPermissionOverwrites(): void
    {
        $this->login(['admin_translations']);

        $status = $this->statusOf(fn (): \Symfony\Component\HttpFoundation\Response => $this->mergeItem('admin', [$this->mergeRow(self::ADMIN_KEY, 'en', self::OVERWRITE)]));

        $this->assertSame(200, $status);
        $this->assertSame(self::OVERWRITE, $this->textOf('admin', self::ADMIN_KEY));
    }

    public function testMergeItemWithTranslationsPermissionOverwritesAKeyWithSlashes(): void
    {
        $this->login(['translations']);

        $status = $this->statusOf(fn (): \Symfony\Component\HttpFoundation\Response => $this->mergeItem('messages', [$this->mergeRow(self::SLASH_KEY, 'en', self::OVERWRITE)]));

        $this->assertSame(200, $status);
        $this->assertSame(self::OVERWRITE, $this->textOf('messages', self::SLASH_KEY));
    }

    public function testMergeItemOutsideTheEditableLanguagesIsForbidden(): void
    {
        $this->login(['translations'], ['en']);

        $status = $this->statusOf(fn (): \Symfony\Component\HttpFoundation\Response => $this->mergeItem('messages', [$this->mergeRow(self::KEY, 'de', self::OVERWRITE)]));

        $this->assertSame(403, $status);
        $this->assertNull($this->textOf('messages', self::KEY, 'de'));
        $this->assertSame(self::ORIGINAL, $this->textOf('messages', self::KEY));
    }

    public function testMergeItemInsideTheEditableLanguagesIsAllowed(): void
    {
        $this->login(['translations'], ['en']);

        $status = $this->statusOf(fn (): \Symfony\Component\HttpFoundation\Response => $this->mergeItem('messages', [$this->mergeRow(self::KEY, 'en', self::OVERWRITE)]));

        $this->assertSame(200, $status);
        $this->assertSame(self::OVERWRITE, $this->textOf('messages', self::KEY));
    }

    public function testMergeItemOnAdminDomainUsesTheAdminLanguagesNotTheWebsiteEditingLanguages(): void
    {
        $this->login(['admin_translations'], ['de']);

        $status = $this->statusOf(fn (): \Symfony\Component\HttpFoundation\Response => $this->mergeItem('admin', [$this->mergeRow(self::ADMIN_KEY, 'ja', self::OVERWRITE)]));

        $this->assertSame(200, $status);
        $this->assertSame(self::OVERWRITE, $this->textOf('admin', self::ADMIN_KEY, 'ja'));
    }

    public function testMergeItemOnAdminDomainRejectsALanguageOutsideTheAdminLanguages(): void
    {
        $this->login(['admin_translations'], ['de']);

        $status = $this->statusOf(fn (): \Symfony\Component\HttpFoundation\Response => $this->mergeItem('admin', [$this->mergeRow(self::ADMIN_KEY, 'xx', self::OVERWRITE)]));

        $this->assertSame(403, $status);
        $this->assertNull($this->textOf('admin', self::ADMIN_KEY, 'xx'));
        $this->assertSame(self::ORIGINAL, $this->textOf('admin', self::ADMIN_KEY));
    }

    public function testMergeItemOnWebsiteDomainStillUsesTheWebsiteEditingLanguages(): void
    {
        $this->login(['translations'], ['de']);

        $status = $this->statusOf(fn (): \Symfony\Component\HttpFoundation\Response => $this->mergeItem('messages', [$this->mergeRow(self::KEY, 'ja', self::OVERWRITE)]));

        $this->assertSame(403, $status);
        $this->assertNull($this->textOf('messages', self::KEY, 'ja'));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function malformedMergeDataProvider(): array
    {
        return [
            'not json' => ['not json'],
            'json object instead of a list' => ['{"key":"PdSecDomainKey","lg":"en","current":"PdSecOverwrittenText"}'],
            'json string' => ['"PdSecDomainKey"'],
            'json number' => ['5'],
            'json null' => ['null'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('malformedMergeDataProvider')]
    public function testMergeItemRejectsMalformedData(string $data): void
    {
        $this->login(['translations']);

        $status = $this->statusOf(fn (): \Symfony\Component\HttpFoundation\Response => $this->controller()->mergeItemAction($this->request(['domain' => 'messages', 'data' => $data])));

        $this->assertSame(400, $status);
        $this->assertSame(self::ORIGINAL, $this->textOf('messages', self::KEY));
    }

    public function testCleanupWithoutTranslationsPermissionIsForbiddenAndDeletesNothing(): void
    {
        $this->login(['documents']);

        $this->inRolledBackTransaction(function (): void {
            $status = $this->statusOf(fn (): \Symfony\Component\HttpFoundation\Response => $this->controller()->cleanupAction($this->request(['domain' => 'messages'])));

            $this->assertSame(403, $status);
            $this->assertSame(1, $this->keyCount('messages', self::EMPTY_KEY));
        });
    }

    public function testCleanupOnAdminDomainNeedsAdminTranslationsPermission(): void
    {
        $this->login(['translations']);

        $this->inRolledBackTransaction(function (): void {
            $status = $this->statusOf(fn (): \Symfony\Component\HttpFoundation\Response => $this->controller()->cleanupAction($this->request(['domain' => 'admin'])));

            $this->assertSame(403, $status);
        });
    }

    public function testCleanupWithPermissionRemovesTheEmptyKey(): void
    {
        $this->login(['translations']);

        $this->inRolledBackTransaction(function (): void {
            $status = $this->statusOf(fn (): \Symfony\Component\HttpFoundation\Response => $this->controller()->cleanupAction($this->request(['domain' => 'messages'])));

            $this->assertSame(200, $status);
            $this->assertSame(0, $this->keyCount('messages', self::EMPTY_KEY));
            $this->assertSame(1, $this->keyCount('messages', self::KEY));
        });
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('advisoryDomainProvider')]
    public function testCleanupRejectsInvalidDomain(string $domain): void
    {
        $this->login(['translations']);

        $this->inRolledBackTransaction(function () use ($domain): void {
            $status = $this->statusOf(fn (): \Symfony\Component\HttpFoundation\Response => $this->controller()->cleanupAction($this->request(['domain' => $domain])));

            $this->assertSame(400, $status);
            $this->assertSame(1, $this->keyCount('messages', self::EMPTY_KEY));
        });
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('advisoryDomainProvider')]
    public function testTranslationsActionRejectsInvalidDomainForEveryXaction(string $domain): void
    {
        $this->login(['translations']);
        $rows = $this->rowCount('messages');

        foreach (['create', 'update', 'destroy'] as $xaction) {
            $status = $this->statusOf(fn (): \Symfony\Component\HttpFoundation\Response => $this->translations([
                'domain' => $domain,
                'xaction' => $xaction,
                'data' => json_encode(['key' => self::KEY, 'type' => 'simple', '_en' => self::OVERWRITE], JSON_THROW_ON_ERROR),
            ]));

            $this->assertSame(400, $status, $xaction);
        }

        $status = $this->statusOf(fn (): \Symfony\Component\HttpFoundation\Response => $this->translations(['domain' => $domain]));

        $this->assertSame(400, $status, 'list');
        $this->assertSame(self::ORIGINAL, $this->textOf('messages', self::KEY));
        $this->assertSame($rows, $this->rowCount('messages'));
        $this->assertSame($this->tablesBefore, $this->translationTables());
    }

    public function testTranslationsActionKeepsCreatingUpdatingAndDestroyingKeys(): void
    {
        $this->login(['translations']);
        $key = 'PdSec/http://created';
        $encode = static fn (array $data): string => json_encode($data, JSON_THROW_ON_ERROR);

        $this->assertSame(200, $this->statusOf(fn (): \Symfony\Component\HttpFoundation\Response => $this->translations([
            'domain' => 'messages',
            'xaction' => 'create',
            'data' => $encode(['key' => $key]),
        ])));
        $this->assertSame(1, $this->keyCount('messages', $key));

        $this->assertSame(200, $this->statusOf(fn (): \Symfony\Component\HttpFoundation\Response => $this->translations([
            'domain' => 'messages',
            'xaction' => 'update',
            'data' => $encode(['key' => $key, 'type' => 'simple', '_en' => self::OVERWRITE]),
        ])));
        $this->assertSame(self::OVERWRITE, $this->textOf('messages', $key));

        $this->assertSame(200, $this->statusOf(fn (): \Symfony\Component\HttpFoundation\Response => $this->translations([
            'domain' => 'messages',
            'xaction' => 'destroy',
            'data' => $encode(['key' => $key]),
        ])));
        $this->assertSame(0, $this->keyCount('messages', $key));
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('advisoryDomainProvider')]
    public function testImportRejectsInvalidDomain(string $domain): void
    {
        $this->login(['translations']);
        $file = tempnam(sys_get_temp_dir(), 'PdSecImport');
        file_put_contents($file, "key,en\nPdSecImportedKey,imported\n");

        try {
            $status = $this->statusOf(fn (): \Symfony\Component\HttpFoundation\Response => $this->import($domain, $file));

            $this->assertSame(400, $status);
            $this->assertSame(0, $this->keyCount('messages', 'PdSecImportedKey'));
            $this->assertSame($this->tablesBefore, $this->translationTables());
        } finally {
            @unlink($file);
            \Pimcore\Db::get()->executeStatement('DELETE FROM `translations_messages` WHERE `key` = ?', ['PdSecImportedKey']);
        }
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('advisoryDomainProvider')]
    public function testExportRejectsInvalidDomain(string $domain): void
    {
        $this->login(['translations']);

        $status = $this->statusOf(fn (): \Symfony\Component\HttpFoundation\Response => $this->controller()->exportAction($this->request(['domain' => $domain])));

        $this->assertSame(400, $status);
        $this->assertSame($this->tablesBefore, $this->translationTables());
    }

    /**
     * @return array<string, array{array<string, mixed>, int}>
     */
    public static function contentExportRejectionProvider(): array
    {
        return [
            'unknown type' => [['type' => 'pdf'], 400],
            'empty type' => [['type' => ''], 400],
            'missing type' => [[], 400],
        ];
    }

    /**
     * @return array<string, array{string, list<string>}>
     */
    public static function contentExportPermissionProvider(): array
    {
        return [
            'xliff user asking for word' => ['word', ['xliff_import_export', 'documents']],
            'word user asking for xliff' => ['xliff', ['word_export', 'documents']],
            'user with neither asking for xliff' => ['xliff', ['documents']],
            'user with neither asking for word' => ['word', ['documents']],
        ];
    }

    /**
     * @param list<string> $permissions
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('contentExportPermissionProvider')]
    public function testContentExportJobsNeedsThePermissionOfTheType(string $type, array $permissions): void
    {
        $tree = $this->createDocumentTree();
        $this->login($permissions);
        $this->grantDocuments([$tree['root'] => true]);

        $status = $this->statusOf(fn (): \Symfony\Component\HttpFoundation\Response => $this->contentExport($type, [$this->exportRoot($tree['visible'])]));

        $this->assertSame(403, $status);
    }

    /**
     * @param array<string, string> $parameters
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('contentExportRejectionProvider')]
    public function testContentExportJobsRejectsUnknownTypes(array $parameters, int $expected): void
    {
        $tree = $this->createDocumentTree();
        $this->login(['xliff_import_export', 'word_export', 'documents']);
        $this->grantDocuments([$tree['root'] => true]);

        $status = $this->statusOf(fn (): \Symfony\Component\HttpFoundation\Response => $this->controller()->contentExportJobsAction($this->request($parameters + [
            'data' => json_encode([$this->exportRoot($tree['visible'])], JSON_THROW_ON_ERROR),
        ])));

        $this->assertSame($expected, $status);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function exportTypeProvider(): array
    {
        return [
            'xliff' => ['xliff'],
            'word' => ['word'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('exportTypeProvider')]
    public function testContentExportJobsListsTheVisibleElementsOfAPermittedUser(string $type): void
    {
        $tree = $this->createDocumentTree();
        $this->login(['xliff_import_export', 'word_export', 'documents']);
        $this->grantDocuments([$tree['root'] => true, $tree['hidden'] => false]);

        [$status, $body] = $this->respond(fn (): \Symfony\Component\HttpFoundation\Response => $this->contentExport($type, [$this->exportRoot($tree['root'], children: true)]));

        $this->assertSame(200, $status);
        $this->assertSame($this->sorted([$tree['root'], $tree['visible'], $tree['link']]), $this->exportedIds($body));
    }

    public function testContentExportJobsOmitsDescendantsWithoutView(): void
    {
        $tree = $this->createDocumentTree();
        $this->login(['xliff_import_export', 'documents']);
        $this->grantDocuments([$tree['root'] => true, $tree['hidden'] => false]);

        [$status, $body] = $this->respond(fn (): \Symfony\Component\HttpFoundation\Response => $this->contentExport('xliff', [$this->exportRoot($tree['root'], children: true)]));

        $this->assertSame(200, $status);
        $this->assertNotContains($tree['hidden'], $this->exportedIds($body));
    }

    public function testContentExportJobsOmitsDependenciesOfTheRootWithoutView(): void
    {
        $tree = $this->createDocumentTree();
        $this->login(['xliff_import_export', 'documents']);
        $this->grantDocuments([$tree['root'] => true, $tree['hidden'] => false]);

        [$status, $body] = $this->respond(fn (): \Symfony\Component\HttpFoundation\Response => $this->contentExport('xliff', [$this->exportRoot($tree['link'], relations: true)]));

        $this->assertSame(200, $status);
        $this->assertSame([$tree['link']], $this->exportedIds($body));
    }

    public function testContentExportJobsOmitsDependenciesOfDescendantsWithoutView(): void
    {
        $tree = $this->createDocumentTree();
        $this->login(['xliff_import_export', 'documents']);
        $this->grantDocuments([$tree['root'] => true, $tree['hidden'] => false]);

        [$status, $body] = $this->respond(fn (): \Symfony\Component\HttpFoundation\Response => $this->contentExport('xliff', [$this->exportRoot($tree['root'], children: true, relations: true)]));

        $this->assertSame(200, $status);
        $this->assertSame($this->sorted([$tree['root'], $tree['visible'], $tree['link']]), $this->exportedIds($body));
    }

    public function testContentExportJobsForbidsARootWithExplicitlyDeniedView(): void
    {
        $tree = $this->createDocumentTree();
        $this->login(['xliff_import_export', 'documents']);
        $this->grantDocuments([$tree['root'] => true, $tree['hidden'] => false]);

        $status = $this->statusOf(fn (): \Symfony\Component\HttpFoundation\Response => $this->contentExport('xliff', [$this->exportRoot($tree['hidden'])]));

        $this->assertSame(403, $status);
    }

    public function testContentExportJobsForbidsARootWithExplicitlyDeniedViewAlsoWhenItsDependenciesAreRequested(): void
    {
        $tree = $this->createDocumentTree();
        $hidden = \Pimcore\Model\Document::getById($tree['hidden']);
        \assert($hidden instanceof \Pimcore\Model\Document);
        $hidden->setProperty('pd-sec-export-dependency', 'document', \Pimcore\Model\Document::getById($tree['visible']), false, false);
        $hidden->save();
        $this->login(['xliff_import_export', 'documents']);
        $this->grantDocuments([$tree['root'] => true, $tree['hidden'] => false]);

        $status = $this->statusOf(fn (): \Symfony\Component\HttpFoundation\Response => $this->contentExport('xliff', [$this->exportRoot($tree['hidden'], children: true, relations: true)]));

        $this->assertSame(403, $status);
    }

    public function testContentExportJobsForbidsARootOutsideEveryWorkspace(): void
    {
        $tree = $this->createDocumentTree();
        $this->login(['xliff_import_export', 'documents']);
        $this->grantDocuments([$tree['root'] => true]);

        $status = $this->statusOf(fn (): \Symfony\Component\HttpFoundation\Response => $this->contentExport('xliff', [$this->exportRoot($tree['outside'])]));

        $this->assertSame(403, $status);
    }

    /**
     * @return array<string, array{bool, bool}>
     */
    public static function missingRootProvider(): array
    {
        return [
            'plain' => [false, false],
            'with children' => [true, false],
            'with relations' => [false, true],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('missingRootProvider')]
    public function testContentExportJobsAnswers404ForAMissingRoot(bool $children, bool $relations): void
    {
        $this->login(['xliff_import_export', 'documents']);

        $status = $this->statusOf(fn (): \Symfony\Component\HttpFoundation\Response => $this->contentExport('xliff', [$this->exportRoot(999999999, children: $children, relations: $relations)]));

        $this->assertSame(404, $status);
    }

    /**
     * @return array<string, array{string, int}>
     */
    public static function elementsPerJobProvider(): array
    {
        return [
            'negative is clamped to one' => ['-5', 3],
            'zero is clamped to one' => ['0', 3],
            'text is clamped to one' => ['abc', 3],
            'two per job' => ['2', 2],
            'larger than the list' => ['10', 1],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('elementsPerJobProvider')]
    public function testContentExportJobsChunksTheElements(string $elementsPerJob, int $expectedJobs): void
    {
        $tree = $this->createDocumentTree();
        $this->login(['xliff_import_export', 'documents']);
        $this->grantDocuments([$tree['root'] => true, $tree['hidden'] => false]);

        [$status, $body] = $this->respond(fn (): \Symfony\Component\HttpFoundation\Response => $this->contentExport('xliff', [$this->exportRoot($tree['root'], children: true)], ['elements_per_job' => $elementsPerJob]));

        $this->assertSame(200, $status);
        $this->assertCount($expectedJobs, $body['jobs']);
    }

    public function testContentExportJobsExportsAnAssetRootWithView(): void
    {
        $folder = $this->createAssetFolder(1, self::ROOT_KEY . 'Assets');
        $this->login(['xliff_import_export', 'assets']);
        $this->grantAssets($folder);

        [$status, $body] = $this->respond(fn (): \Symfony\Component\HttpFoundation\Response => $this->contentExport('xliff', [['type' => 'asset', 'id' => $folder->getId(), 'children' => false, 'relations' => false]]));

        $this->assertSame(200, $status);
        $this->assertSame([(int) $folder->getId()], $this->exportedIds($body));
    }

    public function testContentExportJobsForbidsAnAssetRootWithoutView(): void
    {
        $folder = $this->createAssetFolder(1, self::ROOT_KEY . 'Assets');
        $this->login(['xliff_import_export', 'assets']);

        $status = $this->statusOf(fn (): \Symfony\Component\HttpFoundation\Response => $this->contentExport('xliff', [['type' => 'asset', 'id' => $folder->getId(), 'children' => false, 'relations' => false]]));

        $this->assertSame(403, $status);
    }

    public function testContentExportJobsRejectsAnUnknownElementType(): void
    {
        $tree = $this->createDocumentTree();
        $this->login(['xliff_import_export', 'documents']);
        $this->grantDocuments([$tree['root'] => true]);

        $status = $this->statusOf(fn (): \Symfony\Component\HttpFoundation\Response => $this->contentExport('xliff', [['type' => 'user', 'id' => 1, 'children' => false, 'relations' => false]]));

        $this->assertSame(400, $status);
    }

    private function grantAssets(\Pimcore\Model\Asset $asset): void
    {
        $workspace = new \Pimcore\Model\User\Workspace\Asset();
        $workspace->setCid($asset->getId());
        $workspace->setCpath($asset->getRealFullPath());
        $workspace->setView(true);

        \assert($this->user instanceof \Pimcore\Model\User);
        $this->user->setWorkspacesAsset([$workspace]);
        $this->user->save();
        $this->authenticate($this->user);
    }

    /**
     * @param list<string> $permissions
     * @param list<string>|null $editableLanguages
     */
    private function login(array $permissions, ?array $editableLanguages = null): void
    {
        $this->user = $this->createBackendUser(self::EDITOR, $permissions);

        if (null !== $editableLanguages) {
            $this->user->setWebsiteTranslationLanguagesEdit($editableLanguages);
            $this->user->setWebsiteTranslationLanguagesView($editableLanguages);
            $this->user->save();
        }

        $this->authenticate($this->user);
    }

    private function controller(): \Pimcore\Bundle\AdminBundle\Controller\Admin\TranslationController
    {
        return $this->adminController(\Pimcore\Bundle\AdminBundle\Controller\Admin\TranslationController::class);
    }

    /**
     * @param array<string, mixed> $parameters
     */
    private function request(array $parameters): \Symfony\Component\HttpFoundation\Request
    {
        return new \Symfony\Component\HttpFoundation\Request(request: $parameters);
    }

    /**
     * @param list<array{key: string, lg: string, current: string}> $rows
     */
    private function mergeItem(string $domain, array $rows): \Symfony\Component\HttpFoundation\Response
    {
        return $this->controller()->mergeItemAction($this->request([
            'domain' => $domain,
            'data' => json_encode($rows, JSON_THROW_ON_ERROR),
        ]));
    }

    /**
     * @return array{key: string, lg: string, current: string}
     */
    private function mergeRow(string $key, string $language, string $text): array
    {
        return ['key' => $key, 'lg' => $language, 'current' => $text];
    }

    /**
     * @param array<string, mixed> $parameters
     */
    private function translations(array $parameters): \Symfony\Component\HttpFoundation\Response
    {
        return $this->controller()->translationsAction($this->request($parameters), \Pimcore::getContainer()->get('translator'));
    }

    private function import(string $domain, string $file): \Symfony\Component\HttpFoundation\Response
    {
        $session = new \Symfony\Component\HttpFoundation\Session\Session(new \Symfony\Component\HttpFoundation\Session\Storage\MockArraySessionStorage());
        $bag = new \Symfony\Component\HttpFoundation\Session\Attribute\AttributeBag();
        $bag->setName('pimcore_importconfig');
        $session->registerBag($bag);
        $bag->set('translation_import_file', $file);

        $request = $this->request(['domain' => $domain]);
        $request->setSession($session);

        return $this->controller()->importAction($request, \Pimcore::getContainer()->get(\Pimcore\Localization\LocaleServiceInterface::class));
    }

    /**
     * @param list<array<string, mixed>> $roots
     * @param array<string, string> $extra
     */
    private function contentExport(string $type, array $roots, array $extra = []): \Symfony\Component\HttpFoundation\Response
    {
        return $this->controller()->contentExportJobsAction($this->request($extra + [
            'type' => $type,
            'source' => 'en',
            'target' => 'de',
            'data' => json_encode($roots, JSON_THROW_ON_ERROR),
        ]));
    }

    /**
     * @return array{type: string, id: int, children: bool, relations: bool}
     */
    private function exportRoot(int $id, bool $children = false, bool $relations = false): array
    {
        return ['type' => 'document', 'id' => $id, 'children' => $children, 'relations' => $relations];
    }

    /**
     * @param array<mixed> $body
     *
     * @return list<int>
     */
    private function exportedIds(array $body): array
    {
        $ids = [];

        foreach ($body['jobs'] ?? [] as $job) {
            foreach (json_decode($job[0]['params']['data'], true, flags: JSON_THROW_ON_ERROR) as $element) {
                $ids[] = (int) $element['id'];
            }
        }

        return $this->sorted($ids);
    }

    /**
     * @param list<int> $ids
     *
     * @return list<int>
     */
    private function sorted(array $ids): array
    {
        sort($ids);

        return $ids;
    }

    /**
     * @return array{root: int, visible: int, hidden: int, link: int, outside: int}
     */
    private function createDocumentTree(): array
    {
        $folder = new \Pimcore\Model\Document\Folder();
        $folder->setParentId(1);
        $folder->setKey(self::ROOT_KEY);
        $folder->save();

        $visible = $this->createPage($folder->getId(), 'Visible');
        $hidden = $this->createPage($folder->getId(), 'Hidden');
        $outside = $this->createPage(1, self::ROOT_KEY . 'Outside');

        $link = new \Pimcore\Model\Document\Link();
        $link->setParentId($folder->getId());
        $link->setKey('Link');
        $link->setLinktype('internal');
        $link->setInternalType('document');
        $link->setInternal($hidden);
        $link->save();

        return ['root' => (int) $folder->getId(), 'visible' => $visible, 'hidden' => $hidden, 'link' => (int) $link->getId(), 'outside' => $outside];
    }

    private function createPage(int $parentId, string $key): int
    {
        $page = new \Pimcore\Model\Document\Page();
        $page->setParentId($parentId);
        $page->setKey($key);
        $page->setPublished(true);
        $page->save();

        return (int) $page->getId();
    }

    /**
     * @param array<int, bool> $views
     */
    private function grantDocuments(array $views): void
    {
        $workspaces = [];

        foreach ($views as $id => $view) {
            $document = \Pimcore\Model\Document::getById($id);
            $workspace = new \Pimcore\Model\User\Workspace\Document();
            $workspace->setCid($id);
            $workspace->setCpath($document->getRealFullPath());
            $workspace->setView($view);
            $workspaces[] = $workspace;
        }

        \assert($this->user instanceof \Pimcore\Model\User);
        $this->user->setWorkspacesDocument($workspaces);
        $this->user->save();
        $this->authenticate($this->user);
    }

    private function createTranslation(string $domain, string $key, string $text): void
    {
        $translation = new \Pimcore\Model\Translation();
        $translation->setDomain($domain);
        $translation->setKey($key);
        $translation->setCreationDate(time());
        $translation->setModificationDate(time());
        $translation->addTranslation('en', $text);
        $translation->save();
    }

    private function textOf(string $domain, string $key, string $language = 'en'): ?string
    {
        $text = \Pimcore\Db::get()->fetchOne('SELECT `text` FROM `translations_' . $domain . '` WHERE `key` = ? AND `language` = ?', [$key, $language]);

        return false === $text ? null : (string) $text;
    }

    private function keyCount(string $domain, string $key): int
    {
        return (int) \Pimcore\Db::get()->fetchOne('SELECT COUNT(DISTINCT `key`) FROM `translations_' . $domain . '` WHERE `key` = ?', [$key]);
    }

    private function rowCount(string $domain): int
    {
        return (int) \Pimcore\Db::get()->fetchOne('SELECT COUNT(*) FROM `translations_' . $domain . '`');
    }

    /**
     * @return list<string>
     */
    private function translationTables(): array
    {
        $tables = array_values(array_filter(
            \Pimcore\Db::get()->fetchFirstColumn('SHOW TABLES'),
            static fn (string $table): bool => str_starts_with($table, 'translations_'),
        ));
        sort($tables);

        return $tables;
    }

    private function inRolledBackTransaction(\Closure $work): void
    {
        $db = \Pimcore\Db::get();
        $db->beginTransaction();

        try {
            $work();
        } finally {
            $db->rollBack();
        }
    }

    private function removeFixtures(): void
    {
        $db = \Pimcore\Db::get();

        foreach (['messages' => [self::KEY, self::SLASH_KEY, self::EMPTY_KEY, 'PdSec/http://created', 'PdSecImportedKey'], 'admin' => [self::ADMIN_KEY]] as $domain => $keys) {
            foreach ($keys as $key) {
                $db->executeStatement('DELETE FROM `translations_' . $domain . '` WHERE `key` = ?', [$key]);
            }
        }

        foreach ($this->translationTables() as $table) {
            if (!in_array($table, $this->tablesBefore, true) && [] !== $this->tablesBefore) {
                $db->executeStatement('DROP TABLE IF EXISTS ' . $db->quoteIdentifier($table));
            }
        }

        $this->deleteUserByName(self::EDITOR);
        $this->deleteAssetByPath('/' . self::ROOT_KEY . 'Assets');

        foreach ([self::ROOT_KEY, self::ROOT_KEY . 'Outside'] as $key) {
            $document = \Pimcore\Model\Document::getByPath('/' . $key);

            if ($document instanceof \Pimcore\Model\Document) {
                $document->delete();
            }
        }
    }
}
