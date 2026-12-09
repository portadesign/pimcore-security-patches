<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests;

#[\PHPUnit\Framework\Attributes\Group('PD-2026-013')]
final class XliffPermissionTest extends \PHPUnit\Framework\TestCase
{
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\AdminUserSession;
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\LocalizedObjectFixture;
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\RegionalLanguage;
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\TempFileWatch;
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\ReleasesProfilerData;
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\HostResidueGuard;

    private const USERNAME = 'pd-sec-xliff-user';

    private const SECOND_USERNAME = 'pd-sec-xliff-other';

    private const PAGE_KEY = 'pd-sec-xliff-page';

    private const SECOND_PAGE_KEY = 'pd-sec-xliff-page-2';

    private const PAGE_TITLE = 'pd-sec-xliff-title';

    private const SECOND_PAGE_TITLE = 'pd-sec-xliff-title-2';

    private const NEW_TITLE = 'pd-sec-xliff-imported-title';

    private const OBJECT_FOLDER = 'pd-sec-xliff-objects';

    private const OBJECT_EN = 'pd-sec-xliff-heading-en';

    private const OBJECT_DE = 'pd-sec-xliff-heading-de';

    private const NEW_HEADING = 'pd-sec-xliff-imported-heading';

    private const EXPORT_ID = 'pdsecxliffexport';

    private const OUTSIDE_ID = 'pdsecxliffoutside';

    private \Pimcore\Model\User $user;

    private \Pimcore\Model\User $other;

    private \Pimcore\Model\Document\Page $page;

    private \Pimcore\Model\Document\Page $secondPage;

    private \Pimcore\Model\DataObject\Folder $objectFolder;

    private \Pimcore\Model\DataObject\Concrete $object;

    /**
     * @var list<string>
     */
    private array $importIds = [];

    public static function setUpBeforeClass(): void
    {
        self::createLocalizedClass();
    }

    protected function setUp(): void
    {
        $this->removeFixtures();

        $this->page = $this->createPage(self::PAGE_KEY, self::PAGE_TITLE, true);
        $this->secondPage = $this->createPage(self::SECOND_PAGE_KEY, self::SECOND_PAGE_TITLE, true);

        $this->user = $this->createUser(self::USERNAME);
        $this->other = $this->createUser(self::SECOND_USERNAME);

        $this->objectFolder = $this->createObjectFolder(self::OBJECT_FOLDER);
        $this->object = $this->createLocalizedObject($this->objectFolder, 'localized', self::OBJECT_EN, self::OBJECT_DE);

        $this->authenticate($this->user);
    }

    protected function tearDown(): void
    {
        $this->authenticate(null);
        $_FILES = [];
        $this->restoreValidLanguages();
        $this->removeFixtures();
        $this->releaseProfilerData();
    }

    public function testMissingElementIdIsSkippedOnExport(): void
    {
        $this->grantDocuments([[$this->page, 'view,list']]);

        $status = $this->export([['type' => 'document', 'id' => 0], ['type' => 'document', 'id' => $this->page->getId()]]);

        $this->assertSame(200, $status);
        $this->assertSame(['document-' . $this->page->getId()], $this->exportedOriginals($this->user));
    }

    public function testUnpublishedViewableDocumentIsExported(): void
    {
        $this->page->setPublished(false);
        $this->page->save();
        $this->grantDocuments([[$this->page, 'view,list']]);

        $status = $this->export([['type' => 'document', 'id' => $this->page->getId()]]);

        $this->assertSame(200, $status);
        $this->assertSame(['document-' . $this->page->getId()], $this->exportedOriginals($this->user));
        $this->assertStringContainsString(self::PAGE_TITLE, $this->exportedXml($this->user));
    }

    public function testExportFileIsStoredPerUser(): void
    {
        $this->grantDocuments([[$this->page, 'view,list']]);

        $this->export([['type' => 'document', 'id' => $this->page->getId()]]);

        $this->assertFileExists($this->userFile($this->user, self::EXPORT_ID, 'xliff'));
        $this->assertFileDoesNotExist(PIMCORE_SYSTEM_TEMP_DIRECTORY . '/' . self::EXPORT_ID . '.xliff');
    }

    /**
     * @return array<string, array{?string, string, bool}>
     */
    public static function objectLanguageProvider(): array
    {
        return [
            'source outside lView' => ['de', 'en', false],
            'source inside lView' => ['de', 'de', true],
            'regional source normalised to the language' => ['de', 'de-AT', true],
            'regional source outside lView' => ['en', 'de-AT', false],
            'no language restriction' => [null, 'en', true],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('objectLanguageProvider')]
    public function testObjectIsExportedOnlyInAViewableSourceLanguage(?string $lView, string $source, bool $exported): void
    {
        $this->user->setWorkspacesObject([$this->objectWorkspace($this->objectFolder, 'view,list', lView: $lView)]);
        $this->user->save();
        $this->authenticate($this->user);

        $status = $this->export([['type' => 'object', 'id' => $this->object->getId()]], $source, 'en' === $source ? 'de' : 'en');

        $this->assertSame(200, $status);
        $this->assertSame($exported ? ['object-' . $this->object->getId()] : [], $this->exportedOriginals($this->user));
    }

    /**
     * @return array<string, array{string, int}>
     */
    public static function validRegionalSourceProvider(): array
    {
        return [
            'exact regional language in lView' => ['de_AT', 1],
            'primary language only in lView' => ['de', 0],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('validRegionalSourceProvider')]
    public function testValidRegionalSourceLanguageFollowsLViewExactly(string $lView, int $exportedItems): void
    {
        $this->addValidLanguage('de_AT');
        $this->user->setWorkspacesObject([$this->objectWorkspace($this->objectFolder, 'view,list', lView: $lView)]);
        $this->user->save();
        $this->authenticate($this->user);
        $spy = new class() implements \Pimcore\Translation\ExportService\ExportServiceInterface {
            public int $items = -1;

            public function exportTranslationItems(\Pimcore\Translation\TranslationItemCollection\TranslationItemCollection $translationItems, string $sourceLanguage, array $targetLanguages, ?string $exportId = null): string
            {
                $this->items = count($translationItems->getItems());

                return '';
            }

            public function getTranslationExporter(): \Pimcore\Translation\ExportService\Exporter\ExporterInterface
            {
                throw new \LogicException('not used');
            }
        };

        $response = $this->controller()->xliffExportAction(
            new \Symfony\Component\HttpFoundation\Request(request: ['id' => self::EXPORT_ID, 'data' => $this->elementsJson([['type' => 'object', 'id' => $this->object->getId()]]), 'source' => 'de-AT', 'target' => 'en']),
            $spy,
        );

        $this->assertSame(200, $response->getStatusCode());
        $this->assertSame($exportedItems, $spy->items);
    }

    public function testOwnExportCanBeDownloaded(): void
    {
        $this->grantDocuments([[$this->page, 'view,list']]);
        $this->export([['type' => 'document', 'id' => $this->page->getId()]]);

        $response = $this->download($this->user, self::EXPORT_ID);

        $this->assertSame(200, $response->getStatusCode());
        $this->assertStringContainsString('original="document-' . $this->page->getId() . '"', (string) file_get_contents($response->getFile()->getPathname()));
    }

    public function testAnotherUserDownloadingAnExportIdIsNotFoundAndLeavesTheFirstUsersExportAlone(): void
    {
        $this->grantDocuments([[$this->page, 'view,list']]);
        $this->export([['type' => 'document', 'id' => $this->page->getId()]]);
        $before = $this->exportedXml($this->user);
        $this->assertStringContainsString('document-' . $this->page->getId(), $before);

        $this->authenticate($this->other);
        $status = $this->responseStatus(fn (): \Symfony\Component\HttpFoundation\Response => $this->controller()->xliffExportDownloadAction(
            new \Symfony\Component\HttpFoundation\Request(query: ['id' => self::EXPORT_ID]),
            $this->exporter(),
            $this->exportService(),
        ));

        $this->assertSame(404, $status);
        $this->assertSame($before, $this->exportedXml($this->user));
        $this->assertSame([], $this->exportFiles($this->other, self::EXPORT_ID, 'xliff'));
    }

    public function testAnotherUserExportingToTheSameIdLeavesTheFirstExportUntouched(): void
    {
        $this->grantDocuments([[$this->page, 'view,list']]);
        $this->export([['type' => 'document', 'id' => $this->page->getId()]]);
        $before = $this->exportedXml($this->user);

        $this->grantDocuments([[$this->secondPage, 'view,list']], $this->other);
        $status = $this->export([['type' => 'document', 'id' => $this->secondPage->getId()]], user: $this->other);

        $this->assertSame(200, $status);
        $this->assertSame($before, $this->exportedXml($this->user));
        $this->assertSame(['document-' . $this->secondPage->getId()], $this->exportedOriginals($this->other));
    }

    /**
     * @return array<string, array{mixed}>
     */
    public static function invalidIdProvider(): array
    {
        return [
            'parent traversal' => ['../' . self::OUTSIDE_ID],
            'slash' => ['pdsecxliffdir/x'],
            'upper case' => ['A1'],
            'empty' => [''],
            'array' => [['pdsecxliff']],
            'trailing newline' => ["pdsecxliffabc\n"],
            'underscore' => ['pdsec_xliff'],
            'dots' => ['..'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('invalidIdProvider')]
    public function testInvalidIdIsRejectedOnExport(mixed $id): void
    {
        $this->grantDocuments([[$this->page, 'view,list']]);
        $existing = $this->exportFilesUnderTemp();

        $status = $this->responseStatus(fn (): \Symfony\Component\HttpFoundation\Response => $this->controller()->xliffExportAction(
            new \Symfony\Component\HttpFoundation\Request(request: ['id' => $id, 'data' => $this->elementsJson([['type' => 'document', 'id' => $this->page->getId()]]), 'source' => 'en', 'target' => 'de']),
            $this->exportService(),
        ));

        $created = $this->removeNewExportFiles($existing);

        $this->assertSame(400, $status);
        $this->assertSame([], $created);
        $this->assertFileDoesNotExist($this->outsideFile());
        $this->assertDirectoryDoesNotExist(PIMCORE_SYSTEM_TEMP_DIRECTORY . '/pdsecxliffdir');
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('invalidIdProvider')]
    public function testInvalidIdIsRejectedOnDownloadAndLeavesFilesAlone(mixed $id): void
    {
        file_put_contents($this->outsideFile(), 'pd-sec-decoy');

        $status = $this->responseStatus(fn (): \Symfony\Component\HttpFoundation\Response => $this->controller()->xliffExportDownloadAction(
            new \Symfony\Component\HttpFoundation\Request(query: ['id' => $id]),
            $this->exporter(),
            $this->exportService(),
        ));

        $this->assertSame(400, $status);
        $this->assertSame('pd-sec-decoy', file_get_contents($this->outsideFile()));
        $this->assertDirectoryDoesNotExist(PIMCORE_SYSTEM_TEMP_DIRECTORY . '/pdsecxliffdir');
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('invalidIdProvider')]
    public function testInvalidIdIsRejectedOnImportStep(mixed $id): void
    {
        $this->grantDocuments([[$this->page, 'view,list,save,publish,settings,properties']]);
        file_put_contents($this->outsideFile(), $this->xliff('document-' . $this->page->getId(), 'settings~-~title', self::NEW_TITLE));

        $status = $this->importStep($id);

        $this->assertSame(400, $status);
        $this->assertSame(self::PAGE_TITLE, $this->reloadedPage($this->page)->getTitle());
    }

    public function testUploadedFileIsSplitIntoStepsThatCanBeImported(): void
    {
        $this->grantDocuments([[$this->page, 'view,list,publish,settings']]);
        $existing = $this->ownExportFiles();

        try {
            $response = $this->upload($this->xliff('document-' . $this->page->getId(), 'settings~-~title', self::NEW_TITLE));
            $payload = json_decode((string) $response->getContent(), true, flags: JSON_THROW_ON_ERROR);
            $id = $payload['id'];
            $this->assertIsString($id);
            $this->assertCount(1, $payload['jobs']);
            $this->assertSame(['id' => $id, 'step' => 0], $payload['jobs'][0][0]['params']);
            $this->assertSame(200, $this->importStep($id));
            $this->assertSame(self::NEW_TITLE, $this->reloadedPage($this->page)->getTitle());
        } finally {
            foreach (array_diff($this->ownExportFiles(), $existing) as $created) {
                @unlink($created);
            }
        }
    }

    public function testPublishedDocumentWithoutPublishRightIsNotImported(): void
    {
        $this->grantDocuments([[$this->page, 'view,list,save,settings']]);
        $id = $this->stageImport($this->xliff('document-' . $this->page->getId(), 'settings~-~title', self::NEW_TITLE));

        $this->assertSame(403, $this->importStep($id));
        $this->assertSame(self::PAGE_TITLE, $this->reloadedPage($this->page)->getTitle());
    }

    public function testPublishedDocumentWithPublishRightIsImported(): void
    {
        $this->grantDocuments([[$this->page, 'view,list,publish,settings']]);
        $id = $this->stageImport($this->xliff('document-' . $this->page->getId(), 'settings~-~title', self::NEW_TITLE));

        $this->assertSame(200, $this->importStep($id));
        $this->assertSame(self::NEW_TITLE, $this->reloadedPage($this->page)->getTitle());
    }

    public function testUnpublishedDocumentWithSaveRightIsImported(): void
    {
        $this->page->setPublished(false);
        $this->page->save();
        $this->grantDocuments([[$this->page, 'view,list,save,settings']]);
        $id = $this->stageImport($this->xliff('document-' . $this->page->getId(), 'settings~-~title', self::NEW_TITLE));

        $this->assertSame(200, $this->importStep($id));
        $this->assertSame(self::NEW_TITLE, $this->reloadedPage($this->page)->getTitle());
    }

    public function testUnpublishedDocumentWithoutSaveRightIsNotImported(): void
    {
        $this->page->setPublished(false);
        $this->page->save();
        $this->grantDocuments([[$this->page, 'view,list,publish,settings']]);
        $id = $this->stageImport($this->xliff('document-' . $this->page->getId(), 'settings~-~title', self::NEW_TITLE));

        $this->assertSame(403, $this->importStep($id));
        $this->assertSame(self::PAGE_TITLE, $this->reloadedPage($this->page)->getTitle());
    }

    public function testSettingsAttributeWithoutSettingsRightIsNotImported(): void
    {
        $this->grantDocuments([[$this->page, 'view,list,publish']]);
        $id = $this->stageImport($this->xliff('document-' . $this->page->getId(), 'settings~-~title', self::NEW_TITLE));

        $this->assertSame(403, $this->importStep($id));
        $this->assertSame(self::PAGE_TITLE, $this->reloadedPage($this->page)->getTitle());
    }

    public function testKeyAttributeWithoutRenameRightIsNotImported(): void
    {
        $this->grantDocuments([[$this->page, 'view,list,publish,settings']]);
        $id = $this->stageImport($this->xliff('document-' . $this->page->getId(), 'key~-~key', 'pd-sec-xliff-renamed'));

        $this->assertSame(403, $this->importStep($id));
        $this->assertSame('/' . self::PAGE_KEY, $this->reloadedPage($this->page)->getRealFullPath());
    }

    public function testKeyAttributeWithRenameRightIsImported(): void
    {
        $this->grantDocuments([[$this->page, 'view,list,publish,rename']]);
        $id = $this->stageImport($this->xliff('document-' . $this->page->getId(), 'key~-~key', 'pd-sec-xliff-renamed'));

        $this->assertSame(200, $this->importStep($id));
        $this->assertSame('/pd-sec-xliff-renamed', $this->reloadedPage($this->page)->getRealFullPath());
    }

    public function testAnotherUsersImportIdIsNotFoundAndLeavesUploadAndElementAlone(): void
    {
        $this->grantDocuments([[$this->page, 'view,list,publish,settings']], $this->other);
        $this->grantDocuments([[$this->page, 'view,list,publish,settings']]);
        $id = $this->uploadedImportId($this->xliff('document-' . $this->page->getId(), 'settings~-~title', self::NEW_TITLE));
        $file = $this->userFile($this->user, $id, 'xliff');
        $before = (string) file_get_contents($file);
        $this->assertStringContainsString(self::NEW_TITLE, $before);

        $this->authenticate($this->other);
        $this->assertSame(404, $this->importStep($id));

        $this->assertSame($before, (string) file_get_contents($file));
        $this->assertSame(self::PAGE_TITLE, $this->reloadedPage($this->page)->getTitle());

        $this->authenticate($this->user);
        $this->assertSame(200, $this->importStep($id));
        $this->assertSame(self::NEW_TITLE, $this->reloadedPage($this->page)->getTitle());
    }

    /**
     * @return array<string, array{string, int, string}>
     */
    public static function regionalTargetProvider(): array
    {
        return [
            'regional target outside lEdit' => ['en', 403, self::OBJECT_DE],
            'regional target normalised into lEdit' => ['de', 200, self::NEW_HEADING],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('regionalTargetProvider')]
    public function testObjectImportWithRegionalTargetFollowsLEdit(string $lEdit, int $status, string $heading): void
    {
        $this->user->setWorkspacesObject([$this->objectWorkspace($this->objectFolder, 'view,list,save,publish', lEdit: $lEdit)]);
        $this->user->save();
        $this->authenticate($this->user);
        $id = $this->stageImport($this->xliff('object-' . $this->object->getId(), 'localizedfield~-~heading', self::NEW_HEADING, 'de-AT'));

        $this->assertSame($status, $this->importStep($id));
        $this->assertSame($heading, $this->reloadedObject()->getHeading('de'));
    }

    /**
     * @return array<string, array{string, int}>
     */
    public static function validRegionalTargetProvider(): array
    {
        return [
            'primary language only in lEdit' => ['de', 403],
            'exact regional language in lEdit' => ['de_AT', 200],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('validRegionalTargetProvider')]
    public function testObjectImportWithValidRegionalTargetFollowsLEditExactly(string $lEdit, int $status): void
    {
        $this->addValidLanguage('de_AT');
        $this->user->setWorkspacesObject([$this->objectWorkspace($this->objectFolder, 'view,list,save,publish', lEdit: $lEdit)]);
        $this->user->save();
        $this->authenticate($this->user);
        $id = $this->stageImport($this->xliff('object-' . $this->object->getId(), 'localizedfield~-~heading', self::NEW_HEADING, 'de-AT'));

        $this->assertSame($status, $this->importStep($id));
        $this->assertSame(self::OBJECT_DE, $this->reloadedObject()->getHeading('de'));
    }

    public function testPropertyAttributeWithoutPropertiesRightIsNotImported(): void
    {
        $this->grantDocuments([[$this->page, 'view,list,publish']]);
        $id = $this->stageImport($this->xliff('document-' . $this->page->getId(), 'property~-~pd_sec_note', 'pd-sec-xliff-note'));

        $this->assertSame(403, $this->importStep($id));
        $this->assertNull($this->reloadedPage($this->page)->getProperty('pd_sec_note'));
    }

    public function testPropertyAttributeWithPropertiesRightIsImported(): void
    {
        $this->grantDocuments([[$this->page, 'view,list,publish,properties']]);
        $id = $this->stageImport($this->xliff('document-' . $this->page->getId(), 'property~-~pd_sec_note', 'pd-sec-xliff-note'));

        $this->assertSame(200, $this->importStep($id));
        $this->assertSame('pd-sec-xliff-note', $this->reloadedPage($this->page)->getProperty('pd_sec_note'));
    }

    public function testImportOfMissingElementSucceedsAndWritesNothing(): void
    {
        $this->grantDocuments([[$this->page, 'view,list,publish,settings']]);
        $id = $this->stageImport($this->xliff('document-0', 'settings~-~title', self::NEW_TITLE));

        $this->assertSame(200, $this->importStep($id));
        $this->assertSame(self::PAGE_TITLE, $this->reloadedPage($this->page)->getTitle());
        $this->assertSame(self::SECOND_PAGE_TITLE, $this->reloadedPage($this->secondPage)->getTitle());
    }

    public function testObjectImportIntoALanguageOutsideLEditIsNotImported(): void
    {
        $this->user->setWorkspacesObject([$this->objectWorkspace($this->objectFolder, 'view,list,save,publish', lEdit: 'en')]);
        $this->user->save();
        $this->authenticate($this->user);
        $id = $this->stageImport($this->xliff('object-' . $this->object->getId(), 'localizedfield~-~heading', self::NEW_HEADING, 'de'));

        $this->assertSame(403, $this->importStep($id));
        $this->assertSame(self::OBJECT_DE, $this->reloadedObject()->getHeading('de'));
    }

    public function testObjectImportIntoALanguageInsideLEditIsImported(): void
    {
        $this->user->setWorkspacesObject([$this->objectWorkspace($this->objectFolder, 'view,list,save,publish', lEdit: 'de')]);
        $this->user->save();
        $this->authenticate($this->user);
        $id = $this->stageImport($this->xliff('object-' . $this->object->getId(), 'localizedfield~-~heading', self::NEW_HEADING, 'de'));

        $this->assertSame(200, $this->importStep($id));
        $this->assertSame(self::NEW_HEADING, $this->reloadedObject()->getHeading('de'));
        $this->assertSame(self::OBJECT_EN, $this->reloadedObject()->getHeading('en'));
    }

    public function testMalformedDataEntriesAreSkippedOnExport(): void
    {
        $this->grantDocuments([[$this->page, 'view,list']]);
        $this->authenticate($this->user);

        $status = $this->responseStatus(fn (): \Symfony\Component\HttpFoundation\Response => $this->controller()->xliffExportAction(
            new \Symfony\Component\HttpFoundation\Request(request: [
                'id' => self::EXPORT_ID,
                'data' => json_encode(['scalar', 7, ['type' => 'document', 'id' => '1abc'], ['type' => 'document', 'id' => $this->page->getId()]], JSON_THROW_ON_ERROR),
                'source' => 'en',
                'target' => 'de',
            ]),
            $this->exportService(),
        ));

        $this->assertSame(200, $status);
        $this->assertSame(['document-' . $this->page->getId()], $this->exportedOriginals($this->user));
    }

    public function testExportWithoutTranslationsPermissionIsDeniedAndWritesNothing(): void
    {
        $this->grantDocuments([[$this->page, 'view,list']]);
        $this->revokeTranslations();
        $existing = $this->exportFilesUnderTemp();

        $status = $this->export([['type' => 'document', 'id' => $this->page->getId()]]);

        $this->assertSame(403, $status);
        $this->assertSame([], $this->removeNewExportFiles($existing));
    }

    public function testDownloadWithoutTranslationsPermissionIsDeniedAndKeepsTheExport(): void
    {
        $this->grantDocuments([[$this->page, 'view,list']]);
        $this->export([['type' => 'document', 'id' => $this->page->getId()]]);
        $before = $this->exportedXml($this->user);
        $this->assertStringContainsString('document-' . $this->page->getId(), $before);
        $this->revokeTranslations();

        $status = $this->responseStatus(fn (): \Symfony\Component\HttpFoundation\Response => $this->controller()->xliffExportDownloadAction(
            new \Symfony\Component\HttpFoundation\Request(query: ['id' => self::EXPORT_ID]),
            $this->exporter(),
            $this->exportService(),
        ));

        $this->assertSame(403, $status);
        $this->assertSame($before, $this->exportedXml($this->user));
    }

    public function testUploadWithoutTranslationsPermissionIsDeniedAndWritesNothing(): void
    {
        $this->revokeTranslations();
        $existing = $this->ownExportFiles();
        $before = $this->exportFilesUnderTemp();

        $status = $this->responseStatus(fn (): \Symfony\Component\HttpFoundation\Response => $this->upload($this->xliff('document-' . $this->page->getId(), 'settings~-~title', self::NEW_TITLE)));

        $this->assertSame(403, $status);
        $this->assertSame([], array_values(array_diff($this->ownExportFiles(), $existing)));
        $this->assertSame([], $this->removeNewExportFiles($before));
    }

    public function testImportStepWithoutTranslationsPermissionIsDeniedAndLeavesTheElementAlone(): void
    {
        $this->grantDocuments([[$this->page, 'view,list,publish,settings']]);
        $id = $this->stageImport($this->xliff('document-' . $this->page->getId(), 'settings~-~title', self::NEW_TITLE));
        $this->revokeTranslations();

        $this->assertSame(403, $this->importStep($id));
        $this->assertSame(self::PAGE_TITLE, $this->reloadedPage($this->page)->getTitle());
    }

    private function revokeTranslations(): void
    {
        $this->user->setPermissions(['documents', 'objects']);
        $this->user->save();
        $this->authenticate($this->user);
    }

    /**
     * @param list<array{type: string, id: int}> $elements
     */
    private function export(array $elements, string $source = 'en', string $target = 'de', ?\Pimcore\Model\User $user = null): int
    {
        $user ??= $this->user;
        $this->authenticate($user);

        return $this->responseStatus(fn (): \Symfony\Component\HttpFoundation\Response => $this->controller()->xliffExportAction(
            new \Symfony\Component\HttpFoundation\Request(request: ['id' => self::EXPORT_ID, 'data' => $this->elementsJson($elements), 'source' => $source, 'target' => $target]),
            $this->exportService(),
        ));
    }

    private function download(\Pimcore\Model\User $user, string $id): \Symfony\Component\HttpFoundation\BinaryFileResponse
    {
        $this->authenticate($user);

        return $this->controller()->xliffExportDownloadAction(
            new \Symfony\Component\HttpFoundation\Request(query: ['id' => $id]),
            $this->exporter(),
            $this->exportService(),
        );
    }

    private function stageImport(string $xml): string
    {
        $id = 'pdsecimport' . bin2hex(random_bytes(4));
        $this->importIds[] = $id;
        file_put_contents(PIMCORE_SYSTEM_TEMP_DIRECTORY . '/' . $id . '.xliff', $xml);
        file_put_contents($this->userFile($this->user, $id, 'xliff'), $xml);

        return $id;
    }

    private function upload(string $xml): \Symfony\Component\HttpFoundation\JsonResponse
    {
        $tmp = tempnam(sys_get_temp_dir(), 'pdsecxliff');
        file_put_contents($tmp, $xml);
        $_FILES = ['file' => ['tmp_name' => $tmp, 'name' => 'import.xliff', 'size' => strlen($xml), 'error' => 0, 'type' => 'application/xml']];

        try {
            return $this->controller()->xliffImportUploadAction(new \Symfony\Component\HttpFoundation\Request(), $this->importExtractor());
        } finally {
            @unlink($tmp);
            $_FILES = [];
        }
    }

    private function uploadedImportId(string $xml): string
    {
        $payload = json_decode((string) $this->upload($xml)->getContent(), true, flags: JSON_THROW_ON_ERROR);
        $this->importIds[] = $payload['id'];

        return $payload['id'];
    }

    private function importStep(mixed $id): int
    {
        return $this->responseStatus(fn (): \Symfony\Component\HttpFoundation\Response => $this->controller()->xliffImportElementAction(
            new \Symfony\Component\HttpFoundation\Request(request: ['id' => $id, 'step' => 0]),
            $this->importExtractor(),
            $this->importerService(),
        ));
    }

    private function responseStatus(\Closure $call): int
    {
        try {
            return $call()->getStatusCode();
        } catch (\Symfony\Component\HttpKernel\Exception\HttpExceptionInterface $e) {
            return $e->getStatusCode();
        } catch (\Symfony\Component\HttpFoundation\Exception\RequestExceptionInterface) {
            return 400;
        }
    }

    /**
     * @param list<array{type: string, id: int}> $elements
     */
    private function elementsJson(array $elements): string
    {
        return json_encode($elements, JSON_THROW_ON_ERROR);
    }

    private function xliff(string $original, string $unitId, string $content, string $target = 'de'): string
    {
        return '<?xml version="1.0" encoding="UTF-8"?>'
            . '<xliff version="1.2" xmlns="urn:oasis:names:tc:xliff:document:1.2">'
            . '<file original="' . $original . '" source-language="en" target-language="' . $target . '" datatype="html" tool="pimcore" category="x">'
            . '<header/><body><trans-unit id="' . $unitId . '"><source xml:lang="en">source</source><target xml:lang="' . $target . '">' . $content . '</target></trans-unit></body></file>'
            . '</xliff>';
    }

    private function exportedXml(\Pimcore\Model\User $user): string
    {
        $content = '';
        foreach ($this->exportFiles($user, self::EXPORT_ID, 'xliff') as $file) {
            $content .= (string) file_get_contents($file);
        }

        return $content;
    }

    /**
     * @return list<string>
     */
    private function exportedOriginals(\Pimcore\Model\User $user): array
    {
        preg_match_all('/original="([a-z]+-[0-9]+)"/', $this->exportedXml($user), $matches);

        return $matches[1];
    }

    /**
     * @return list<string>
     */
    private function exportFiles(\Pimcore\Model\User $user, string $id, string $extension): array
    {
        return array_values(array_filter(
            [$this->userFile($user, $id, $extension), PIMCORE_SYSTEM_TEMP_DIRECTORY . '/' . $id . '.' . $extension],
            'is_file',
        ));
    }

    /**
     * @return list<string>
     */
    private function ownExportFiles(): array
    {
        $files = [];
        foreach ([$this->user, $this->other] as $user) {
            $files = [...$files, ...(glob(PIMCORE_SYSTEM_TEMP_DIRECTORY . '/' . $user->getId() . '_*.xliff') ?: [])];
        }

        return $files;
    }

    private function userFile(\Pimcore\Model\User $user, string $id, string $extension): string
    {
        return PIMCORE_SYSTEM_TEMP_DIRECTORY . '/' . $user->getId() . '_' . $id . '.' . $extension;
    }

    private function outsideFile(): string
    {
        return PIMCORE_SYSTEM_TEMP_DIRECTORY . '/../' . self::OUTSIDE_ID . '.xliff';
    }

    private function controller(): \Pimcore\Bundle\AdminBundle\Controller\Admin\TranslationController
    {
        $container = \Pimcore::getContainer();

        $controller = new \Pimcore\Bundle\AdminBundle\Controller\Admin\TranslationController();
        $controller->setContainer($container);
        $controller->setTokenResolver($container->get(\Pimcore\Security\User\TokenStorageUserResolver::class));
        $controller->setPimcoreSerializer($container->get(\Pimcore\Serializer\Serializer::class));

        return $controller;
    }

    private function exporter(): \Pimcore\Translation\ExportService\Exporter\Xliff12Exporter
    {
        return new \Pimcore\Translation\ExportService\Exporter\Xliff12Exporter(new \Pimcore\Translation\Escaper\Xliff12Escaper());
    }

    private function exportService(): \Pimcore\Translation\ExportService\ExportService
    {
        $resolver = new class() extends \Pimcore\Document\Editable\EditableUsageResolver {
            public function __construct()
            {
            }

            public function getUsedEditableNames(\Pimcore\Model\Document\PageSnippet $document): array
            {
                return [];
            }
        };

        $extractors = new \Pimcore\Translation\ExportDataExtractorService\ExportDataExtractorService();
        $extractors->registerDataExtractor('document', new \Pimcore\Translation\ExportDataExtractorService\DataExtractor\DocumentDataExtractor($resolver));
        $extractors->registerDataExtractor('object', new \Pimcore\Translation\ExportDataExtractorService\DataExtractor\DataObjectDataExtractor());

        return new \Pimcore\Translation\ExportService\ExportService($extractors, $this->exporter());
    }

    private function importExtractor(): \Pimcore\Translation\ImportDataExtractor\Xliff12DataExtractor
    {
        return new \Pimcore\Translation\ImportDataExtractor\Xliff12DataExtractor(
            new \Pimcore\Translation\Escaper\Xliff12Escaper(),
            new \Pimcore\Translation\ImportDataExtractor\TranslationItemResolver\TranslationItemResolver(),
        );
    }

    private function importerService(): \Pimcore\Translation\ImporterService\ImporterService
    {
        $service = new \Pimcore\Translation\ImporterService\ImporterService();
        $service->registerImporter('document', new \Pimcore\Translation\ImporterService\Importer\DocumentImporter());
        $service->registerImporter('object', new \Pimcore\Translation\ImporterService\Importer\DataObjectImporter());

        return $service;
    }

    private function createUser(string $name): \Pimcore\Model\User
    {
        $user = \Pimcore\Model\User::create([
            'parentId' => 0,
            'name' => $name,
            'password' => password_hash(bin2hex(random_bytes(16)), PASSWORD_DEFAULT),
            'active' => true,
            'admin' => false,
        ]);
        $user->setPermissions(['translations', 'documents', 'objects']);
        $user->save();

        return $user;
    }

    private function createPage(string $key, string $title, bool $published): \Pimcore\Model\Document\Page
    {
        $page = new \Pimcore\Model\Document\Page();
        $page->setParentId(1);
        $page->setKey($key);
        $page->setTitle($title);
        $page->setController(\Portadesign\PimcoreSecurityPatches\Tests\Support\WordExportProbeController::class . '::renderAction');
        $page->setProperty('language', 'text', 'de', false, false);
        $page->setPublished($published);
        $page->save();

        return $page;
    }

    private function reloadedPage(\Pimcore\Model\Document\Page $page): \Pimcore\Model\Document\Page
    {
        $reloaded = \Pimcore\Model\Document\Page::getById($page->getId(), ['force' => true]);
        $this->assertInstanceOf(\Pimcore\Model\Document\Page::class, $reloaded);

        return $reloaded;
    }

    private function reloadedObject(): \Pimcore\Model\DataObject\Concrete
    {
        $reloaded = \Pimcore\Model\DataObject\Concrete::getById($this->object->getId(), ['force' => true]);
        $this->assertInstanceOf(\Pimcore\Model\DataObject\Concrete::class, $reloaded);

        return $reloaded;
    }

    /**
     * @param list<array{\Pimcore\Model\Document, string}> $rightsByDocument
     */
    private function grantDocuments(array $rightsByDocument, ?\Pimcore\Model\User $user = null): void
    {
        $user ??= $this->user;
        $workspaces = [];
        foreach ($rightsByDocument as [$document, $rights]) {
            $workspaces[] = $this->documentWorkspace($document, $rights);
        }

        $user->setWorkspacesDocument($workspaces);
        $user->save();
        $this->authenticate($user);
    }

    private function documentWorkspace(\Pimcore\Model\Document $document, string $rights): \Pimcore\Model\User\Workspace\Document
    {
        $workspace = new \Pimcore\Model\User\Workspace\Document();
        $workspace->setCid($document->getId());
        $workspace->setCpath($document->getRealFullPath());
        foreach (explode(',', $rights) as $right) {
            $workspace->{'set' . ucfirst($right)}(true);
        }

        return $workspace;
    }

    private function removeFixtures(): void
    {
        $ids = [self::EXPORT_ID, ...$this->importIds];
        $this->importIds = [];
        foreach ([self::USERNAME, self::SECOND_USERNAME] as $name) {
            $user = \Pimcore\Model\User::getByName($name);
            foreach ($ids as $id) {
                @unlink(PIMCORE_SYSTEM_TEMP_DIRECTORY . '/' . $id . '.xliff');
                if ($user instanceof \Pimcore\Model\User) {
                    @unlink($this->userFile($user, $id, 'xliff'));
                }
            }
        }
        @unlink($this->outsideFile());
        foreach (scandir(PIMCORE_SYSTEM_TEMP_DIRECTORY) ?: [] as $stale) {
            if (1 === preg_match('/^(\d+_)?pdsec[a-z0-9_]*\n?\.xliff\z/', $stale)) {
                @unlink(PIMCORE_SYSTEM_TEMP_DIRECTORY . '/' . $stale);
            }
        }
        foreach (['.xliff', 'A1.xliff'] as $leftover) {
            @unlink(PIMCORE_SYSTEM_TEMP_DIRECTORY . '/' . $leftover);
        }
        (new \Symfony\Component\Filesystem\Filesystem())->remove(PIMCORE_SYSTEM_TEMP_DIRECTORY . '/pdsecxliffdir');

        try {
            $this->deleteUserByName(self::USERNAME);
        } finally {
            try {
                $this->deleteUserByName(self::SECOND_USERNAME);
            } finally {
                try {
                    $this->deleteObjectFolderByKey(self::OBJECT_FOLDER);
                } finally {
                    try {
                        $this->deleteDocumentByKey(self::PAGE_KEY);
                        $this->deleteDocumentByKey('pd-sec-xliff-renamed');
                    } finally {
                        $this->deleteDocumentByKey(self::SECOND_PAGE_KEY);
                    }
                }
            }
        }
    }

    private function deleteDocumentByKey(string $key): void
    {
        $page = \Pimcore\Model\Document::getByPath('/' . $key);

        if ($page instanceof \Pimcore\Model\Document) {
            $page->delete();
        }
    }
}
