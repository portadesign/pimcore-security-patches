<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests;

#[\PHPUnit\Framework\Attributes\Group('CVE-2026-45703')]
final class WordExportViewPermissionTest extends \PHPUnit\Framework\TestCase
{
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\AdminUserSession;
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\LocalizedObjectFixture;
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\RegionalLanguage;
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\TempFileWatch;
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\ReleasesProfilerData;

    private const USERNAME = 'pd-sec-wordexport-user';

    private const PAGE_KEY = 'pd-sec-wordexport-page';

    private const SECOND_PAGE_KEY = 'pd-sec-wordexport-page-2';

    private const PAGE_TITLE = 'pd-sec-wordexport-title';

    private const SECOND_USERNAME = 'pd-sec-wordexport-other';

    private const EXPORT_ID = 'pdsecwordexport';

    private const OBJECT_FOLDER = 'pd-sec-wordexport-objects';

    private const OBJECT_EN = 'pd-sec-heading-english';

    private const OBJECT_DE = 'pd-sec-heading-german';

    private \Pimcore\Model\User $other;

    private \Pimcore\Model\DataObject\Folder $objectFolder;

    private \Pimcore\Model\DataObject\Concrete $object;

    private \Pimcore\Model\User $user;

    private \Pimcore\Model\Document\Page $page;

    private \Pimcore\Model\Document\Page $secondPage;

    public static function setUpBeforeClass(): void
    {
        self::createLocalizedClass();
    }

    protected function setUp(): void
    {
        $this->removeFixtures();

        $this->page = $this->createPage(self::PAGE_KEY);
        $this->secondPage = $this->createPage(self::SECOND_PAGE_KEY);

        $this->user = \Pimcore\Model\User::create([
            'parentId' => 0,
            'name' => self::USERNAME,
            'password' => password_hash(bin2hex(random_bytes(16)), PASSWORD_DEFAULT),
            'active' => true,
            'admin' => false,
        ]);
        $this->user->setPermissions(['word_export', 'documents', 'objects']);
        $this->user->save();

        $this->other = \Pimcore\Model\User::create([
            'parentId' => 0,
            'name' => self::SECOND_USERNAME,
            'password' => password_hash(bin2hex(random_bytes(16)), PASSWORD_DEFAULT),
            'active' => true,
            'admin' => false,
        ]);
        $this->other->setPermissions(['word_export', 'documents', 'objects']);
        $this->other->save();

        $this->objectFolder = $this->createObjectFolder(self::OBJECT_FOLDER);
        $this->object = $this->createLocalizedObject($this->objectFolder, 'localized', self::OBJECT_EN, self::OBJECT_DE);

        $this->authenticate($this->user);
    }

    protected function tearDown(): void
    {
        $this->authenticate(null);
        $this->restoreValidLanguages();
        $this->removeFixtures();
        $this->releaseProfilerData();
    }

    public function testElementWithoutViewPermissionIsNotExported(): void
    {
        $response = $this->export([['type' => 'document', 'id' => $this->page->getId()]]);

        $this->assertSame(200, $response->getStatusCode());
        $this->assertSame('', $this->exportedHtml());
    }

    public function testElementWithViewPermissionIsExported(): void
    {
        $this->grantView($this->page);

        $response = $this->export([['type' => 'document', 'id' => $this->page->getId()]]);

        $this->assertSame(200, $response->getStatusCode());
        $html = $this->exportedHtml();
        $this->assertStringContainsString('(ID: ' . $this->page->getId() . ')', $html);
        $this->assertStringContainsString(self::PAGE_TITLE, $html);
        $this->assertStringContainsString(\Portadesign\PimcoreSecurityPatches\Tests\Support\WordExportProbeController::BODY, $html);
    }

    public function testForbiddenElementIsSkippedAndPermittedElementIsExported(): void
    {
        $this->grantView($this->secondPage);

        $response = $this->export([
            ['type' => 'document', 'id' => $this->page->getId()],
            ['type' => 'document', 'id' => $this->secondPage->getId()],
        ]);

        $this->assertSame(200, $response->getStatusCode());
        $html = $this->exportedHtml();
        $this->assertStringContainsString('(ID: ' . $this->secondPage->getId() . ')', $html);
        $this->assertStringNotContainsString('(ID: ' . $this->page->getId() . ')', $html);
    }

    public function testUnknownElementIsSkipped(): void
    {
        $response = $this->export([['type' => 'document', 'id' => 0]]);

        $this->assertSame(200, $response->getStatusCode());
        $this->assertSame('', $this->exportedHtml());
    }

    public function testUserWithoutWordExportPermissionIsDenied(): void
    {
        $this->user->setPermissions(['documents']);
        $this->user->save();
        $this->authenticate($this->user);

        $this->expectException(\Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException::class);

        $this->export([['type' => 'document', 'id' => $this->page->getId()]]);
    }

    public function testExportFileIsStoredPerUser(): void
    {
        $this->grantView($this->page);

        $this->export([['type' => 'document', 'id' => $this->page->getId()]]);

        $this->assertFileExists($this->userExportFile($this->user, self::EXPORT_ID));
        $this->assertFileDoesNotExist(PIMCORE_SYSTEM_TEMP_DIRECTORY . DIRECTORY_SEPARATOR . self::EXPORT_ID . '.html');
    }

    public function testOwnExportCanBeDownloadedOnceAndIsDeleted(): void
    {
        $this->grantView($this->page);
        $this->export([['type' => 'document', 'id' => $this->page->getId()]]);

        $response = $this->controller()->wordExportDownloadAction(new \Symfony\Component\HttpFoundation\Request(query: ['id' => self::EXPORT_ID]));

        $this->assertSame(200, $response->getStatusCode());
        $this->assertStringContainsString('(ID: ' . $this->page->getId() . ')', (string) $response->getContent());
        $this->assertSame([], $this->exportFiles($this->user, self::EXPORT_ID));
    }

    public function testAnotherUserCannotDownloadOrDeleteAnExport(): void
    {
        $this->grantView($this->page);
        $this->export([['type' => 'document', 'id' => $this->page->getId()]]);
        $before = $this->exportedHtml();
        $this->assertStringContainsString('(ID: ' . $this->page->getId() . ')', $before);

        $status = $this->downloadAs($this->other, self::EXPORT_ID);

        $this->assertSame(404, $status);
        $this->assertSame($before, $this->exportedHtml($this->user));
    }

    public function testAnotherUserAppendingToTheSameIdLeavesTheFirstExportUntouched(): void
    {
        $this->grantView($this->page);
        $this->export([['type' => 'document', 'id' => $this->page->getId()]]);
        $before = $this->exportedHtml();
        $this->assertStringContainsString('(ID: ' . $this->page->getId() . ')', $before);

        $this->grantView($this->secondPage, $this->other);
        $status = $this->exportAs($this->other, [['type' => 'document', 'id' => $this->secondPage->getId()]]);

        $this->assertSame(200, $status);
        $this->assertSame($before, $this->exportedHtml($this->user));
        $otherHtml = $this->exportedHtml($this->other);
        $this->assertStringContainsString('(ID: ' . $this->secondPage->getId() . ')', $otherHtml);
        $this->assertStringNotContainsString('(ID: ' . $this->page->getId() . ')', $otherHtml);
    }

    /**
     * @return array<string, array{mixed}>
     */
    public static function invalidIdProvider(): array
    {
        return [
            'parent traversal' => ['../pdsecwordexportx'],
            'slash' => ['pdsecdir/x'],
            'upper case' => ['A1'],
            'empty' => [''],
            'array' => [['pdsecwordexport']],
            'trailing newline' => ["pdsecwordexportabc\n"],
            'underscore' => ['pdsec_wordexport'],
            'dots' => ['..'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('invalidIdProvider')]
    public function testInvalidExportIdIsRejectedOnExport(mixed $id): void
    {
        $this->grantView($this->page);
        $existing = $this->exportFilesUnderTemp();

        $status = $this->exportAs($this->user, [['type' => 'document', 'id' => $this->page->getId()]], $id);

        $created = $this->removeNewExportFiles($existing);

        $this->assertSame(400, $status);
        $this->assertSame([], $created);
        $this->assertFileDoesNotExist(PIMCORE_SYSTEM_TEMP_DIRECTORY . '/../pdsecwordexportx.html');
        $this->assertDirectoryDoesNotExist(PIMCORE_SYSTEM_TEMP_DIRECTORY . '/pdsecdir');
        $this->assertSame([], $this->exportFiles($this->user, self::EXPORT_ID));
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('invalidIdProvider')]
    public function testInvalidExportIdIsRejectedOnDownload(mixed $id): void
    {
        $decoy = PIMCORE_SYSTEM_TEMP_DIRECTORY . '/../pdsecwordexportx.html';
        file_put_contents($decoy, 'pd-sec-decoy');

        try {
            $status = $this->downloadAs($this->user, $id);

            $this->assertSame(400, $status);
            $this->assertSame('pd-sec-decoy', file_get_contents($decoy));
        } finally {
            @unlink($decoy);
        }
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
    public function testObjectIsExportedOnlyInAViewableLanguage(?string $lView, string $source, bool $exported): void
    {
        $this->user->setWorkspacesObject([$this->objectWorkspace($this->objectFolder, 'view,list', lView: $lView)]);
        $this->user->save();
        $this->authenticate($this->user);

        $response = $this->export([['type' => 'object', 'id' => $this->object->getId()]], $source);

        $this->assertSame(200, $response->getStatusCode());
        $html = $this->exportedHtml();
        if (!$exported) {
            $this->assertSame('', $html);

            return;
        }

        $this->assertStringContainsString('(ID: ' . $this->object->getId() . ')', $html);
        $this->assertStringContainsString('en' === $source ? self::OBJECT_EN : self::OBJECT_DE, $html);
    }

    /**
     * @return array<string, array{string, bool}>
     */
    public static function validRegionalViewProvider(): array
    {
        return [
            'primary language only in lView' => ['de', false],
            'exact regional language in lView' => ['de_AT', true],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('validRegionalViewProvider')]
    public function testValidRegionalSourceLanguageIsNotWidenedToThePrimaryLanguage(string $lView, bool $exported): void
    {
        $marker = 'pd-sec-regional-marker';
        $this->addValidLanguage('de_AT');
        \Pimcore\Model\DataObject\ClassDefinition::getByName('PdSecLocalizedHost')->save();
        $this->object->setHeading($marker, 'de_AT');
        $this->object->save();
        $this->user->setWorkspacesObject([$this->objectWorkspace($this->objectFolder, 'view,list', lView: $lView)]);
        $this->user->save();
        $this->authenticate($this->user);

        $response = $this->export([['type' => 'object', 'id' => $this->object->getId()]], 'de-AT');

        $this->assertSame(200, $response->getStatusCode());
        $html = $this->exportedHtml();
        $this->assertSame($exported, str_contains($html, $marker));
        $this->assertStringNotContainsString(self::OBJECT_DE, $html);
    }

    /**
     * @param list<array{type: string, id: int}> $elements
     */
    private function export(array $elements, string $source = 'en'): \Symfony\Component\HttpFoundation\JsonResponse
    {
        $request = new \Symfony\Component\HttpFoundation\Request(request: [
            'id' => self::EXPORT_ID,
            'data' => json_encode($elements, JSON_THROW_ON_ERROR),
            'source' => $source,
        ]);
        $request->setMethod('POST');

        return $this->controller()->wordExportAction($request, new \Symfony\Component\Filesystem\Filesystem());
    }

    /**
     * @param list<array{type: string, id: int}> $elements
     */
    private function exportAs(\Pimcore\Model\User $user, array $elements, mixed $id = self::EXPORT_ID): int
    {
        $this->authenticate($user);

        return $this->responseStatus(fn (): \Symfony\Component\HttpFoundation\Response => $this->controller()->wordExportAction(
            new \Symfony\Component\HttpFoundation\Request(request: [
                'id' => $id,
                'data' => json_encode($elements, JSON_THROW_ON_ERROR),
                'source' => 'en',
            ]),
            new \Symfony\Component\Filesystem\Filesystem(),
        ));
    }

    private function downloadAs(\Pimcore\Model\User $user, mixed $id): int
    {
        $this->authenticate($user);

        return $this->responseStatus(fn (): \Symfony\Component\HttpFoundation\Response => $this->controller()->wordExportDownloadAction(
            new \Symfony\Component\HttpFoundation\Request(query: ['id' => $id]),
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

    private function controller(): \Pimcore\Bundle\WordExportBundle\Controller\TranslationController
    {
        $container = \Pimcore::getContainer();

        if ($container->has(\Pimcore\Bundle\WordExportBundle\Controller\TranslationController::class)) {
            return $container->get(\Pimcore\Bundle\WordExportBundle\Controller\TranslationController::class);
        }

        $controller = new \Pimcore\Bundle\WordExportBundle\Controller\TranslationController();
        $controller->setContainer($container);
        $controller->setTokenResolver($container->get(\Pimcore\Security\User\TokenStorageUserResolver::class));
        $controller->setPimcoreSerializer($container->get(\Pimcore\Serializer\Serializer::class));

        return $controller;
    }

    private function exportedHtml(?\Pimcore\Model\User $user = null): string
    {
        $user ??= $this->user;
        $content = '';
        foreach ($this->exportFiles($user, self::EXPORT_ID) as $file) {
            $content .= (string) file_get_contents($file);
        }

        return $content;
    }

    /**
     * @return list<string>
     */
    private function exportFiles(\Pimcore\Model\User $user, string $id): array
    {
        return array_values(array_filter(
            [$this->userExportFile($user, $id), PIMCORE_SYSTEM_TEMP_DIRECTORY . DIRECTORY_SEPARATOR . $id . '.html'],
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
            $files = [...$files, ...(glob(PIMCORE_SYSTEM_TEMP_DIRECTORY . '/' . $user->getId() . '_*.html') ?: [])];
        }

        return $files;
    }

    private function userExportFile(\Pimcore\Model\User $user, string $id): string
    {
        return PIMCORE_SYSTEM_TEMP_DIRECTORY . DIRECTORY_SEPARATOR . $user->getId() . '_' . $id . '.html';
    }

    private function createPage(string $key): \Pimcore\Model\Document\Page
    {
        $page = new \Pimcore\Model\Document\Page();
        $page->setParentId(1);
        $page->setKey($key);
        $page->setTitle(self::PAGE_TITLE);
        $page->setController(\Portadesign\PimcoreSecurityPatches\Tests\Support\WordExportProbeController::class . '::renderAction');
        $page->setPublished(true);
        $page->save();

        return $page;
    }

    private function grantView(\Pimcore\Model\Document $document, ?\Pimcore\Model\User $user = null): void
    {
        $user ??= $this->user;
        $workspace = new \Pimcore\Model\User\Workspace\Document();
        $workspace->setCid($document->getId());
        $workspace->setCpath($document->getRealFullPath());
        $workspace->setView(true);

        $user->setWorkspacesDocument([$workspace]);
        $user->save();
        $this->authenticate($user);
    }

    private function removeFixtures(): void
    {
        foreach (scandir(PIMCORE_SYSTEM_TEMP_DIRECTORY) ?: [] as $stale) {
            if (1 === preg_match('/^(\d+_)?pdsec[a-z0-9_]*\n?\.html\z/', $stale)) {
                @unlink(PIMCORE_SYSTEM_TEMP_DIRECTORY . '/' . $stale);
            }
        }

        foreach (['pdsecwordexport', 'pdsecwordexportother'] as $id) {
            @unlink(PIMCORE_SYSTEM_TEMP_DIRECTORY . DIRECTORY_SEPARATOR . $id . '.html');
            foreach ([self::USERNAME, self::SECOND_USERNAME] as $name) {
                $user = \Pimcore\Model\User::getByName($name);
                if ($user instanceof \Pimcore\Model\User) {
                    @unlink($this->userExportFile($user, $id));
                }
            }
        }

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
