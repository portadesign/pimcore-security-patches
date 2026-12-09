<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests;

#[\PHPUnit\Framework\Attributes\Group('CVE-2026-45703')]
final class TranslationExportViewPermissionTest extends \PHPUnit\Framework\TestCase
{
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\AdminUserSession;
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\HostResidueGuard;
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\LocalizedObjectFixture;
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\RegionalLanguage;
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\TempFileWatch;
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\ReleasesProfilerData;

    private const USERNAME = 'pd-sec-export-user';

    private const ADMIN_USERNAME = 'pd-sec-export-admin';

    private const OTHER_USERNAME = 'pd-sec-export-other';

    private const OBJECT_FOLDER = 'pd-sec-export-objects';

    private const OBJECT_EN = 'pd-sec-export-heading-english';

    private const OBJECT_DE = 'pd-sec-export-heading-german';

    private const ROOT_KEY = 'pd-sec-export-root';

    private const VISIBLE_KEY = 'pd-sec-export-visible';

    private const HIDDEN_KEY = 'pd-sec-export-hidden';

    private const VISIBLE_TITLE = 'pd-sec-export-visible-title';

    private const HIDDEN_TITLE = 'pd-sec-export-hidden-title';

    private const WORD_EXPORT_ID = 'pdsecwordexport';

    private const XLIFF_EXPORT_ID = 'pdsecxliffexport';

    private const OUTSIDE_KEY = 'pd-sec-export-outside';

    private \Pimcore\Model\User $user;

    private \Pimcore\Model\User $admin;

    private \Pimcore\Model\User $other;

    private \Pimcore\Model\DataObject\Folder $objectFolder;

    private \Pimcore\Model\DataObject\Concrete $object;

    private \Pimcore\Model\Document\Page $root;

    private \Pimcore\Model\Document\Page $visible;

    private \Pimcore\Model\Document\Page $hidden;

    private \Pimcore\Model\Document\Page $outside;

    /**
     * @var array<int, \Pimcore\Model\User\Workspace\Document>
     */
    private array $workspaces = [];

    public static function setUpBeforeClass(): void
    {
        self::createLocalizedClass();
    }

    protected function setUp(): void
    {
        $this->removeFixtures();
        $this->workspaces = [];

        $this->root = $this->createPage(1, self::ROOT_KEY, self::VISIBLE_TITLE);
        $this->visible = $this->createPage($this->root->getId(), self::VISIBLE_KEY, self::VISIBLE_TITLE);
        $this->hidden = $this->createPage($this->root->getId(), self::HIDDEN_KEY, self::HIDDEN_TITLE);
        $this->outside = $this->createPage(1, self::OUTSIDE_KEY, self::HIDDEN_TITLE);

        $this->user = $this->createUser(self::USERNAME, false);
        $this->admin = $this->createUser(self::ADMIN_USERNAME, true);
        $this->other = $this->createUser(self::OTHER_USERNAME, false);
        $this->objectFolder = $this->createObjectFolder(self::OBJECT_FOLDER);
        $this->object = $this->createLocalizedObject($this->objectFolder, 'localized', self::OBJECT_EN, self::OBJECT_DE);
        $this->grantView([$this->visible]);
    }

    protected function tearDown(): void
    {
        $this->authenticate(null);
        $this->restoreValidLanguages();
        $this->removeFixtures();
        $this->releaseProfilerData();
    }

    public function testWordExportOfNonViewablePageIsDeniedAndWritesNothing(): void
    {
        try {
            $this->wordExport([$this->hidden]);
            $this->fail('Export of a page without view permission was accepted.');
        } catch (\Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException) {
        }

        $this->assertSame('', $this->wordExportContent());
    }

    public function testWordExportMixingViewableAndNonViewablePageIsDeniedAndWritesNothing(): void
    {
        try {
            $this->wordExport([$this->visible, $this->hidden]);
            $this->fail('Export containing a page without view permission was accepted.');
        } catch (\Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException) {
        }

        $this->assertSame('', $this->wordExportContent());
    }

    public function testWordExportSkipsUnknownElement(): void
    {
        $response = $this->wordExport([$this->visible], [['type' => 'document', 'id' => 0]]);

        $this->assertSame(200, $response->getStatusCode());
        $html = $this->wordExportContent();
        $this->assertStringContainsString('(ID: ' . $this->visible->getId() . ')', $html);
        $this->assertSame(1, substr_count($html, 'element-headline'));
    }

    public function testControlWordExportOfViewablePageContainsPage(): void
    {
        $response = $this->wordExport([$this->visible]);

        $this->assertSame(200, $response->getStatusCode());
        $html = $this->wordExportContent();
        $this->assertStringContainsString('(ID: ' . $this->visible->getId() . ')', $html);
        $this->assertStringContainsString(self::VISIBLE_TITLE, $html);
        $this->assertStringContainsString(\Portadesign\PimcoreSecurityPatches\Tests\Support\WordExportProbeController::BODY, $html);
    }

    public function testControlAdminWordExportContainsEveryPage(): void
    {
        $this->authenticate($this->admin);

        $response = $this->wordExport([$this->visible, $this->hidden]);

        $this->assertSame(200, $response->getStatusCode());
        $html = $this->wordExportContent($this->admin);
        $this->assertStringContainsString('(ID: ' . $this->visible->getId() . ')', $html);
        $this->assertStringContainsString('(ID: ' . $this->hidden->getId() . ')', $html);
        $this->assertStringContainsString(self::HIDDEN_TITLE, $html);
    }

    public function testXliffExportOfNonViewablePageIsDeniedAndDoesNotLeakTitle(): void
    {
        try {
            $this->xliffExport([$this->hidden]);
            $this->fail('Export of a page without view permission was accepted.');
        } catch (\Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException) {
        }

        $this->assertStringNotContainsString(self::HIDDEN_TITLE, $this->xliffContent());
    }

    public function testXliffExportMixingViewableAndNonViewablePageIsDeniedAndWritesNothing(): void
    {
        try {
            $this->xliffExport([$this->visible, $this->hidden]);
            $this->fail('Export containing a page without view permission was accepted.');
        } catch (\Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException) {
        }

        $xliff = $this->xliffContent();
        $this->assertStringNotContainsString(self::HIDDEN_TITLE, $xliff);
        $this->assertStringNotContainsString(self::VISIBLE_TITLE, $xliff);
    }

    public function testXliffExportSkipsUnknownElement(): void
    {
        $response = $this->xliffExport([$this->visible], [['type' => 'document', 'id' => 0]]);

        $this->assertSame(200, $response->getStatusCode());
        $this->assertStringContainsString(self::VISIBLE_TITLE, $this->xliffContent());
    }

    public function testControlXliffExportOfViewablePageContainsTitle(): void
    {
        $response = $this->xliffExport([$this->visible]);

        $this->assertSame(200, $response->getStatusCode());
        $xliff = $this->xliffContent();
        $this->assertStringContainsString(self::VISIBLE_TITLE, $xliff);
        $this->assertStringNotContainsString(self::HIDDEN_TITLE, $xliff);
    }

    public function testControlAdminXliffExportContainsEveryTitle(): void
    {
        $this->authenticate($this->admin);

        $response = $this->xliffExport([$this->visible, $this->hidden]);

        $this->assertSame(200, $response->getStatusCode());
        $xliff = $this->xliffContent($this->admin);
        $this->assertStringContainsString(self::VISIBLE_TITLE, $xliff);
        $this->assertStringContainsString(self::HIDDEN_TITLE, $xliff);
    }

    public function testJobsOmitNonViewableChild(): void
    {
        $this->grantView([$this->root, $this->visible]);
        $this->denyView($this->hidden);

        $ids = $this->jobElementIds([['type' => 'document', 'id' => $this->root->getId(), 'children' => true, 'relations' => false]]);

        $this->assertSame($this->sorted([$this->root->getId(), $this->visible->getId()]), $ids);
    }

    public function testJobsOmitNonViewableDependencyOfRequestedElement(): void
    {
        $this->grantView([$this->visible, $this->root]);
        $this->root->setProperty('pd-sec-export-dependency', 'document', $this->outside, false, false);
        $this->root->save();

        $ids = $this->jobElementIds([['type' => 'document', 'id' => $this->root->getId(), 'children' => false, 'relations' => true]]);

        $this->assertSame([$this->root->getId()], $ids);
    }

    public function testJobsOmitNonViewableRequestedElementAndItsDependencies(): void
    {
        $this->denyView($this->hidden);
        $this->hidden->setProperty('pd-sec-export-dependency', 'document', $this->visible, false, false);
        $this->hidden->save();

        $ids = $this->jobElementIds([['type' => 'document', 'id' => $this->hidden->getId(), 'children' => false, 'relations' => true]]);

        $this->assertSame([], $ids);
    }

    public function testJobsOmitNonViewableDependencyOfChild(): void
    {
        $this->grantView([$this->root, $this->visible]);
        $this->denyView($this->hidden);
        $this->visible->setProperty('pd-sec-export-dependency', 'document', $this->outside, false, false);
        $this->visible->save();

        $ids = $this->jobElementIds([['type' => 'document', 'id' => $this->root->getId(), 'children' => true, 'relations' => true]]);

        $this->assertSame($this->sorted([$this->root->getId(), $this->visible->getId()]), $ids);
    }

    public function testJobsKeepOnlyViewableChildrenAndDependencies(): void
    {
        $this->grantView([$this->root, $this->outside]);
        $this->root->setProperty('pd-sec-export-dependency', 'document', $this->outside, false, false);
        $this->root->save();

        $ids = $this->jobElementIds([['type' => 'document', 'id' => $this->root->getId(), 'children' => true, 'relations' => true]]);

        $this->assertSame(
            $this->sorted([$this->root->getId(), $this->visible->getId(), $this->hidden->getId(), $this->outside->getId()]),
            $ids,
        );
    }

    public function testControlAdminJobsListEveryChild(): void
    {
        $this->authenticate($this->admin);

        $ids = $this->jobElementIds([['type' => 'document', 'id' => $this->root->getId(), 'children' => true, 'relations' => false]]);

        $this->assertSame(
            $this->sorted([$this->root->getId(), $this->visible->getId(), $this->hidden->getId()]),
            $ids,
        );
    }

    public function testWordExportWithoutTranslationsPermissionIsDeniedAndWritesNothing(): void
    {
        $this->revokeTranslations();
        $existing = $this->exportFilesUnderTemp();

        try {
            $this->wordExport([$this->visible]);
            $this->fail('Word export without the translations permission was accepted.');
        } catch (\Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException) {
        }

        $this->assertSame([], $this->removeNewExportFiles($existing));
    }

    public function testWordExportDownloadWithoutTranslationsPermissionIsDeniedAndKeepsTheFile(): void
    {
        $this->wordExport([$this->visible]);
        $before = $this->wordExportContent();
        $this->assertStringContainsString('(ID: ' . $this->visible->getId() . ')', $before);
        $this->revokeTranslations();

        $status = $this->downloadAs($this->user, self::WORD_EXPORT_ID);

        $this->assertSame(403, $status);
        $this->assertSame($before, $this->wordExportContent());
    }

    public function testWordExportFileIsStoredPerUser(): void
    {
        $this->wordExport([$this->visible]);

        $this->assertFileExists($this->wordExportFile($this->user));
        $this->assertFileDoesNotExist(PIMCORE_SYSTEM_TEMP_DIRECTORY . DIRECTORY_SEPARATOR . self::WORD_EXPORT_ID . '.html');
    }

    public function testOwnWordExportCanBeDownloadedOnceAndIsDeleted(): void
    {
        $this->wordExport([$this->visible]);

        $response = $this->controller()->wordExportDownloadAction(new \Symfony\Component\HttpFoundation\Request(query: ['id' => self::WORD_EXPORT_ID]));

        $this->assertSame(200, $response->getStatusCode());
        $this->assertStringContainsString('(ID: ' . $this->visible->getId() . ')', (string) $response->getContent());
        $this->assertFileDoesNotExist($this->wordExportFile($this->user));
    }

    public function testAnotherUserCannotDownloadOrDeleteAWordExport(): void
    {
        $this->wordExport([$this->visible]);
        $before = $this->wordExportContent();
        $this->assertStringContainsString('(ID: ' . $this->visible->getId() . ')', $before);

        $status = $this->downloadAs($this->other, self::WORD_EXPORT_ID);

        $this->assertSame(404, $status);
        $this->assertSame($before, $this->wordExportContent());
    }

    public function testAnotherUserExportingToTheSameIdLeavesTheFirstWordExportUntouched(): void
    {
        $this->wordExport([$this->visible]);
        $before = $this->wordExportContent();
        $this->grantView([$this->hidden], $this->other);

        $status = $this->exportAs($this->other, [['type' => 'document', 'id' => $this->hidden->getId()]]);

        $this->assertSame(200, $status);
        $this->assertSame($before, $this->wordExportContent());
        $otherHtml = $this->wordExportContent($this->other);
        $this->assertStringContainsString('(ID: ' . $this->hidden->getId() . ')', $otherHtml);
        $this->assertStringNotContainsString('(ID: ' . $this->visible->getId() . ')', $otherHtml);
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
    public function testInvalidExportIdIsRejectedOnWordExport(mixed $id): void
    {
        $existing = $this->exportFilesUnderTemp();

        $status = $this->exportAs($this->user, [['type' => 'document', 'id' => $this->visible->getId()]], $id);

        $created = $this->removeNewExportFiles($existing);

        $this->assertSame(400, $status);
        $this->assertSame([], $created);
        $this->assertFileDoesNotExist(PIMCORE_SYSTEM_TEMP_DIRECTORY . '/../pdsecwordexportx.html');
        $this->assertDirectoryDoesNotExist(PIMCORE_SYSTEM_TEMP_DIRECTORY . '/pdsecdir');
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('invalidIdProvider')]
    public function testInvalidExportIdIsRejectedOnWordExportDownload(mixed $id): void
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
        $this->grantObjects($lView);

        $response = $this->wordExportElements([['type' => 'object', 'id' => $this->object->getId()]], $source);

        $this->assertSame(200, $response->getStatusCode());
        $html = $this->wordExportContent();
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
        \Pimcore\Model\DataObject\ClassDefinition::getByName(self::localizedClassName())->save();
        $this->object->setHeading($marker, 'de_AT');
        $this->object->save();
        $this->grantObjects($lView);

        $response = $this->wordExportElements([['type' => 'object', 'id' => $this->object->getId()]], 'de-AT');

        $this->assertSame(200, $response->getStatusCode());
        $html = $this->wordExportContent();
        $this->assertSame($exported, str_contains($html, $marker));
        $this->assertStringNotContainsString(self::OBJECT_DE, $html);
    }

    /**
     * @param list<array{type: string, id: int}> $elements
     */
    private function wordExportElements(array $elements, string $source): \Symfony\Component\HttpFoundation\JsonResponse
    {
        $request = new \Symfony\Component\HttpFoundation\Request(request: [
            'id' => self::WORD_EXPORT_ID,
            'data' => json_encode($elements, JSON_THROW_ON_ERROR),
            'source' => $source,
        ]);
        $request->setMethod('POST');

        return $this->controller()->wordExportAction($request);
    }

    /**
     * @param list<array{type: string, id: int}> $elements
     */
    private function exportAs(\Pimcore\Model\User $user, array $elements, mixed $id = self::WORD_EXPORT_ID): int
    {
        $this->authenticate($user);

        return $this->responseStatus(fn (): \Symfony\Component\HttpFoundation\Response => $this->controller()->wordExportAction(
            new \Symfony\Component\HttpFoundation\Request(request: [
                'id' => $id,
                'data' => json_encode($elements, JSON_THROW_ON_ERROR),
                'source' => 'en',
            ]),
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

    private function grantObjects(?string $lView): void
    {
        $this->user->setWorkspacesObject([$this->objectWorkspace($this->objectFolder, 'view,list', lView: $lView)]);
        $this->user->save();
        $this->authenticate($this->user);
    }

    private function revokeTranslations(): void
    {
        $this->user->setPermissions(['documents', 'objects']);
        $this->user->save();
        $this->authenticate($this->user);
    }

    /**
     * @return array<string, array{array<string, mixed>}>
     */
    public static function invalidJobsParameterProvider(): array
    {
        return [
            'type pdf' => [['type' => 'pdf']],
            'type upper case' => [['type' => 'XLIFF']],
            'type empty' => [['type' => '']],
            'type missing' => [['type' => null]],
            'type array' => [['type' => ['xliff']]],
            'type trailing space' => [['type' => 'word ']],
            'type numeric zero' => [['type' => 0]],
            'type boolean true' => [['type' => true]],
            'source array' => [['source' => ['en']]],
            'target array' => [['target' => ['de']]],
            'data array' => [['data' => ['type' => 'document']]],
        ];
    }

    /**
     * @param array<string, mixed> $override
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('invalidJobsParameterProvider')]
    public function testJobsRejectInvalidParametersWithoutAnExportId(array $override): void
    {
        $this->assertSame(400, $this->jobsStatus($override));
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function validJobsTypeProvider(): array
    {
        return [
            'xliff' => ['xliff', '/xliff-export'],
            'word' => ['word', '/word-export'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('validJobsTypeProvider')]
    public function testControlJobsOfAValidTypeAnswerWithTheMatchingExportUrl(string $type, string $suffix): void
    {
        $payload = $this->jobsPayload(['type' => $type]);

        $this->assertTrue($payload['success']);
        $this->assertNotSame([], $payload['jobs']);
        $this->assertStringEndsWith($suffix, $payload['jobs'][0][0]['url']);
    }

    public function testJobsWithoutTranslationsPermissionAreDeniedBeforeTheTypeIsChecked(): void
    {
        $this->revokeTranslations();

        $this->assertSame(403, $this->jobsStatus(['type' => 'pdf']));
    }

    /**
     * @param array<string, mixed> $override
     *
     * @return array<string, mixed>
     */
    private function jobsParameters(array $override): array
    {
        $parameters = array_merge([
            'data' => json_encode([['type' => 'document', 'id' => $this->visible->getId(), 'children' => false, 'relations' => false]], JSON_THROW_ON_ERROR),
            'source' => 'en',
            'target' => 'de',
            'type' => 'xliff',
        ], $override);

        return array_filter($parameters, static fn (mixed $value): bool => null !== $value);
    }

    /**
     * @param array<string, mixed> $override
     */
    private function jobsStatus(array $override): int
    {
        $request = new \Symfony\Component\HttpFoundation\Request(request: $this->jobsParameters($override));
        $request->setMethod('POST');

        return $this->responseStatus(fn (): \Symfony\Component\HttpFoundation\Response => $this->controller()->contentExportJobsAction($request));
    }

    /**
     * @param array<string, mixed> $override
     *
     * @return array<string, mixed>
     */
    private function jobsPayload(array $override): array
    {
        $request = new \Symfony\Component\HttpFoundation\Request(request: $this->jobsParameters($override));
        $request->setMethod('POST');

        return json_decode((string) $this->controller()->contentExportJobsAction($request)->getContent(), true, 512, JSON_THROW_ON_ERROR);
    }

    /**
     * @param list<\Pimcore\Model\Document\Page> $pages
     * @param list<array{type: string, id: int}> $extra
     */
    private function wordExport(array $pages, array $extra = []): \Symfony\Component\HttpFoundation\JsonResponse
    {
        return $this->controller()->wordExportAction($this->exportRequest(self::WORD_EXPORT_ID, $pages, $extra));
    }

    /**
     * @param list<\Pimcore\Model\Document\Page> $pages
     * @param list<array{type: string, id: int}> $extra
     */
    private function xliffExport(array $pages, array $extra = []): \Symfony\Component\HttpFoundation\JsonResponse
    {
        return $this->controller()->xliffExportAction(
            $this->exportRequest(self::XLIFF_EXPORT_ID, $pages, $extra),
            $this->exportService(),
        );
    }

    /**
     * @param list<\Pimcore\Model\Document\Page> $pages
     * @param list<array{type: string, id: int}> $extra
     */
    private function exportRequest(string $exportId, array $pages, array $extra): \Symfony\Component\HttpFoundation\Request
    {
        $elements = array_merge(
            array_map(static fn (\Pimcore\Model\Document\Page $page): array => ['type' => 'document', 'id' => $page->getId()], $pages),
            $extra,
        );
        $request = new \Symfony\Component\HttpFoundation\Request(request: [
            'id' => $exportId,
            'data' => json_encode($elements, JSON_THROW_ON_ERROR),
            'source' => 'en',
            'target' => 'de',
        ]);
        $request->setMethod('POST');

        return $request;
    }

    /**
     * @param list<array<string, mixed>> $elements
     *
     * @return list<int>
     */
    private function jobElementIds(array $elements): array
    {
        $request = new \Symfony\Component\HttpFoundation\Request(request: [
            'data' => json_encode($elements, JSON_THROW_ON_ERROR),
            'source' => 'en',
            'target' => 'de',
            'type' => 'xliff',
        ]);
        $request->setMethod('POST');

        $payload = json_decode((string) $this->controller()->contentExportJobsAction($request)->getContent(), true, 512, JSON_THROW_ON_ERROR);
        $ids = [];
        foreach ($payload['jobs'] as $job) {
            foreach (json_decode($job[0]['params']['data'], true, 512, JSON_THROW_ON_ERROR) as $element) {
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

    private function exportService(): \Pimcore\Translation\ExportService\ExportService
    {
        $container = \Pimcore::getContainer();
        $extractors = (new \Pimcore\Translation\ExportDataExtractorService\ExportDataExtractorService())->registerDataExtractor(
            'document',
            new \Pimcore\Translation\ExportDataExtractorService\DataExtractor\DocumentDataExtractor(
                new \Pimcore\Document\Editable\EditableUsageResolver(
                    $container->get('event_dispatcher'),
                    $container->get(\Pimcore\Document\Renderer\DocumentRenderer::class),
                ),
            ),
        );

        return new \Pimcore\Translation\ExportService\ExportService(
            $extractors,
            new \Pimcore\Translation\ExportService\Exporter\Xliff12Exporter(new \Pimcore\Translation\Escaper\Xliff12Escaper()),
        );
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

    private function wordExportContent(?\Pimcore\Model\User $user = null): string
    {
        $content = '';
        foreach ([$this->wordExportFile($user ?? $this->user), PIMCORE_SYSTEM_TEMP_DIRECTORY . DIRECTORY_SEPARATOR . self::WORD_EXPORT_ID . '.html'] as $file) {
            $content .= is_file($file) ? (string) file_get_contents($file) : '';
        }

        return $content;
    }

    private function xliffContent(?\Pimcore\Model\User $user = null): string
    {
        $content = '';
        foreach ([$this->xliffFile($user ?? $this->user), PIMCORE_SYSTEM_TEMP_DIRECTORY . DIRECTORY_SEPARATOR . self::XLIFF_EXPORT_ID . '.xliff'] as $file) {
            $content .= is_file($file) ? (string) file_get_contents($file) : '';
        }

        return $content;
    }

    private function wordExportFile(\Pimcore\Model\User $user): string
    {
        return PIMCORE_SYSTEM_TEMP_DIRECTORY . DIRECTORY_SEPARATOR . $user->getId() . '_' . self::WORD_EXPORT_ID . '.html';
    }

    private function xliffFile(\Pimcore\Model\User $user): string
    {
        return PIMCORE_SYSTEM_TEMP_DIRECTORY . DIRECTORY_SEPARATOR . $user->getId() . '_' . self::XLIFF_EXPORT_ID . '.xliff';
    }

    private function createPage(int $parentId, string $key, string $title): \Pimcore\Model\Document\Page
    {
        $page = new \Pimcore\Model\Document\Page();
        $page->setParentId($parentId);
        $page->setKey($key);
        $page->setTitle($title);
        $page->setController(\Portadesign\PimcoreSecurityPatches\Tests\Support\WordExportProbeController::class . '::renderAction');
        $page->setPublished(true);
        $page->save();

        return $page;
    }

    private function createUser(string $name, bool $admin): \Pimcore\Model\User
    {
        $user = \Pimcore\Model\User::create([
            'parentId' => 0,
            'name' => $name,
            'password' => password_hash(bin2hex(random_bytes(16)), PASSWORD_DEFAULT),
            'active' => true,
            'admin' => $admin,
        ]);
        $user->setPermissions(['translations', 'documents', 'objects']);
        $user->save();

        return $user;
    }

    /**
     * @param list<\Pimcore\Model\Document\Page> $pages
     */
    private function grantView(array $pages, ?\Pimcore\Model\User $user = null): void
    {
        if (null !== $user) {
            $user->setWorkspacesDocument(array_map(fn (\Pimcore\Model\Document\Page $page): \Pimcore\Model\User\Workspace\Document => $this->workspace($page, true), $pages));
            $user->save();
            $this->authenticate($user);

            return;
        }

        foreach ($pages as $page) {
            $this->workspaces[$page->getId()] = $this->workspace($page, true);
        }

        $this->saveWorkspaces();
    }

    private function denyView(\Pimcore\Model\Document\Page $page): void
    {
        $this->workspaces[$page->getId()] = $this->workspace($page, false);
        $this->saveWorkspaces();
    }

    private function saveWorkspaces(): void
    {
        $this->user->setWorkspacesDocument(array_values($this->workspaces));
        $this->user->save();
        $this->authenticate($this->user);
    }

    private function workspace(\Pimcore\Model\Document\Page $page, bool $view): \Pimcore\Model\User\Workspace\Document
    {
        $workspace = new \Pimcore\Model\User\Workspace\Document();
        $workspace->setCid($page->getId());
        $workspace->setCpath($page->getRealFullPath());
        $workspace->setView($view);
        $workspace->setList($view);

        return $workspace;
    }

    private function removeFixtures(): void
    {
        foreach (scandir(PIMCORE_SYSTEM_TEMP_DIRECTORY) ?: [] as $stale) {
            if (1 === preg_match('/^(\d+_)?pdsec[a-z0-9_]*\n?\.(html|xliff)\z/', $stale)) {
                @unlink(PIMCORE_SYSTEM_TEMP_DIRECTORY . '/' . $stale);
            }
        }

        try {
            $this->deleteUserByName(self::USERNAME);
        } finally {
            try {
                $this->deleteUserByName(self::ADMIN_USERNAME);
            } finally {
                try {
                    $this->deleteUserByName(self::OTHER_USERNAME);
                } finally {
                    try {
                        $this->deleteObjectFolderByKey(self::OBJECT_FOLDER);
                    } finally {
                        try {
                            $this->deleteDocumentByPath('/' . self::ROOT_KEY);
                        } finally {
                            $this->deleteDocumentByPath('/' . self::OUTSIDE_KEY);
                        }
                    }
                }
            }
        }
    }

    private function deleteDocumentByPath(string $path): void
    {
        $page = \Pimcore\Model\Document::getByPath($path);

        if ($page instanceof \Pimcore\Model\Document) {
            $page->delete();
        }
    }
}
