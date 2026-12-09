<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests;

#[\PHPUnit\Framework\Attributes\Group('PD-2026-015')]
final class TranslationDomainTest extends \PHPUnit\Framework\TestCase
{
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\AdminUserSession;
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\AdminActionProbe;
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\HostResidueGuard;

    private const KEY = 'PdSecDomainKey';

    private const SLASH_KEY = 'PdSec/http://x';

    private const ADMIN_KEY = 'PdSecAdminKey';

    private const EMPTY_KEY = 'PdSecCleanupKey';

    private const ORIGINAL = 'PdSecOriginalText';

    private const OVERWRITE = 'PdSecOverwrittenText';

    private const EDITOR = 'PdSecTranslationEditor';

    private const NEW_DOMAIN = 'pdsecnewdomain';

    private const ADVISORY = 'messages WHERE (SELECT 1) UNION SELECT * FROM translations_messages';

    /**
     * @var list<string>
     */
    private array $tablesBefore = [];

    private ?\Pimcore\Model\User $user = null;

    protected function setUp(): void
    {
        $this->authenticate(null);
        $this->tablesBefore = $this->translationTables();
        $this->removeFixtures();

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
    public static function invalidShapeProvider(): array
    {
        return [
            'union select from the advisory' => [self::ADVISORY],
            'trailing newline' => ["messages\n"],
            'dash' => ['pdsec-domain'],
            'dot' => ['pdsec.domain'],
            'space' => ['pdsec domain'],
            'backtick' => ['pdsec`domain'],
            'one over the table name limit' => [str_repeat('a', 52)],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('invalidShapeProvider')]
    public function testSetDomainRejectsADomainWithAnInvalidShape(string $domain): void
    {
        $translation = new \Pimcore\Model\Translation();

        try {
            $translation->setDomain($domain);
            $this->fail('A domain with an invalid shape was accepted.');
        } catch (\Pimcore\Model\Exception\NotFoundException) {
            $this->assertSame('messages', $translation->getDomain());
        }
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('invalidShapeProvider')]
    public function testGetByKeyRejectsADomainWithAnInvalidShape(string $domain): void
    {
        $this->expectException(\Pimcore\Model\Exception\NotFoundException::class);

        \Pimcore\Model\Translation::getByKey('PdSecNoSuchKey', $domain);
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('invalidShapeProvider')]
    public function testIsAValidDomainAnswersFalseForADomainWithAnInvalidShape(string $domain): void
    {
        $this->assertFalse(\Pimcore\Model\Translation::isAValidDomain($domain));
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('invalidShapeProvider')]
    public function testListingSetDomainRejectsADomainWithAnInvalidShape(string $domain): void
    {
        $this->expectException(\Pimcore\Model\Exception\NotFoundException::class);

        (new \Pimcore\Model\Translation\Listing())->setDomain($domain);
    }

    public function testIsAValidDomainDoesNotExecuteTheSuffixOfTheDomain(): void
    {
        $this->assertFalse(\Pimcore\Model\Translation::isAValidDomain('messages WHERE 1=1 OR 1'));
        $this->assertTrue(\Pimcore\Model\Translation::isAValidDomain('messages'));
        $this->assertTrue(\Pimcore\Model\Translation::isAValidDomain('admin'));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function translatorDomainProvider(): array
    {
        return [
            'validators' => ['validators'],
            'security' => ['security'],
            'messages with an ICU suffix' => ['messages+intl-icu'],
            'domain without a table' => ['pdsecnotable'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('translatorDomainProvider')]
    public function testIsAValidDomainAnswersFalseWithoutATable(string $domain): void
    {
        $this->assertFalse(\Pimcore\Model\Translation::isAValidDomain($domain));
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('translatorDomainProvider')]
    public function testSymfonyTranslatorKeepsServingNonPimcoreDomains(string $domain): void
    {
        $key = 'PdSec.' . $domain . '.' . bin2hex(random_bytes(6));
        $translator = \Pimcore::getContainer()->get('translator');

        $this->assertSame($key, $translator->trans($key, [], $domain));
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function acceptedDomainProvider(): array
    {
        return [
            'messages' => ['messages', 'messages'],
            'admin' => ['admin', 'admin'],
            'empty falls back to messages' => ['', 'messages'],
            'zero falls back to messages' => ['0', 'messages'],
            'upper case' => ['Messages', 'Messages'],
            'digits and underscore' => ['pdsec_1', 'pdsec_1'],
            'longest domain that fits a table name' => [str_repeat('a', 51), str_repeat('a', 51)],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('acceptedDomainProvider')]
    public function testSetDomainAcceptsADomainOfTheRightShapeAndFallsBack(string $domain, string $expected): void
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

    public function testSavingATranslationOfANewDomainFromCodeStillCreatesTheTable(): void
    {
        $this->assertNotContains('translations_' . self::NEW_DOMAIN, $this->translationTables());

        $this->createTranslation(self::NEW_DOMAIN, self::KEY, self::ORIGINAL);

        $this->assertContains('translations_' . self::NEW_DOMAIN, $this->translationTables());
        $this->assertSame(self::ORIGINAL, $this->textOf(self::NEW_DOMAIN, self::KEY));
        $this->assertTrue(\Pimcore\Model\Translation::isAValidDomain(self::NEW_DOMAIN));
    }

    /**
     * @return array<string, array{mixed}>
     */
    public static function rejectedAdminDomainProvider(): array
    {
        return [
            'union select from the advisory' => [self::ADVISORY],
            'other case of an existing domain' => ['Messages'],
            'valid shape without a table' => ['pdsecunknown'],
            'trailing newline' => ["messages\n"],
            'array' => [['messages']],
        ];
    }

    /**
     * @return array<string, array{string, mixed}>
     */
    public static function rejectedDomainPerActionProvider(): array
    {
        $cases = [];

        foreach (['import', 'export', 'list', 'create', 'update', 'destroy', 'cleanup', 'merge-item'] as $action) {
            foreach (self::rejectedAdminDomainProvider() as $label => [$domain]) {
                $cases[$action . ': ' . $label] = [$action, $domain];
            }
        }

        return $cases;
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('rejectedDomainPerActionProvider')]
    public function testAdminActionRejectsAnUnusableDomainAndChangesNothing(string $action, mixed $domain): void
    {
        $this->login(['translations', 'admin_translations']);
        $rows = $this->rowCount('messages');

        $this->inRolledBackTransaction(function () use ($action, $domain, $rows): void {
            $status = $this->statusOf(fn (): \Symfony\Component\HttpFoundation\Response => $this->perform($action, $domain));

            $this->assertSame(400, $status);
            $this->assertSame(self::ORIGINAL, $this->textOf('messages', self::KEY));
            $this->assertSame($rows, $this->rowCount('messages'));
            $this->assertSame(1, $this->keyCount('messages', self::EMPTY_KEY));
        });

        $this->assertSame($this->tablesBefore, $this->translationTables());
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function acceptedDomainPerActionProvider(): array
    {
        $cases = [];

        foreach (['export', 'list', 'cleanup', 'import'] as $action) {
            foreach (['messages', 'admin', ''] as $domain) {
                $cases[$action . ': ' . ('' === $domain ? 'empty' : $domain)] = [$action, $domain];
            }
        }

        return $cases;
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('acceptedDomainPerActionProvider')]
    public function testAdminActionKeepsServingTheMessagesAndAdminDomains(string $action, string $domain): void
    {
        $this->login(['translations', 'admin_translations']);

        if ('import' === $action) {
            $this->assertSame(200, $this->statusOf(fn (): \Symfony\Component\HttpFoundation\Response => $this->perform($action, $domain)));

            return;
        }

        $this->inRolledBackTransaction(function () use ($action, $domain): void {
            $this->assertSame(200, $this->statusOf(fn (): \Symfony\Component\HttpFoundation\Response => $this->perform($action, $domain)));
        });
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
            'row without a language' => ['[{"key":"PdSecDomainKey","current":"PdSecOverwrittenText"}]'],
            'row without a key' => ['[{"lg":"en","current":"PdSecOverwrittenText"}]'],
            'row with a number as text' => ['[{"key":"PdSecDomainKey","lg":"en","current":5}]'],
            'row with an array as key' => ['[{"key":["PdSecDomainKey"],"lg":"en","current":"PdSecOverwrittenText"}]'],
            'row that is a number' => ['[5]'],
            'valid row after a malformed one' => ['[5,{"key":"PdSecDomainKey","lg":"en","current":"PdSecOverwrittenText"}]'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('malformedMergeDataProvider')]
    public function testMergeItemRejectsMalformedDataAndWritesNothing(string $data): void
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

    private function perform(string $action, mixed $domain): \Symfony\Component\HttpFoundation\Response
    {
        $row = json_encode(['key' => self::KEY, 'type' => 'simple', '_en' => self::OVERWRITE], JSON_THROW_ON_ERROR);

        return match ($action) {
            'import' => $this->import($domain),
            'export' => $this->controller()->exportAction($this->request(['domain' => $domain])),
            'list' => $this->translations(['domain' => $domain]),
            'create', 'update', 'destroy' => $this->translations(['domain' => $domain, 'xaction' => $action, 'data' => $row]),
            'cleanup' => $this->controller()->cleanupAction($this->request(['domain' => $domain])),
            'merge-item' => $this->controller()->mergeItemAction($this->request([
                'domain' => $domain,
                'data' => json_encode([$this->mergeRow(self::KEY, 'en', self::OVERWRITE)], JSON_THROW_ON_ERROR),
            ])),
        };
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

    private function import(mixed $domain): \Symfony\Component\HttpFoundation\Response
    {
        $file = tempnam(sys_get_temp_dir(), 'PdSecImport');
        file_put_contents($file, "key,en\nPdSecImportedKey,imported\n");

        \Pimcore\Tool\Session::useBag(
            \Pimcore::getContainer()->get('session'),
            static function (\Symfony\Component\HttpFoundation\Session\Attribute\AttributeBagInterface $bag) use ($file): void {
                $bag->set('translation_import_file', $file);
            },
            'pimcore_importconfig',
        );

        try {
            return $this->controller()->importAction($this->request(['domain' => $domain]), \Pimcore::getContainer()->get(\Pimcore\Localization\LocaleServiceInterface::class));
        } finally {
            @unlink($file);
            $this->removeImportedKey();
        }
    }

    private function removeImportedKey(): void
    {
        foreach (['messages', 'admin'] as $domain) {
            \Pimcore\Db::get()->executeStatement('DELETE FROM ' . \Pimcore\Db::get()->quoteIdentifier('translations_' . $domain) . ' WHERE `key` = ?', ['PdSecImportedKey']);
        }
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
        $text = \Pimcore\Db::get()->fetchOne('SELECT `text` FROM ' . \Pimcore\Db::get()->quoteIdentifier('translations_' . $domain) . ' WHERE `key` = ? AND `language` = ?', [$key, $language]);

        return false === $text ? null : (string) $text;
    }

    private function keyCount(string $domain, string $key): int
    {
        return (int) \Pimcore\Db::get()->fetchOne('SELECT COUNT(DISTINCT `key`) FROM ' . \Pimcore\Db::get()->quoteIdentifier('translations_' . $domain) . ' WHERE `key` = ?', [$key]);
    }

    private function rowCount(string $domain): int
    {
        return (int) \Pimcore\Db::get()->fetchOne('SELECT COUNT(*) FROM ' . \Pimcore\Db::get()->quoteIdentifier('translations_' . $domain));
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

        foreach (['messages' => [self::KEY, self::SLASH_KEY, self::EMPTY_KEY, 'PdSec/http://created', 'PdSecImportedKey'], 'admin' => [self::ADMIN_KEY, 'PdSecImportedKey']] as $domain => $keys) {
            foreach ($keys as $key) {
                $db->executeStatement('DELETE FROM ' . $db->quoteIdentifier('translations_' . $domain) . ' WHERE `key` = ?', [$key]);
            }
        }

        foreach ($this->translationTables() as $table) {
            if ('translations_' . self::NEW_DOMAIN === $table || !in_array($table, $this->tablesBefore, true)) {
                $db->executeStatement('DROP TABLE IF EXISTS ' . $db->quoteIdentifier($table));
            }
        }

        $this->deleteUserByName(self::EDITOR);
    }
}
