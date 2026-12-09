<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests;

#[\PHPUnit\Framework\Attributes\Group('PD-2026-014')]
final class WebDavFolderHardeningTest extends \PHPUnit\Framework\TestCase
{
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\AdminUserSession;
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\AssetFolderFixture;
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\WebDavRequest;
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\HostResidueGuard;

    private const USERNAME = 'pd-sec-webdav-hardening-user';

    private const FOLDER = 'pd-sec-webdav-hardening';

    private const ALL_RIGHTS = ['view' => true, 'list' => true, 'rename' => true, 'publish' => true, 'create' => true, 'delete' => true, 'settings' => true];

    private \Pimcore\Model\User $user;

    private \Pimcore\Model\Asset\Folder $folder;

    private \Pimcore\Model\Asset\Folder $target;

    protected function setUp(): void
    {
        $this->removeFixtures();

        $this->folder = $this->createAssetFolder(parentId: 1, filename: self::FOLDER);
        $this->target = $this->createAssetFolder(parentId: $this->folder->getId(), filename: 'target');

        $this->user = \Pimcore\Model\User::create([
            'parentId' => 0,
            'name' => self::USERNAME,
            'password' => password_hash(bin2hex(random_bytes(16)), PASSWORD_DEFAULT),
            'active' => true,
            'admin' => false,
        ]);
        $this->user->setPermissions(['assets']);
        $this->grant([$this->assetWorkspace($this->folder, self::ALL_RIGHTS)]);
    }

    protected function tearDown(): void
    {
        $this->authenticate(null);
        $this->removeFixtures();
    }

    public function testDeleteOfFolderWithChildWithoutDeleteRightIsForbiddenAndNothingIsDeleted(): void
    {
        $free = $this->createFile($this->target, 'free.txt', 'pd-sec-free');
        $protected = $this->createFile($this->target, 'protected.txt', 'pd-sec-protected');
        $this->grant([
            $this->assetWorkspace($this->folder, self::ALL_RIGHTS),
            $this->assetWorkspace($protected, [...self::ALL_RIGHTS, 'delete' => false]),
        ]);

        $status = $this->request('DELETE', '/' . self::FOLDER . '/target');

        $this->assertSame(403, $status);
        $this->assertFileIntact($free, '/' . self::FOLDER . '/target/free.txt', 'pd-sec-free');
        $this->assertFileIntact($protected, '/' . self::FOLDER . '/target/protected.txt', 'pd-sec-protected');
        $this->assertFolderIntact($this->target, '/' . self::FOLDER . '/target');
    }

    public function testDeleteOfFolderWithDeepDescendantWithoutDeleteRightIsForbiddenAndNothingIsDeleted(): void
    {
        $inner = $this->createAssetFolder(parentId: $this->target->getId(), filename: 'inner');
        $deeper = $this->createAssetFolder(parentId: $inner->getId(), filename: 'deeper');
        $free = $this->createFile($inner, 'free.txt', 'pd-sec-free');
        $protected = $this->createFile($deeper, 'protected.txt', 'pd-sec-protected');
        $this->grant([
            $this->assetWorkspace($this->folder, self::ALL_RIGHTS),
            $this->assetWorkspace($protected, [...self::ALL_RIGHTS, 'delete' => false]),
        ]);

        $status = $this->request('DELETE', '/' . self::FOLDER . '/target');

        $this->assertSame(403, $status);
        $this->assertFileIntact($free, '/' . self::FOLDER . '/target/inner/free.txt', 'pd-sec-free');
        $this->assertFileIntact($protected, '/' . self::FOLDER . '/target/inner/deeper/protected.txt', 'pd-sec-protected');
        $this->assertFolderIntact($inner, '/' . self::FOLDER . '/target/inner');
        $this->assertFolderIntact($deeper, '/' . self::FOLDER . '/target/inner/deeper');
        $this->assertFolderIntact($this->target, '/' . self::FOLDER . '/target');
    }

    public function testDeleteOfFolderWithLockedChildIsForbiddenAndNothingIsDeleted(): void
    {
        $free = $this->createFile($this->target, 'free.txt', 'pd-sec-free');
        $locked = $this->createFile($this->target, 'locked.txt', 'pd-sec-locked');
        $locked->setLocked('self');
        $locked->save();

        $status = $this->request('DELETE', '/' . self::FOLDER . '/target');

        $this->assertSame(403, $status);
        $this->assertFileIntact($free, '/' . self::FOLDER . '/target/free.txt', 'pd-sec-free');
        $this->assertFileIntact($locked, '/' . self::FOLDER . '/target/locked.txt', 'pd-sec-locked');
        $this->assertFolderIntact($this->target, '/' . self::FOLDER . '/target');
    }

    public function testDeleteOfLockedFolderIsForbidden(): void
    {
        $this->target->setLocked('self');
        $this->target->save();

        $status = $this->request('DELETE', '/' . self::FOLDER . '/target');

        $this->assertSame(403, $status);
        $this->assertFolderIntact($this->target, '/' . self::FOLDER . '/target');
    }

    public function testLockedFolderRefusesSetNameWithoutTheMoveGuard(): void
    {
        $this->target->setLocked('self');
        $this->target->save();

        $thrown = null;
        try {
            (new \Pimcore\Model\Asset\WebDAV\Folder(\Pimcore\Model\Asset::getById($this->target->getId(), ['force' => true])))->setName('renamed');
        } catch (\Sabre\DAV\Exception\Forbidden $e) {
            $thrown = $e;
        }

        $this->assertInstanceOf(\Sabre\DAV\Exception\Forbidden::class, $thrown);
        $this->assertFolderIntact($this->target, '/' . self::FOLDER . '/target');
        $this->assertNull(\Pimcore\Model\Asset::getByPath('/' . self::FOLDER . '/renamed'));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function createMethodProvider(): array
    {
        return [
            'put' => ['PUT'],
            'mkcol' => ['MKCOL'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('createMethodProvider')]
    public function testCreateOnAPathTakenByAHiddenFileIsConflictAndTouchesNothing(string $method): void
    {
        $hidden = $this->createFile($this->folder, 'hidden.txt', 'pd-sec-hidden');
        $this->grant([
            $this->assetWorkspace($this->folder, self::ALL_RIGHTS),
            $this->assetWorkspace($hidden, ['view' => false, 'list' => false]),
        ]);
        $childrenBefore = $this->childCount();

        $status = $this->request($method, '/' . self::FOLDER . '/hidden.txt', body: 'PUT' === $method ? 'pd-sec-overwrite' : null, unexpectedAsServerError: true);

        $this->assertSame(409, $status);
        $this->assertSame($childrenBefore, $this->childCount());
        $this->assertFileIntact($hidden, '/' . self::FOLDER . '/hidden.txt', 'pd-sec-hidden');
    }

    public function testDeleteOfFolderWithoutDeleteRightOnItselfIsForbidden(): void
    {
        $free = $this->createFile($this->target, 'free.txt', 'pd-sec-free');
        $this->grant([
            $this->assetWorkspace($this->folder, self::ALL_RIGHTS),
            $this->assetWorkspace($this->target, [...self::ALL_RIGHTS, 'delete' => false]),
        ]);

        $status = $this->request('DELETE', '/' . self::FOLDER . '/target');

        $this->assertSame(403, $status);
        $this->assertFileIntact($free, '/' . self::FOLDER . '/target/free.txt', 'pd-sec-free');
        $this->assertFolderIntact($this->target, '/' . self::FOLDER . '/target');
    }

    /**
     * @return array<string, array{string}>
     */
    public static function lastPageDescendantProvider(): array
    {
        return [
            'file without delete right' => ['protected file'],
            'folder without delete right' => ['protected folder'],
            'file without delete right inside the last of 501 folders' => ['protected child of the last folder'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('lastPageDescendantProvider')]
    public function testProtectedDescendantBeyondTheFirstPageOfDescendantsBlocksTheDelete(string $kind): void
    {
        $filler = [];
        for ($i = 0; $i < 500; ++$i) {
            $filler[] = $this->createAssetFolder(parentId: $this->target->getId(), filename: sprintf('f%03d', $i));
        }

        $last = 'protected file' === $kind
            ? $this->createFile($this->target, 'last', 'pd-sec-last')
            : $this->createAssetFolder(parentId: $this->target->getId(), filename: 'last');
        $protected = 'protected child of the last folder' === $kind ? $this->createFile($last, 'child.txt', 'pd-sec-child') : $last;
        $this->grant([
            $this->assetWorkspace($this->folder, self::ALL_RIGHTS),
            $this->assetWorkspace($protected, [...self::ALL_RIGHTS, 'delete' => false]),
        ]);
        $this->assertSame(501, (int) \Pimcore\Db::get()->fetchOne('SELECT COUNT(*) FROM assets WHERE parentId = ?', [$this->target->getId()]));

        $status = $this->request('DELETE', '/' . self::FOLDER . '/target');

        $this->assertSame(403, $status);
        $this->assertSame(501, (int) \Pimcore\Db::get()->fetchOne('SELECT COUNT(*) FROM assets WHERE parentId = ?', [$this->target->getId()]));
        $this->assertFolderIntact($this->target, '/' . self::FOLDER . '/target');
        $this->assertFolderIntact($filler[0], '/' . self::FOLDER . '/target/f000');
        $this->assertFolderIntact($filler[499], '/' . self::FOLDER . '/target/f499');
        $lastPath = '/' . self::FOLDER . '/target/last';
        if ('protected file' === $kind) {
            $this->assertFileIntact($last, $lastPath, 'pd-sec-last');
        } else {
            $this->assertFolderIntact($last, $lastPath);
        }
        if ('protected child of the last folder' === $kind) {
            $this->assertFileIntact($protected, $lastPath . '/child.txt', 'pd-sec-child');
        }
    }

    public function testProtectedFolderDeepInTheTreeBlocksTheDelete(): void
    {
        $one = $this->createAssetFolder(parentId: $this->target->getId(), filename: 'one');
        $two = $this->createAssetFolder(parentId: $one->getId(), filename: 'two');
        $three = $this->createAssetFolder(parentId: $two->getId(), filename: 'three');
        $free = $this->createFile($three, 'free.txt', 'pd-sec-free');
        $this->grant([
            $this->assetWorkspace($this->folder, self::ALL_RIGHTS),
            $this->assetWorkspace($three, [...self::ALL_RIGHTS, 'delete' => false]),
        ]);

        $status = $this->request('DELETE', '/' . self::FOLDER . '/target');

        $this->assertSame(403, $status);
        $this->assertFolderIntact($three, '/' . self::FOLDER . '/target/one/two/three');
        $this->assertFileIntact($free, '/' . self::FOLDER . '/target/one/two/three/free.txt', 'pd-sec-free');
        $this->assertFolderIntact($this->target, '/' . self::FOLDER . '/target');
    }

    /**
     * @return array<string, array{bool}>
     */
    public static function backslashEscapeModeProvider(): array
    {
        return [
            'default sql mode' => [false],
            'NO_BACKSLASH_ESCAPES' => [true],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('backslashEscapeModeProvider')]
    public function testProtectedGrandchildOfAFolderWithAnUnderscoreInItsNameBlocksTheDelete(bool $noBackslashEscapes): void
    {
        $db = \Pimcore\Db::get();
        $originalMode = (string) $db->fetchOne('SELECT @@SESSION.sql_mode');
        $folder = $this->createAssetFolder(parentId: $this->folder->getId(), filename: 'pd_sec_a');
        $inner = $this->createAssetFolder(parentId: $folder->getId(), filename: 'inner');
        $protected = $this->createFile($inner, 'protected.txt', 'pd-sec-protected');
        $this->grant([
            $this->assetWorkspace($this->folder, self::ALL_RIGHTS),
            $this->assetWorkspace($protected, [...self::ALL_RIGHTS, 'delete' => false]),
        ]);

        try {
            if ($noBackslashEscapes) {
                $db->executeStatement('SET SESSION sql_mode = ?', [('' === $originalMode ? '' : $originalMode . ',') . 'NO_BACKSLASH_ESCAPES']);
            }

            $status = $this->request('DELETE', '/' . self::FOLDER . '/' . rawurlencode('pd_sec_a'));
        } finally {
            $db->executeStatement('SET SESSION sql_mode = ?', [$originalMode]);
        }

        $this->assertSame(403, $status);
        $this->assertFileIntact($protected, '/' . self::FOLDER . '/pd_sec_a/inner/protected.txt', 'pd-sec-protected');
        $this->assertFolderIntact($folder, '/' . self::FOLDER . '/pd_sec_a');
    }

    public function testLockedGrandchildUnderAnUnderscoreFolderBlocksTheDeleteUnderNoBackslashEscapesAndBitesOnMysql8Only(): void
    {
        $db = \Pimcore\Db::get();
        $originalMode = (string) $db->fetchOne('SELECT @@SESSION.sql_mode');
        $folder = $this->createAssetFolder(parentId: $this->folder->getId(), filename: 'pd_sec_a');
        $inner = $this->createAssetFolder(parentId: $folder->getId(), filename: 'inner');
        $locked = $this->createFile($inner, 'locked.txt', 'pd-sec-locked');
        $locked->setLocked('self');
        $locked->save();

        try {
            $db->executeStatement('SET SESSION sql_mode = ?', [('' === $originalMode ? '' : $originalMode . ',') . 'NO_BACKSLASH_ESCAPES']);

            $status = $this->request('DELETE', '/' . self::FOLDER . '/pd_sec_a');
        } finally {
            $db->executeStatement('SET SESSION sql_mode = ?', [$originalMode]);
        }

        $this->assertSame(403, $status);
        $this->assertFileIntact($locked, '/' . self::FOLDER . '/pd_sec_a/inner/locked.txt', 'pd-sec-locked');
        $this->assertFolderIntact($folder, '/' . self::FOLDER . '/pd_sec_a');
    }

    public function testDeleteOfFullyDeletableFolderRemovesTheWholeSubtree(): void
    {
        $inner = $this->createAssetFolder(parentId: $this->target->getId(), filename: 'inner');
        $first = $this->createFile($this->target, 'first.txt', 'pd-sec-first');
        $second = $this->createFile($inner, 'second.txt', 'pd-sec-second');

        $status = $this->request('DELETE', '/' . self::FOLDER . '/target');

        $this->assertSame(204, $status);
        foreach ([$this->target, $inner, $first, $second] as $asset) {
            $this->assertNull(\Pimcore\Model\Asset::getById($asset->getId(), ['force' => true])?->getRealFullPath());
        }
        $this->assertInstanceOf(\Pimcore\Model\Asset\Folder::class, \Pimcore\Model\Asset::getById($this->folder->getId(), ['force' => true]));
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function similarSiblingProvider(): array
    {
        return [
            'sibling sharing the name prefix' => ['tgt', 'tgt-keep'],
            'sibling matching an underscore wildcard' => ['tg_t', 'tgXt'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('similarSiblingProvider')]
    public function testProtectedContentOfASiblingFolderDoesNotBlockTheDelete(string $name, string $siblingName): void
    {
        $folder = $this->createAssetFolder(parentId: $this->folder->getId(), filename: $name);
        $sibling = $this->createAssetFolder(parentId: $this->folder->getId(), filename: $siblingName);
        $inside = $this->createFile($folder, 'inside.txt', 'pd-sec-inside');
        $locked = $this->createFile($sibling, 'locked.txt', 'pd-sec-locked');
        $locked->setLocked('self');
        $locked->save();

        $status = $this->request('DELETE', '/' . self::FOLDER . '/' . $name);

        $this->assertSame(204, $status);
        $this->assertNull(\Pimcore\Model\Asset::getById($inside->getId(), ['force' => true])?->getRealFullPath());
        $this->assertNull(\Pimcore\Model\Asset::getById($folder->getId(), ['force' => true])?->getRealFullPath());
        $this->assertFileIntact($locked, '/' . self::FOLDER . '/' . $siblingName . '/locked.txt', 'pd-sec-locked');
    }

    public function testDeleteOfLockedFileIsForbidden(): void
    {
        $locked = $this->createFile($this->folder, 'locked.txt', 'pd-sec-locked');
        $locked->setLocked('self');
        $locked->save();

        $status = $this->request('DELETE', '/' . self::FOLDER . '/locked.txt');

        $this->assertSame(403, $status);
        $this->assertFileIntact($locked, '/' . self::FOLDER . '/locked.txt', 'pd-sec-locked');
        $this->assertArrayNotHasKey('/' . self::FOLDER . '/locked.txt', \Pimcore\Model\Asset\WebDAV\Service::getDeleteLog());
    }

    /**
     * @return array<string, array{string}>
     */
    public static function overwriteMethodProvider(): array
    {
        return [
            'move' => ['MOVE'],
            'copy' => ['COPY'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('overwriteMethodProvider')]
    public function testOverwriteOfFolderWithProtectedChildIsRefusedAndSubtreeSurvives(string $method): void
    {
        $incoming = $this->createAssetFolder(parentId: $this->folder->getId(), filename: 'incoming');
        $incomingFile = $this->createFile($incoming, 'incoming.txt', 'pd-sec-incoming');
        $free = $this->createFile($this->target, 'free.txt', 'pd-sec-free');
        $protected = $this->createFile($this->target, 'protected.txt', 'pd-sec-protected');
        $this->grant([
            $this->assetWorkspace($this->folder, self::ALL_RIGHTS),
            $this->assetWorkspace($protected, [...self::ALL_RIGHTS, 'delete' => false]),
        ]);

        $status = $this->request($method, '/' . self::FOLDER . '/incoming', '/' . self::FOLDER . '/target');

        $this->assertContains($status, [403, 409]);
        $this->assertFileIntact($free, '/' . self::FOLDER . '/target/free.txt', 'pd-sec-free');
        $this->assertFileIntact($protected, '/' . self::FOLDER . '/target/protected.txt', 'pd-sec-protected');
        $this->assertFolderIntact($this->target, '/' . self::FOLDER . '/target');
        $this->assertFolderIntact($incoming, '/' . self::FOLDER . '/incoming');
        $this->assertFileIntact($incomingFile, '/' . self::FOLDER . '/incoming/incoming.txt', 'pd-sec-incoming');
    }

    /**
     * @return array<string, array{string}>
     */
    public static function readMethodProvider(): array
    {
        return [
            'propfind' => ['PROPFIND'],
            'get' => ['GET'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('readMethodProvider')]
    public function testHiddenFileIsAnsweredLikeAMissingFile(string $method): void
    {
        $hidden = $this->createFile($this->folder, 'hidden.txt', 'pd-sec-hidden');
        $this->grant([
            $this->assetWorkspace($this->folder, self::ALL_RIGHTS),
            $this->assetWorkspace($hidden, ['view' => false, 'list' => false]),
        ]);

        $hiddenResponse = $this->davResponse($method, '/' . self::FOLDER . '/hidden.txt');
        $missingResponse = $this->davResponse($method, '/' . self::FOLDER . '/missing.txt');

        $this->assertSame(404, $missingResponse->getStatus());
        $this->assertSame(404, $hiddenResponse->getStatus());
        $this->assertStringNotContainsString('pd-sec-hidden', (string) $hiddenResponse->getBodyAsString());
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('readMethodProvider')]
    public function testListedFileIsStillServed(string $method): void
    {
        $this->createFile($this->folder, 'listed.txt', 'pd-sec-listed');

        $response = $this->davResponse($method, '/' . self::FOLDER . '/listed.txt');

        $this->assertSame('GET' === $method ? 200 : 207, $response->getStatus());
        if ('GET' === $method) {
            $this->assertSame('pd-sec-listed', $response->getBodyAsString());
        }
    }

    public function testLockOfHiddenExistingFileIsRefusedAndCreatesNothing(): void
    {
        $hidden = $this->createFile($this->folder, 'hidden.txt', 'pd-sec-hidden');
        $this->grant([
            $this->assetWorkspace($this->folder, self::ALL_RIGHTS),
            $this->assetWorkspace($hidden, ['view' => false, 'list' => false]),
        ]);
        $childrenBefore = $this->childCount();

        $status = $this->request('LOCK', '/' . self::FOLDER . '/hidden.txt', body: $this->lockBody());

        $this->assertContains($status, [403, 404, 409]);
        $this->assertSame($childrenBefore, $this->childCount());
        $this->assertFileIntact($hidden, '/' . self::FOLDER . '/hidden.txt', 'pd-sec-hidden');
        $this->assertSame(0, (int) \Pimcore\Db::get()->fetchOne('SELECT COUNT(*) FROM webdav_locks WHERE uri LIKE ?', [\Pimcore\Db\Helper::escapeLike(self::FOLDER . '/hidden.txt') . '%']));
    }

    public function testLockOfListedFileStillWorks(): void
    {
        $listed = $this->createFile($this->folder, 'listed.txt', 'pd-sec-listed');

        $status = $this->request('LOCK', '/' . self::FOLDER . '/listed.txt', body: $this->lockBody());

        $this->assertSame(200, $status);
        $this->assertSame(1, (int) \Pimcore\Db::get()->fetchOne('SELECT COUNT(*) FROM webdav_locks WHERE uri LIKE ?', [\Pimcore\Db\Helper::escapeLike(self::FOLDER . '/listed.txt') . '%']));
        $this->assertFileIntact($listed, '/' . self::FOLDER . '/listed.txt', 'pd-sec-listed');
    }

    /**
     * @return array<string, array{string}>
     */
    public static function hiddenSourceMethodProvider(): array
    {
        return [
            'move' => ['MOVE'],
            'copy' => ['COPY'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('hiddenSourceMethodProvider')]
    public function testMoveAndCopyOfHiddenFileAreAnsweredLikeAMissingFile(string $method): void
    {
        $hidden = $this->createFile($this->folder, 'hidden.txt', 'pd-sec-hidden');
        $this->grant([
            $this->assetWorkspace($this->folder, self::ALL_RIGHTS),
            $this->assetWorkspace($hidden, ['view' => false, 'list' => false]),
        ]);

        $missing = $this->request($method, '/' . self::FOLDER . '/missing.txt', '/' . self::FOLDER . '/taken.txt');
        $status = $this->request($method, '/' . self::FOLDER . '/hidden.txt', '/' . self::FOLDER . '/taken.txt');

        $this->assertSame(404, $missing);
        $this->assertSame(404, $status);
        $this->assertFileIntact($hidden, '/' . self::FOLDER . '/hidden.txt', 'pd-sec-hidden');
        $this->assertNull(\Pimcore\Model\Asset::getByPath('/' . self::FOLDER . '/taken.txt'));
    }

    public function testRegularWebDavFlowsStillWork(): void
    {
        $this->assertSame(201, $this->request('MKCOL', '/' . self::FOLDER . '/made'));
        $this->assertInstanceOf(\Pimcore\Model\Asset\Folder::class, \Pimcore\Model\Asset::getByPath('/' . self::FOLDER . '/made'));

        $this->assertSame(201, $this->request('PUT', '/' . self::FOLDER . '/made/put.txt', body: 'pd-sec-put'));
        $put = \Pimcore\Model\Asset::getByPath('/' . self::FOLDER . '/made/put.txt');
        $this->assertInstanceOf(\Pimcore\Model\Asset::class, $put);
        $this->assertSame('pd-sec-put', $put->getData());

        $this->assertSame(204, $this->request('PUT', '/' . self::FOLDER . '/made/put.txt', body: 'pd-sec-put-2'));
        $this->assertSame('pd-sec-put-2', \Pimcore\Model\Asset::getById($put->getId(), ['force' => true])?->getData());

        $this->assertSame(200, $this->davResponse('GET', '/' . self::FOLDER . '/made/put.txt')->getStatus());

        $this->assertSame(201, $this->request('COPY', '/' . self::FOLDER . '/made/put.txt', '/' . self::FOLDER . '/made/copy.txt'));
        $copy = \Pimcore\Model\Asset::getByPath('/' . self::FOLDER . '/made/copy.txt');
        $this->assertInstanceOf(\Pimcore\Model\Asset::class, $copy);
        $this->assertNotSame($put->getId(), $copy->getId());
        $this->assertSame('pd-sec-put-2', $copy->getData());

        $this->assertSame(201, $this->request('MOVE', '/' . self::FOLDER . '/made/copy.txt', '/' . self::FOLDER . '/made/moved.txt'));
        $this->assertSame($copy->getId(), \Pimcore\Model\Asset::getByPath('/' . self::FOLDER . '/made/moved.txt')?->getId());

        $this->assertSame(204, $this->request('DELETE', '/' . self::FOLDER . '/made/moved.txt'));
        $this->assertNull(\Pimcore\Model\Asset::getByPath('/' . self::FOLDER . '/made/moved.txt'));
        $this->assertSame(204, $this->request('DELETE', '/' . self::FOLDER . '/made'));
        $this->assertNull(\Pimcore\Model\Asset::getByPath('/' . self::FOLDER . '/made'));
    }

    private function createFile(\Pimcore\Model\Asset\Folder $parent, string $filename, string $data): \Pimcore\Model\Asset
    {
        return \Pimcore\Model\Asset::create($parent->getId(), ['filename' => $filename, 'data' => $data]);
    }

    private function assertFileIntact(\Pimcore\Model\Asset $asset, string $path, string $data): void
    {
        $reloaded = \Pimcore\Model\Asset::getById($asset->getId(), ['force' => true]);
        $this->assertInstanceOf(\Pimcore\Model\Asset::class, $reloaded, 'Asset ' . $path . ' was deleted.');
        $this->assertSame($path, $reloaded->getRealFullPath());
        $this->assertSame($data, $reloaded->getData());
    }

    private function assertFolderIntact(\Pimcore\Model\Asset\Folder $folder, string $path): void
    {
        $reloaded = \Pimcore\Model\Asset::getById($folder->getId(), ['force' => true]);
        $this->assertInstanceOf(\Pimcore\Model\Asset\Folder::class, $reloaded, 'Folder ' . $path . ' was deleted.');
        $this->assertSame($path, $reloaded->getRealFullPath());
    }

    private function childCount(): int
    {
        return (int) \Pimcore\Db::get()->fetchOne('SELECT COUNT(*) FROM assets WHERE parentId = ?', [$this->folder->getId()]);
    }

    /**
     * @param list<\Pimcore\Model\User\Workspace\Asset> $workspaces
     */
    private function grant(array $workspaces): void
    {
        $this->user->setWorkspacesAsset($workspaces);
        $this->user->save();
        $this->authenticate($this->user);
    }

    private function removeFixtures(): void
    {
        try {
            $this->deleteUserByName(self::USERNAME);
        } finally {
            try {
                $this->deleteAssetByPath('/' . self::FOLDER);
            } finally {
                try {
                    $this->deleteWebDavLocks(self::FOLDER);
                } finally {
                    $this->pruneDeleteLog('/' . self::FOLDER . '/');
                }
            }
        }
    }
}
