<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests;

#[\PHPUnit\Framework\Attributes\Group('CVE-2026-45260')]
final class WebDavMovePermissionTest extends \PHPUnit\Framework\TestCase
{
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\AdminUserSession;
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\AssetFolderFixture;
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\WebDavRequest;
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\P4WebDavSubprocess;
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\HostResidueGuard;

    private const USERNAME = 'pd-sec-webdav-user';

    private const ADMIN_USERNAME = 'pd-sec-webdav-admin';

    private const FOLDER = 'pd-sec-webdav';

    private const SOURCE_DATA = 'pd-sec-webdav-source-data';

    private const EXISTING_DATA = 'pd-sec-webdav-existing-data';

    private const GHOST_DATA = 'pd-sec-webdav-ghost-data';

    private const VIEW_ONLY = ['view' => true, 'list' => true];

    private const ALL_RIGHTS = ['view' => true, 'list' => true, 'rename' => true, 'publish' => true, 'create' => true, 'delete' => true, 'settings' => true];

    private \Pimcore\Model\User $user;

    private \Pimcore\Model\User $admin;

    private \Pimcore\Model\Asset\Folder $folder;

    private \Pimcore\Model\Asset\Folder $subfolder;

    private \Pimcore\Model\Asset $source;

    private \Pimcore\Model\Asset $existing;

    protected function setUp(): void
    {
        $this->removeFixtures();

        $this->folder = $this->createAssetFolder(parentId: 1, filename: self::FOLDER);
        $this->subfolder = $this->createAssetFolder(parentId: $this->folder->getId(), filename: 'sub');
        $this->source = $this->createTextAsset('source.txt', self::SOURCE_DATA);
        $this->existing = $this->createTextAsset('existing.txt', self::EXISTING_DATA);

        $this->admin = \Pimcore\Model\User::create([
            'parentId' => 0,
            'name' => self::ADMIN_USERNAME,
            'password' => password_hash(bin2hex(random_bytes(16)), PASSWORD_DEFAULT),
            'active' => false,
            'admin' => true,
        ]);
        $this->user = \Pimcore\Model\User::create([
            'parentId' => 0,
            'name' => self::USERNAME,
            'password' => password_hash(bin2hex(random_bytes(16)), PASSWORD_DEFAULT),
            'active' => true,
            'admin' => false,
        ]);
        $this->user->setPermissions(['assets']);
        $this->grantWorkspace(self::VIEW_ONLY);
    }

    protected function tearDown(): void
    {
        $this->authenticate(null);
        $this->rollBackOpenTransactions();
        $this->removeFixtures();
    }

    public function testViewOnlyUserCannotMoveToAnotherFolder(): void
    {
        $status = $this->move('/' . self::FOLDER . '/source.txt', '/' . self::FOLDER . '/sub/source.txt');

        $this->assertSame(403, $status);
        $this->assertFixturesUnchanged();
        $this->assertNull(\Pimcore\Model\Asset::getByPath('/' . self::FOLDER . '/sub/source.txt'));
    }

    public function testViewOnlyUserCannotOverwriteExistingAssetThroughTree(): void
    {
        $tree = new \Pimcore\Model\Asset\WebDAV\Tree(new \Pimcore\Model\Asset\WebDAV\Folder(\Pimcore\Model\Asset::getById(1)));

        $thrown = null;
        try {
            $tree->move(self::FOLDER . '/source.txt', self::FOLDER . '/existing.txt');
        } catch (\Sabre\DAV\Exception\Forbidden $e) {
            $thrown = $e;
        }

        $this->assertInstanceOf(\Sabre\DAV\Exception\Forbidden::class, $thrown);
        $this->assertFixturesUnchanged();
    }

    public function testUserWithoutPublishCannotOverwriteExistingAssetAndDestinationSurvives(): void
    {
        $this->grantWorkspace(['view' => true, 'list' => true, 'delete' => true]);

        $status = $this->move('/' . self::FOLDER . '/source.txt', '/' . self::FOLDER . '/existing.txt');

        $this->assertSame(403, $status);
        $this->assertFixturesUnchanged();
    }

    public function testViewOnlyUserCannotResurrectDeleteLoggedPath(): void
    {
        $ghostId = $this->deleteGhostAsAdmin();
        $this->grantWorkspace(self::VIEW_ONLY);

        $status = $this->move('/' . self::FOLDER . '/source.txt', '/' . self::FOLDER . '/ghost.txt');

        $this->assertSame(403, $status);
        $this->assertSourceUnchanged();
        $this->assertNull(\Pimcore\Model\Asset::getByPath('/' . self::FOLDER . '/ghost.txt'));
        $this->assertNull(\Pimcore\Model\Asset::getById($ghostId, ['force' => true]));
    }

    public function testUserWithoutDeleteOnSourceCannotMoveOverDeleteLoggedPath(): void
    {
        $this->deleteGhostAsUser();
        $this->grantWorkspace(['view' => true, 'list' => true, 'rename' => true, 'publish' => true, 'create' => true]);

        $status = $this->move('/' . self::FOLDER . '/source.txt', '/' . self::FOLDER . '/ghost.txt');

        $this->assertSame(403, $status);
        $this->assertSourceUnchanged();
        $this->assertNull(\Pimcore\Model\Asset::getByPath('/' . self::FOLDER . '/ghost.txt'));
    }

    public function testUserWithoutDeleteOnSourceCannotOverwriteExistingAssetAndDestinationSurvives(): void
    {
        $this->grant([
            $this->assetWorkspace($this->folder, self::ALL_RIGHTS),
            $this->assetWorkspace($this->source, ['view' => true, 'list' => true, 'rename' => true, 'publish' => true, 'create' => true]),
        ]);

        $status = $this->move('/' . self::FOLDER . '/source.txt', '/' . self::FOLDER . '/existing.txt');

        $this->assertSame(403, $status);
        $this->assertFixturesUnchanged();
    }

    public function testFailingSaveOfAuthorisedMoveIsNotReportedAsSuccess(): void
    {
        $this->grantWorkspace(self::ALL_RIGHTS);
        $deepFolder = $this->createDeepFolder();
        $deepPath = $deepFolder->getRealFullPath();

        $status = $this->request('MOVE', '/' . self::FOLDER . '/source.txt', $deepPath . '/moved.txt', unexpectedAsServerError: true);

        $this->assertSame(500, $status);
        $this->assertSourceUnchanged();
        $this->assertNull(\Pimcore\Model\Asset::getByPath($deepPath . '/moved.txt'));
        $this->assertSame(0, \Pimcore\Model\Asset::getById($deepFolder->getId(), ['force' => true])?->getChildAmount());
    }

    public function testUserWithoutCreateOnDestinationFolderCannotMoveAcrossFolders(): void
    {
        $this->grant([
            $this->assetWorkspace($this->folder, self::ALL_RIGHTS),
            $this->assetWorkspace($this->subfolder, ['view' => true, 'list' => true, 'rename' => true, 'publish' => true, 'delete' => true]),
        ]);

        $status = $this->move('/' . self::FOLDER . '/source.txt', '/' . self::FOLDER . '/sub/source.txt');

        $this->assertSame(403, $status);
        $this->assertSourceUnchanged();
        $this->assertNull(\Pimcore\Model\Asset::getByPath('/' . self::FOLDER . '/sub/source.txt'));
    }

    public function testUserWithSettingsAndCreateOnTargetCanMoveAcrossFoldersWithoutPublishOrRename(): void
    {
        $this->grant([
            $this->assetWorkspace($this->folder, ['view' => true, 'list' => true, 'settings' => true]),
            $this->assetWorkspace($this->subfolder, ['view' => true, 'list' => true, 'create' => true]),
        ]);

        $status = $this->move('/' . self::FOLDER . '/source.txt', '/' . self::FOLDER . '/sub/source.txt');

        $this->assertSame(201, $status);
        $moved = \Pimcore\Model\Asset::getByPath('/' . self::FOLDER . '/sub/source.txt');
        $this->assertInstanceOf(\Pimcore\Model\Asset::class, $moved);
        $this->assertSame($this->source->getId(), $moved->getId());
        $this->assertSame(self::SOURCE_DATA, $moved->getData());
        $this->assertNull(\Pimcore\Model\Asset::getByPath('/' . self::FOLDER . '/source.txt'));
    }

    public function testUserWithSettingsAndCreateButWithoutRenameCannotRenameWithinFolder(): void
    {
        $this->grant([
            $this->assetWorkspace($this->folder, ['view' => true, 'list' => true, 'settings' => true, 'create' => true]),
        ]);

        $status = $this->move('/' . self::FOLDER . '/source.txt', '/' . self::FOLDER . '/renamed.txt');

        $this->assertSame(403, $status);
        $this->assertFixturesUnchanged();
        $this->assertNull(\Pimcore\Model\Asset::getByPath('/' . self::FOLDER . '/renamed.txt'));
    }

    public function testUserWithSettingsButWithoutCreateOnTargetCannotMoveAcrossFolders(): void
    {
        $this->grant([
            $this->assetWorkspace($this->folder, ['view' => true, 'list' => true, 'settings' => true]),
            $this->assetWorkspace($this->subfolder, ['view' => true, 'list' => true, 'settings' => true, 'rename' => true, 'publish' => true, 'delete' => true]),
        ]);

        $status = $this->move('/' . self::FOLDER . '/source.txt', '/' . self::FOLDER . '/sub/source.txt');

        $this->assertSame(403, $status);
        $this->assertSourceUnchanged();
        $this->assertNull(\Pimcore\Model\Asset::getByPath('/' . self::FOLDER . '/sub/source.txt'));
    }

    public function testUserWithoutSettingsOnAssetCannotMoveAcrossFolders(): void
    {
        $this->grantWorkspace(['view' => true, 'list' => true, 'rename' => true, 'create' => true, 'publish' => true, 'delete' => true]);

        $status = $this->move('/' . self::FOLDER . '/source.txt', '/' . self::FOLDER . '/sub/source.txt');

        $this->assertSame(403, $status);
        $this->assertSourceUnchanged();
        $this->assertNull(\Pimcore\Model\Asset::getByPath('/' . self::FOLDER . '/sub/source.txt'));
    }

    public function testUserWithOnlyRenameCanRenameButCannotMoveOrOverwrite(): void
    {
        $this->grantWorkspace(['view' => true, 'list' => true, 'rename' => true]);

        $this->assertSame(403, $this->move('/' . self::FOLDER . '/source.txt', '/' . self::FOLDER . '/sub/source.txt'));
        $this->assertFixturesUnchanged();
        $this->assertNull(\Pimcore\Model\Asset::getByPath('/' . self::FOLDER . '/sub/source.txt'));

        $this->assertSame(403, $this->move('/' . self::FOLDER . '/source.txt', '/' . self::FOLDER . '/existing.txt'));
        $this->assertFixturesUnchanged();

        $this->assertSame(201, $this->move('/' . self::FOLDER . '/source.txt', '/' . self::FOLDER . '/renamed.txt'));
        $renamed = \Pimcore\Model\Asset::getByPath('/' . self::FOLDER . '/renamed.txt');
        $this->assertInstanceOf(\Pimcore\Model\Asset::class, $renamed);
        $this->assertSame($this->source->getId(), $renamed->getId());
    }

    /**
     * @return array<string, array{string}>
     */
    public static function lockedOperationProvider(): array
    {
        return [
            'rename' => ['rename'],
            'move' => ['move'],
            'overwrite' => ['overwrite'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('lockedOperationProvider')]
    public function testLockedSourceIsRefusedForEveryOperation(string $operation): void
    {
        $this->grantWorkspace(self::ALL_RIGHTS);
        $this->source->setLocked('self');
        $this->source->save();

        $status = $this->move('/' . self::FOLDER . '/source.txt', $this->destinationFor($operation, '/' . self::FOLDER, 'source.txt'));

        $this->assertSame(403, $status);
        $this->assertFixturesUnchanged();
        $this->assertNull(\Pimcore\Model\Asset::getByPath('/' . self::FOLDER . '/renamed.txt'));
        $this->assertNull(\Pimcore\Model\Asset::getByPath('/' . self::FOLDER . '/sub/source.txt'));
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('lockedOperationProvider')]
    public function testSourceInheritingALockFromItsParentFolderIsRefusedForEveryOperation(string $operation): void
    {
        $locked = $this->createAssetFolder(parentId: $this->folder->getId(), filename: 'locked');
        $inherited = \Pimcore\Model\Asset::create($locked->getId(), ['filename' => 'inherited.txt', 'data' => 'pd-sec-webdav-inherited']);
        $neighbour = \Pimcore\Model\Asset::create($locked->getId(), ['filename' => 'existing.txt', 'data' => 'pd-sec-webdav-neighbour']);
        $locked->setLocked('propagate');
        $locked->save();
        $this->grantWorkspace(self::ALL_RIGHTS);

        $status = $this->move(
            '/' . self::FOLDER . '/locked/inherited.txt',
            $this->destinationFor($operation, '/' . self::FOLDER . '/locked', 'inherited.txt'),
        );

        $this->assertSame(403, $status);
        $survivor = \Pimcore\Model\Asset::getById($inherited->getId(), ['force' => true]);
        $this->assertInstanceOf(\Pimcore\Model\Asset::class, $survivor);
        $this->assertSame('/' . self::FOLDER . '/locked/inherited.txt', $survivor->getRealFullPath());
        $this->assertSame('pd-sec-webdav-inherited', $survivor->getData());
        $survivingNeighbour = \Pimcore\Model\Asset::getById($neighbour->getId(), ['force' => true]);
        $this->assertInstanceOf(\Pimcore\Model\Asset::class, $survivingNeighbour);
        $this->assertSame('pd-sec-webdav-neighbour', $survivingNeighbour->getData());
        $this->assertNull(\Pimcore\Model\Asset::getByPath('/' . self::FOLDER . '/locked/renamed.txt'));
        $this->assertNull(\Pimcore\Model\Asset::getByPath('/' . self::FOLDER . '/sub/inherited.txt'));
    }

    public function testLockedDestinationIsNotOverwritten(): void
    {
        $this->grantWorkspace(self::ALL_RIGHTS);
        $this->existing->setLocked('self');
        $this->existing->save();

        $status = $this->move('/' . self::FOLDER . '/source.txt', '/' . self::FOLDER . '/existing.txt');

        $this->assertSame(403, $status);
        $this->assertFixturesUnchanged();
    }

    /**
     * @return array<string, array{array<string, bool>, array<string, bool>}>
     */
    public static function incompleteOverwriteRightsProvider(): array
    {
        $all = ['view' => true, 'list' => true, 'rename' => true, 'publish' => true, 'create' => true, 'delete' => true, 'settings' => true];

        return [
            'no delete on destination' => [$all, [...$all, 'delete' => false]],
            'no publish on destination' => [$all, [...$all, 'publish' => false]],
            'no delete on source' => [[...$all, 'delete' => false], $all],
        ];
    }

    /**
     * @param array<string, bool> $sourceRights
     * @param array<string, bool> $destinationRights
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('incompleteOverwriteRightsProvider')]
    public function testOverwriteMissingOneRequiredRightIsRefusedAndBothAssetsSurvive(array $sourceRights, array $destinationRights): void
    {
        $this->grant([
            $this->assetWorkspace($this->folder, self::ALL_RIGHTS),
            $this->assetWorkspace($this->source, $sourceRights),
            $this->assetWorkspace($this->existing, $destinationRights),
        ]);

        $status = $this->move('/' . self::FOLDER . '/source.txt', '/' . self::FOLDER . '/existing.txt');

        $this->assertSame(403, $status);
        $this->assertFixturesUnchanged();
    }

    public function testCrossFolderOverwriteWithExactlyTheRequiredRightsKeepsDestinationIdAndRemovesSource(): void
    {
        $occupant = \Pimcore\Model\Asset::create($this->subfolder->getId(), ['filename' => 'source.txt', 'data' => 'pd-sec-webdav-occupant']);
        $this->grant([
            $this->assetWorkspace($this->folder, ['view' => true, 'list' => true, 'settings' => true, 'delete' => true]),
            $this->assetWorkspace($this->subfolder, ['view' => true, 'list' => true, 'create' => true, 'delete' => true, 'publish' => true]),
        ]);

        $status = $this->move('/' . self::FOLDER . '/source.txt', '/' . self::FOLDER . '/sub/source.txt');

        $this->assertSame(204, $status);
        $this->assertAssetGone($occupant->getId());
        $moved = \Pimcore\Model\Asset::getByPath('/' . self::FOLDER . '/sub/source.txt');
        $this->assertInstanceOf(\Pimcore\Model\Asset::class, $moved);
        $this->assertSame($this->source->getId(), $moved->getId());
        $this->assertSame(self::SOURCE_DATA, $moved->getData());
    }

    /**
     * @return array<string, array{array<string, bool>, array<string, bool>}>
     */
    public static function incompleteCrossFolderOverwriteRightsProvider(): array
    {
        $source = ['view' => true, 'list' => true, 'settings' => true, 'delete' => true];
        $destination = ['view' => true, 'list' => true, 'create' => true, 'delete' => true, 'publish' => true];

        return [
            'no delete on destination' => [$source, [...$destination, 'delete' => false]],
            'no publish on destination' => [$source, [...$destination, 'publish' => false]],
            'no delete on source' => [[...$source, 'delete' => false], $destination],
            'no create on destination parent' => [$source, [...$destination, 'create' => false]],
            'no settings on source' => [[...$source, 'settings' => false], $destination],
        ];
    }

    /**
     * @param array<string, bool> $sourceRights
     * @param array<string, bool> $destinationRights
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('incompleteCrossFolderOverwriteRightsProvider')]
    public function testCrossFolderOverwriteMissingOneRequiredRightIsRefusedAndBothAssetsSurvive(array $sourceRights, array $destinationRights): void
    {
        $occupant = \Pimcore\Model\Asset::create($this->subfolder->getId(), ['filename' => 'source.txt', 'data' => 'pd-sec-webdav-occupant']);
        $this->grant([
            $this->assetWorkspace($this->folder, $sourceRights),
            $this->assetWorkspace($this->subfolder, $destinationRights),
        ]);

        $status = $this->move('/' . self::FOLDER . '/source.txt', '/' . self::FOLDER . '/sub/source.txt');

        $this->assertSame(403, $status);
        $this->assertSourceUnchanged();
        $survivingOccupant = \Pimcore\Model\Asset::getById($occupant->getId(), ['force' => true]);
        $this->assertInstanceOf(\Pimcore\Model\Asset::class, $survivingOccupant, 'Destination asset was deleted.');
        $this->assertSame('pd-sec-webdav-occupant', $survivingOccupant->getData());
        $this->assertSame('/' . self::FOLDER . '/sub/source.txt', $survivingOccupant->getRealFullPath());
    }

    public function testFileMovedOntoFolderIsConflictAndFolderSubtreeSurvives(): void
    {
        $this->grantWorkspace(self::ALL_RIGHTS);
        $child = \Pimcore\Model\Asset::create($this->subfolder->getId(), ['filename' => 'child.txt', 'data' => 'pd-sec-webdav-child']);

        $status = $this->move('/' . self::FOLDER . '/source.txt', '/' . self::FOLDER . '/sub');

        $this->assertSame(409, $status);
        $this->assertSourceUnchanged();
        $this->assertInstanceOf(\Pimcore\Model\Asset\Folder::class, \Pimcore\Model\Asset::getById($this->subfolder->getId(), ['force' => true]));
        $survivingChild = \Pimcore\Model\Asset::getById($child->getId(), ['force' => true]);
        $this->assertInstanceOf(\Pimcore\Model\Asset::class, $survivingChild);
        $this->assertSame('/' . self::FOLDER . '/sub/child.txt', $survivingChild->getRealFullPath());
        $this->assertSame('pd-sec-webdav-child', $survivingChild->getData());
    }

    public function testFolderMovedOntoFileIsConflictAndFileSurvives(): void
    {
        $this->grantWorkspace(self::ALL_RIGHTS);

        $status = $this->move('/' . self::FOLDER . '/sub', '/' . self::FOLDER . '/existing.txt');

        $this->assertSame(409, $status);
        $this->assertFixturesUnchanged();
        $folder = \Pimcore\Model\Asset::getById($this->subfolder->getId(), ['force' => true]);
        $this->assertInstanceOf(\Pimcore\Model\Asset\Folder::class, $folder);
        $this->assertSame('/' . self::FOLDER . '/sub', $folder->getRealFullPath());
    }

    public function testDeleteLogEntryOfAnotherUserIsNotRestored(): void
    {
        $ghostId = $this->deleteGhostAsAdmin();
        $this->grantWorkspace(self::ALL_RIGHTS);

        $status = $this->move('/' . self::FOLDER . '/source.txt', '/' . self::FOLDER . '/ghost.txt');

        $this->assertSame(201, $status);
        $this->assertAssetGone($ghostId);
        $result = \Pimcore\Model\Asset::getByPath('/' . self::FOLDER . '/ghost.txt');
        $this->assertInstanceOf(\Pimcore\Model\Asset::class, $result);
        $this->assertSame($this->source->getId(), $result->getId());
        $this->assertSame(self::SOURCE_DATA, $result->getData());
        $this->assertNull(\Pimcore\Model\Asset::getByPath('/' . self::FOLDER . '/source.txt'));
    }

    public function testDeleteLogEntryWithoutUserIsNotRestored(): void
    {
        $ghostId = $this->deleteGhostAsAdmin();
        $log = \Pimcore\Model\Asset\WebDAV\Service::getDeleteLog();
        $entry = $log['/' . self::FOLDER . '/ghost.txt'];
        $log['/' . self::FOLDER . '/ghost.txt'] = ['id' => $entry['id'], 'timestamp' => $entry['timestamp'], 'data' => $entry['data']];
        \Pimcore\Model\Asset\WebDAV\Service::saveDeleteLog($log);
        $this->grantWorkspace(self::ALL_RIGHTS);

        $status = $this->move('/' . self::FOLDER . '/source.txt', '/' . self::FOLDER . '/ghost.txt');

        $this->assertSame(201, $status);
        $this->assertAssetGone($ghostId);
        $result = \Pimcore\Model\Asset::getByPath('/' . self::FOLDER . '/ghost.txt');
        $this->assertInstanceOf(\Pimcore\Model\Asset::class, $result);
        $this->assertSame($this->source->getId(), $result->getId());
    }

    public function testDeleteLogEntryOfTheSameUserIsRestoredByTheSaveFlow(): void
    {
        $this->grantWorkspace(self::ALL_RIGHTS);
        $ghost = $this->createTextAsset('ghost.txt', self::GHOST_DATA);

        $this->assertSame(204, $this->request('DELETE', '/' . self::FOLDER . '/ghost.txt'));
        $this->assertNull(\Pimcore\Model\Asset::getById($ghost->getId(), ['force' => true]));

        $status = $this->move('/' . self::FOLDER . '/source.txt', '/' . self::FOLDER . '/ghost.txt');

        $this->assertSame(201, $status);
        $restored = \Pimcore\Model\Asset::getByPath('/' . self::FOLDER . '/ghost.txt');
        $this->assertInstanceOf(\Pimcore\Model\Asset::class, $restored);
        $this->assertSame($ghost->getId(), $restored->getId());
        $this->assertSame(self::SOURCE_DATA, $restored->getData());
        $this->assertNull(\Pimcore\Model\Asset::getByPath('/' . self::FOLDER . '/source.txt'));
    }

    public function testRestoreOfOwnDeleteLoggedPathWithoutCreateOnTheFolderIsForbidden(): void
    {
        $this->grantWorkspace(self::ALL_RIGHTS);
        $ghost = $this->createTextAsset('ghost.txt', self::GHOST_DATA);
        $this->assertSame(204, $this->request('DELETE', '/' . self::FOLDER . '/ghost.txt'));
        $this->grantWorkspace(['view' => true, 'list' => true, 'rename' => true, 'publish' => true, 'delete' => true, 'settings' => true]);

        $status = $this->move('/' . self::FOLDER . '/source.txt', '/' . self::FOLDER . '/ghost.txt');

        $this->assertSame(403, $status);
        $this->assertSourceUnchanged();
        $this->assertAssetGone($ghost->getId());
        $this->assertNull(\Pimcore\Model\Asset::getByPath('/' . self::FOLDER . '/ghost.txt'));
    }

    public function testSourceWithoutListRightIsAnsweredLikeAMissingSource(): void
    {
        $this->grant([
            $this->assetWorkspace($this->folder, self::ALL_RIGHTS),
            $this->assetWorkspace($this->source, ['view' => false, 'list' => false]),
        ]);

        $status = $this->move('/' . self::FOLDER . '/source.txt', '/' . self::FOLDER . '/renamed.txt');

        $this->assertSame(404, $status);
        $this->assertFixturesUnchanged();
        $this->assertNull(\Pimcore\Model\Asset::getByPath('/' . self::FOLDER . '/renamed.txt'));
    }

    public function testDestinationWithoutListRightIsAnsweredAsTakenAndSurvives(): void
    {
        $this->grant([
            $this->assetWorkspace($this->folder, self::ALL_RIGHTS),
            $this->assetWorkspace($this->existing, ['view' => false, 'list' => false]),
        ]);

        $status = $this->move('/' . self::FOLDER . '/source.txt', '/' . self::FOLDER . '/existing.txt');

        $this->assertSame(409, $status);
        $this->assertFixturesUnchanged();
    }

    public function testLockedFileRefusesSetNameWithoutTheMoveGuard(): void
    {
        $this->grantWorkspace(self::ALL_RIGHTS);
        $this->source->setLocked('self');
        $this->source->save();

        $thrown = null;
        try {
            (new \Pimcore\Model\Asset\WebDAV\File(\Pimcore\Model\Asset::getById($this->source->getId(), ['force' => true])))->setName('renamed.txt');
        } catch (\Sabre\DAV\Exception\Forbidden $e) {
            $thrown = $e;
        }

        $this->assertInstanceOf(\Sabre\DAV\Exception\Forbidden::class, $thrown);
        $this->assertFixturesUnchanged();
        $this->assertNull(\Pimcore\Model\Asset::getByPath('/' . self::FOLDER . '/renamed.txt'));
    }

    public function testUserWithoutPublishCannotOverwriteExistingAssetThroughWebdavAction(): void
    {
        $this->grantWorkspace(['view' => true, 'list' => true, 'rename' => true, 'create' => true, 'delete' => true]);

        $result = $this->webdavActionRequest($this->user, 'MOVE', '/' . self::FOLDER . '/source.txt', '/' . self::FOLDER . '/existing.txt');

        $this->assertSame(403, $result['status'], $result['body']);
        $this->assertFixturesUnchanged();
    }

    public function testViewOnlyUserCannotRenameThroughWebdavAction(): void
    {
        $result = $this->webdavActionRequest($this->user, 'MOVE', '/' . self::FOLDER . '/source.txt', '/' . self::FOLDER . '/renamed.txt');

        $this->assertSame(403, $result['status'], $result['body']);
        $this->assertFixturesUnchanged();
        $this->assertNull(\Pimcore\Model\Asset::getByPath('/' . self::FOLDER . '/renamed.txt'));
    }

    public function testUserWithRenameOnlyCanRenameThroughWebdavAction(): void
    {
        $this->grantWorkspace(['view' => true, 'list' => true, 'rename' => true]);

        $result = $this->webdavActionRequest($this->user, 'MOVE', '/' . self::FOLDER . '/source.txt', '/' . self::FOLDER . '/renamed.txt');

        $this->assertSame(201, $result['status'], $result['body']);
        $renamed = \Pimcore\Model\Asset::getByPath('/' . self::FOLDER . '/renamed.txt');
        $this->assertInstanceOf(\Pimcore\Model\Asset::class, $renamed);
        $this->assertSame($this->source->getId(), $renamed->getId());
    }

    public function testFolderMovedOntoOwnDeleteLoggedFilePathIsRenamedAndTheSubtreeSurvives(): void
    {
        $this->deleteGhostAsUser();
        [$child] = $this->createProtectedChildren(withLocked: false);

        $status = $this->move('/' . self::FOLDER . '/sub', '/' . self::FOLDER . '/ghost.txt');

        $this->assertSame(201, $status);
        $renamed = \Pimcore\Model\Asset::getByPath('/' . self::FOLDER . '/ghost.txt');
        $this->assertInstanceOf(\Pimcore\Model\Asset\Folder::class, $renamed);
        $this->assertSame($this->subfolder->getId(), $renamed->getId());
        $this->assertNull(\Pimcore\Model\Asset::getByPath('/' . self::FOLDER . '/sub'));
        $this->assertSame('/' . self::FOLDER . '/ghost.txt/child.txt', \Pimcore\Model\Asset::getById($child->getId(), ['force' => true])?->getRealFullPath());
    }

    public function testFolderHoldingALockedChildMovedOntoOwnDeleteLoggedFilePathIsRefusedAndTheSubtreeSurvives(): void
    {
        $this->deleteGhostAsUser();
        [$child, $locked] = $this->createProtectedChildren();

        $status = $this->move('/' . self::FOLDER . '/sub', '/' . self::FOLDER . '/ghost.txt');

        $this->assertSame(403, $status);
        $this->assertSame('/' . self::FOLDER . '/sub', \Pimcore\Model\Asset::getById($this->subfolder->getId(), ['force' => true])?->getRealFullPath());
        $this->assertSame('/' . self::FOLDER . '/sub/child.txt', \Pimcore\Model\Asset::getById($child->getId(), ['force' => true])?->getRealFullPath());
        $this->assertSame('/' . self::FOLDER . '/sub/locked.txt', \Pimcore\Model\Asset::getById($locked->getId(), ['force' => true])?->getRealFullPath());
        $this->assertNull(\Pimcore\Model\Asset::getByPath('/' . self::FOLDER . '/ghost.txt'));
    }

    public function testFolderMovedOntoOwnDeleteLoggedFilePathWithoutRenameRightIsForbiddenAndTheSubtreeSurvives(): void
    {
        $this->deleteGhostAsUser();
        [$child] = $this->createProtectedChildren(withLocked: false);
        $this->grant([
            $this->assetWorkspace($this->folder, ['view' => true, 'list' => true, 'create' => true, 'publish' => true, 'delete' => true, 'settings' => true]),
            $this->assetWorkspace($child, ['view' => true, 'list' => true]),
        ]);

        $status = $this->move('/' . self::FOLDER . '/sub', '/' . self::FOLDER . '/ghost.txt');

        $this->assertSame(403, $status);
        $this->assertSame('/' . self::FOLDER . '/sub', \Pimcore\Model\Asset::getById($this->subfolder->getId(), ['force' => true])?->getRealFullPath());
        $this->assertSame('/' . self::FOLDER . '/sub/child.txt', \Pimcore\Model\Asset::getById($child->getId(), ['force' => true])?->getRealFullPath());
        $this->assertNull(\Pimcore\Model\Asset::getByPath('/' . self::FOLDER . '/ghost.txt'));
    }

    public function testFileMovedOntoPathLoggedAsAFolderIsRenamedAndNotRestored(): void
    {
        $this->grantWorkspace(self::ALL_RIGHTS);
        $logged = $this->createAssetFolder(parentId: $this->folder->getId(), filename: 'logged');
        $this->writeDeleteLogEntry('/' . self::FOLDER . '/logged.txt', $logged, $this->user->getId());

        $status = $this->move('/' . self::FOLDER . '/source.txt', '/' . self::FOLDER . '/logged.txt');

        $this->assertSame(201, $status);
        $renamed = \Pimcore\Model\Asset::getByPath('/' . self::FOLDER . '/logged.txt');
        $this->assertInstanceOf(\Pimcore\Model\Asset::class, $renamed);
        $this->assertSame($this->source->getId(), $renamed->getId());
        $this->assertSame(self::SOURCE_DATA, $renamed->getData());
        $this->assertInstanceOf(\Pimcore\Model\Asset\Folder::class, \Pimcore\Model\Asset::getById($logged->getId(), ['force' => true]));
        $this->assertSame('/' . self::FOLDER . '/logged', \Pimcore\Model\Asset::getById($logged->getId(), ['force' => true])?->getRealFullPath());
    }

    public function testFolderMovedOntoPathLoggedAsAFolderIsRenamedAndTheSubtreeSurvives(): void
    {
        [$child] = $this->createProtectedChildren(withLocked: false);
        $this->grantWorkspace(self::ALL_RIGHTS);
        $logged = $this->createAssetFolder(parentId: $this->folder->getId(), filename: 'logged');
        $this->writeDeleteLogEntry('/' . self::FOLDER . '/renamed', $logged, $this->user->getId());

        $status = $this->move('/' . self::FOLDER . '/sub', '/' . self::FOLDER . '/renamed');

        $this->assertSame(201, $status);
        $renamed = \Pimcore\Model\Asset::getByPath('/' . self::FOLDER . '/renamed');
        $this->assertInstanceOf(\Pimcore\Model\Asset\Folder::class, $renamed);
        $this->assertSame($this->subfolder->getId(), $renamed->getId());
        $this->assertSame('/' . self::FOLDER . '/renamed/child.txt', \Pimcore\Model\Asset::getById($child->getId(), ['force' => true])?->getRealFullPath());
        $this->assertSame('/' . self::FOLDER . '/logged', \Pimcore\Model\Asset::getById($logged->getId(), ['force' => true])?->getRealFullPath());
    }

    public function testControlFolderMovedOntoAnEmptySiblingFolderReplacesIt(): void
    {
        $this->grantWorkspace(self::ALL_RIGHTS);
        $other = $this->createAssetFolder(parentId: $this->folder->getId(), filename: 'other');
        $child = $this->createSubfolderAsset('child.txt', 'pd-sec-webdav-child-data');

        $status = $this->move('/' . self::FOLDER . '/sub', '/' . self::FOLDER . '/other');

        $this->assertSame(204, $status);
        $this->assertAssetGone($other->getId());
        $this->assertSame('/' . self::FOLDER . '/other', \Pimcore\Model\Asset::getById($this->subfolder->getId(), ['force' => true])?->getRealFullPath());
        $this->assertSame('/' . self::FOLDER . '/other/child.txt', \Pimcore\Model\Asset::getById($child->getId(), ['force' => true])?->getRealFullPath());
    }

    public function testControlFolderMovedAcrossFoldersOverwritesASameNamedFolder(): void
    {
        $this->grantWorkspace(self::ALL_RIGHTS);
        $nested = $this->createAssetFolder(parentId: $this->subfolder->getId(), filename: 'inner');
        $occupant = $this->createAssetFolder(parentId: $this->folder->getId(), filename: 'inner');
        $occupantChild = \Pimcore\Model\Asset::create($occupant->getId(), ['filename' => 'old.txt', 'data' => 'pd-sec-webdav-old-data']);
        $child = \Pimcore\Model\Asset::create($nested->getId(), ['filename' => 'child.txt', 'data' => 'pd-sec-webdav-child-data']);

        $status = $this->move('/' . self::FOLDER . '/sub/inner', '/' . self::FOLDER . '/inner');

        $this->assertSame(204, $status);
        $this->assertAssetGone($occupant->getId());
        $this->assertAssetGone($occupantChild->getId());
        $this->assertSame('/' . self::FOLDER . '/inner', \Pimcore\Model\Asset::getById($nested->getId(), ['force' => true])?->getRealFullPath());
        $this->assertSame('/' . self::FOLDER . '/inner/child.txt', \Pimcore\Model\Asset::getById($child->getId(), ['force' => true])?->getRealFullPath());
    }

    public function testFolderMovedAcrossFoldersOntoAFolderWithAProtectedChildIsRefusedAndBothSurvive(): void
    {
        $nested = $this->createAssetFolder(parentId: $this->subfolder->getId(), filename: 'inner');
        $occupant = $this->createAssetFolder(parentId: $this->folder->getId(), filename: 'inner');
        $protected = \Pimcore\Model\Asset::create($occupant->getId(), ['filename' => 'old.txt', 'data' => 'pd-sec-webdav-old-data']);
        $this->grant([
            $this->assetWorkspace($this->folder, self::ALL_RIGHTS),
            $this->assetWorkspace($protected, [...self::ALL_RIGHTS, 'delete' => false]),
        ]);

        $status = $this->move('/' . self::FOLDER . '/sub/inner', '/' . self::FOLDER . '/inner');

        $this->assertSame(403, $status);
        $this->assertSame('/' . self::FOLDER . '/sub/inner', \Pimcore\Model\Asset::getById($nested->getId(), ['force' => true])?->getRealFullPath());
        $this->assertSame('/' . self::FOLDER . '/inner', \Pimcore\Model\Asset::getById($occupant->getId(), ['force' => true])?->getRealFullPath());
        $this->assertSame('/' . self::FOLDER . '/inner/old.txt', \Pimcore\Model\Asset::getById($protected->getId(), ['force' => true])?->getRealFullPath());
    }

    private function createSubfolderAsset(string $filename, string $data): \Pimcore\Model\Asset
    {
        return \Pimcore\Model\Asset::create($this->subfolder->getId(), ['filename' => $filename, 'data' => $data]);
    }

    /**
     * @return array{\Pimcore\Model\Asset, \Pimcore\Model\Asset}
     */
    private function createProtectedChildren(bool $withLocked = true): array
    {
        $child = $this->createSubfolderAsset('child.txt', 'pd-sec-webdav-child-data');
        $locked = $child;
        if ($withLocked) {
            $locked = $this->createSubfolderAsset('locked.txt', 'pd-sec-webdav-locked-data');
            $locked->setLocked('self');
            $locked->save();
        }
        $this->grant([
            $this->assetWorkspace($this->folder, self::ALL_RIGHTS),
            $this->assetWorkspace($child, ['view' => true, 'list' => true, 'rename' => true, 'settings' => true]),
        ]);

        return [$child, $locked];
    }

    private function writeDeleteLogEntry(string $path, \Pimcore\Model\Asset $asset, int $userId): void
    {
        $reloaded = \Pimcore\Model\Asset::getById($asset->getId(), ['force' => true]);
        $reloaded->setInDumpState(true);
        $log = \Pimcore\Model\Asset\WebDAV\Service::getDeleteLog();
        $log[$path] = ['id' => $reloaded->getId(), 'timestamp' => time(), 'userId' => $userId, 'data' => \Pimcore\Tool\Serialize::serialize($reloaded)];
        $reloaded->setInDumpState(false);
        \Pimcore\Model\Asset\WebDAV\Service::saveDeleteLog($log);
    }

    public function testUserWithoutRenameCannotRenameWithinFolder(): void
    {
        $this->grantWorkspace(['view' => true, 'list' => true, 'create' => true, 'publish' => true, 'delete' => true]);

        $status = $this->move('/' . self::FOLDER . '/source.txt', '/' . self::FOLDER . '/renamed.txt');

        $this->assertSame(403, $status);
        $this->assertFixturesUnchanged();
        $this->assertNull(\Pimcore\Model\Asset::getByPath('/' . self::FOLDER . '/renamed.txt'));
    }

    public function testUserWithRenameCreatePublishAndDeleteCanRenameWithinFolder(): void
    {
        $this->grantWorkspace(['view' => true, 'list' => true, 'rename' => true, 'create' => true, 'publish' => true, 'delete' => true]);

        $status = $this->move('/' . self::FOLDER . '/source.txt', '/' . self::FOLDER . '/renamed.txt');

        $this->assertSame(201, $status);
        $renamed = \Pimcore\Model\Asset::getByPath('/' . self::FOLDER . '/renamed.txt');
        $this->assertInstanceOf(\Pimcore\Model\Asset::class, $renamed);
        $this->assertSame($this->source->getId(), $renamed->getId());
        $this->assertNull(\Pimcore\Model\Asset::getByPath('/' . self::FOLDER . '/source.txt'));
    }

    public function testRenameRecordsActingUserAsModifier(): void
    {
        $this->grantWorkspace(self::ALL_RIGHTS);
        $this->assertNotSame($this->user->getId(), $this->reloadedSource()->getUserModification());

        $this->assertSame(201, $this->move('/' . self::FOLDER . '/source.txt', '/' . self::FOLDER . '/renamed.txt'));

        $this->assertSame($this->user->getId(), $this->reloadedSource()->getUserModification());
    }

    public function testCrossFolderMoveRecordsActingUserAsModifier(): void
    {
        $this->grantWorkspace(self::ALL_RIGHTS);
        $this->assertNotSame($this->user->getId(), $this->reloadedSource()->getUserModification());

        $this->assertSame(201, $this->move('/' . self::FOLDER . '/source.txt', '/' . self::FOLDER . '/sub/source.txt'));

        $moved = $this->reloadedSource();
        $this->assertSame('/' . self::FOLDER . '/sub/source.txt', $moved->getRealFullPath());
        $this->assertSame($this->user->getId(), $moved->getUserModification());
    }

    public function testOverwriteRecordsActingUserAsModifierOfSurvivingAsset(): void
    {
        $this->grantWorkspace(self::ALL_RIGHTS);

        $this->assertSame(204, $this->move('/' . self::FOLDER . '/source.txt', '/' . self::FOLDER . '/existing.txt'));

        $existing = \Pimcore\Model\Asset::getById($this->existing->getId(), ['force' => true]);
        $this->assertInstanceOf(\Pimcore\Model\Asset::class, $existing);
        $this->assertSame($this->user->getId(), $existing->getUserModification());
    }

    public function testControlAuthorisationOfOneMoveDoesNotCoverAnotherDestination(): void
    {
        $this->grantWorkspace(self::ALL_RIGHTS);
        $tree = new \Pimcore\Model\Asset\WebDAV\Tree(new \Pimcore\Model\Asset\WebDAV\Folder(\Pimcore\Model\Asset::getById(1)));
        $tree->assertMoveAllowed(self::FOLDER . '/source.txt', self::FOLDER . '/authorised.txt');
        $this->grantWorkspace(['view' => true, 'list' => true]);

        $thrown = null;
        try {
            $tree->move(self::FOLDER . '/source.txt', self::FOLDER . '/other.txt');
        } catch (\Sabre\DAV\Exception\Forbidden $e) {
            $thrown = $e;
        }

        $this->assertInstanceOf(\Sabre\DAV\Exception\Forbidden::class, $thrown);
        $this->assertFixturesUnchanged();
    }

    public function testMoveOfMissingSourceIsNotFound(): void
    {
        $this->grantWorkspace(self::ALL_RIGHTS);

        $status = $this->move('/' . self::FOLDER . '/missing.txt', '/' . self::FOLDER . '/renamed.txt');

        $this->assertSame(404, $status);
        $this->assertFixturesUnchanged();
        $this->assertNull(\Pimcore\Model\Asset::getByPath('/' . self::FOLDER . '/renamed.txt'));
    }

    public function testTreeMoveToMissingDestinationFolderIsNotFound(): void
    {
        $this->grantWorkspace(self::ALL_RIGHTS);
        $tree = new \Pimcore\Model\Asset\WebDAV\Tree(new \Pimcore\Model\Asset\WebDAV\Folder(\Pimcore\Model\Asset::getById(1)));

        $thrown = null;
        try {
            $tree->move(self::FOLDER . '/source.txt', self::FOLDER . '/missing-folder/source.txt');
        } catch (\Sabre\DAV\Exception\NotFound $e) {
            $thrown = $e;
        }

        $this->assertInstanceOf(\Sabre\DAV\Exception\NotFound::class, $thrown);
        $this->assertSourceUnchanged();
    }

    public function testViewOnlyUserCannotRenameFolder(): void
    {
        $status = $this->move('/' . self::FOLDER . '/sub', '/' . self::FOLDER . '/sub-renamed');

        $this->assertSame(403, $status);
        $this->assertNotNull(\Pimcore\Model\Asset::getByPath('/' . self::FOLDER . '/sub'));
        $this->assertNull(\Pimcore\Model\Asset::getByPath('/' . self::FOLDER . '/sub-renamed'));
    }

    public function testUnauthenticatedMoveIsForbidden(): void
    {
        $this->authenticate(null);

        $status = $this->move('/' . self::FOLDER . '/source.txt', '/' . self::FOLDER . '/renamed.txt');

        $this->assertSame(403, $status);
        $this->assertFixturesUnchanged();
    }

    public function testUserWithFullWorkspaceCanRename(): void
    {
        $this->grantWorkspace(self::ALL_RIGHTS);

        $status = $this->move('/' . self::FOLDER . '/source.txt', '/' . self::FOLDER . '/renamed.txt');

        $this->assertSame(201, $status);
        $renamed = \Pimcore\Model\Asset::getByPath('/' . self::FOLDER . '/renamed.txt');
        $this->assertInstanceOf(\Pimcore\Model\Asset::class, $renamed);
        $this->assertSame($this->source->getId(), $renamed->getId());
        $this->assertSame(self::SOURCE_DATA, $renamed->getData());
        $this->assertNull(\Pimcore\Model\Asset::getByPath('/' . self::FOLDER . '/source.txt'));
    }

    public function testUserWithFullWorkspaceCanOverwrite(): void
    {
        $this->grantWorkspace(self::ALL_RIGHTS);

        $status = $this->move('/' . self::FOLDER . '/source.txt', '/' . self::FOLDER . '/existing.txt');

        $this->assertSame(204, $status);
        $existing = \Pimcore\Model\Asset::getById($this->existing->getId(), ['force' => true]);
        $this->assertInstanceOf(\Pimcore\Model\Asset::class, $existing);
        $this->assertSame(self::SOURCE_DATA, $existing->getData());
        $this->assertNull(\Pimcore\Model\Asset::getById($this->source->getId(), ['force' => true]));
    }

    public function testControlRefusedOverwriteOfDeleteLoggedPathLeavesNoTrace(): void
    {
        $ghostId = $this->deleteGhostAsUser();
        $this->grantWorkspace(['view' => true, 'list' => true, 'rename' => true, 'publish' => true, 'create' => true]);

        $this->assertSame(403, $this->move('/' . self::FOLDER . '/source.txt', '/' . self::FOLDER . '/ghost.txt'));

        $this->assertSourceUnchanged();
        $this->assertNull(\Pimcore\Model\Asset::getById($ghostId, ['force' => true]));
        $this->assertNull(\Pimcore\Model\Asset::getByPath('/' . self::FOLDER . '/ghost.txt'));
    }

    public function testExistingDestinationFolderSurvivesMoveWithoutRenameRight(): void
    {
        $this->grantWorkspace(['view' => true, 'list' => true, 'create' => true, 'publish' => true, 'delete' => true]);
        $child = \Pimcore\Model\Asset::create($this->subfolder->getId(), ['filename' => 'child.txt', 'data' => 'pd-sec-webdav-child']);

        $status = $this->move('/' . self::FOLDER . '/source.txt', '/' . self::FOLDER . '/sub');

        $this->assertSame(409, $status);
        $this->assertSourceUnchanged();
        $this->assertInstanceOf(\Pimcore\Model\Asset\Folder::class, \Pimcore\Model\Asset::getById($this->subfolder->getId(), ['force' => true]));
        $survivingChild = \Pimcore\Model\Asset::getById($child->getId(), ['force' => true]);
        $this->assertInstanceOf(\Pimcore\Model\Asset::class, $survivingChild);
        $this->assertSame('/' . self::FOLDER . '/sub/child.txt', $survivingChild->getRealFullPath());
    }

    public function testCrossFolderMoveToTakenPathIsRefusedBeforeDestinationIsDeleted(): void
    {
        $this->grantWorkspace(self::ALL_RIGHTS);
        $occupant = \Pimcore\Model\Asset::create($this->subfolder->getId(), ['filename' => 'source.txt', 'data' => 'pd-sec-webdav-occupant']);
        $destination = \Pimcore\Model\Asset::create($this->subfolder->getId(), ['filename' => 'other.txt', 'data' => 'pd-sec-webdav-destination']);

        $status = $this->request('MOVE', '/' . self::FOLDER . '/source.txt', '/' . self::FOLDER . '/sub/other.txt', unexpectedAsServerError: true);

        $this->assertSame(409, $status);
        $this->assertSourceUnchanged();
        $survivingDestination = \Pimcore\Model\Asset::getById($destination->getId(), ['force' => true]);
        $this->assertInstanceOf(\Pimcore\Model\Asset::class, $survivingDestination, 'Destination asset was deleted.');
        $this->assertSame('pd-sec-webdav-destination', $survivingDestination->getData());
        $survivingOccupant = \Pimcore\Model\Asset::getById($occupant->getId(), ['force' => true]);
        $this->assertInstanceOf(\Pimcore\Model\Asset::class, $survivingOccupant);
        $this->assertSame('pd-sec-webdav-occupant', $survivingOccupant->getData());
    }

    public function testOverwriteWithoutRenameRightSucceedsWhenTheDeleteLogEntryIsGone(): void
    {
        $this->grantWorkspace(['view' => true, 'list' => true, 'create' => true, 'publish' => true, 'delete' => true]);
        $destinationId = $this->existing->getId();

        $status = $this->request(
            'MOVE',
            '/' . self::FOLDER . '/source.txt',
            '/' . self::FOLDER . '/existing.txt',
            afterDestinationDeleted: static function (): void {
                file_put_contents(\Pimcore\Model\Asset\WebDAV\Service::getDeleteLogFile(), 'pd-sec-undecodable-delete-log');
            },
        );

        $this->assertSame(204, $status);
        $this->assertNull(\Pimcore\Model\Asset::getById($destinationId, ['force' => true]));
        $this->assertNull(\Pimcore\Model\Asset::getByPath('/' . self::FOLDER . '/source.txt'));
        $result = \Pimcore\Model\Asset::getByPath('/' . self::FOLDER . '/existing.txt');
        $this->assertInstanceOf(\Pimcore\Model\Asset::class, $result);
        $this->assertSame($this->source->getId(), $result->getId());
        $this->assertSame(self::SOURCE_DATA, $result->getData());
    }

    public function testCrossFolderMoveOntoDestinationOfAnotherNameIsRefusedBeforeItIsDeleted(): void
    {
        $this->grantWorkspace(self::ALL_RIGHTS);
        $destination = \Pimcore\Model\Asset::create($this->subfolder->getId(), ['filename' => 'other.txt', 'data' => 'pd-sec-webdav-destination']);

        $status = $this->request('MOVE', '/' . self::FOLDER . '/source.txt', '/' . self::FOLDER . '/sub/other.txt', unexpectedAsServerError: true);

        $this->assertSame(409, $status);
        $this->assertSourceUnchanged();
        $survivingDestination = \Pimcore\Model\Asset::getById($destination->getId(), ['force' => true]);
        $this->assertInstanceOf(\Pimcore\Model\Asset::class, $survivingDestination, 'Destination asset was deleted.');
        $this->assertSame('/' . self::FOLDER . '/sub/other.txt', $survivingDestination->getRealFullPath());
        $this->assertNull(\Pimcore\Model\Asset::getByPath('/' . self::FOLDER . '/sub/source.txt'));
    }

    public function testControlCrossFolderOverwriteOfSameNamedAssetStillWorks(): void
    {
        $this->grantWorkspace(self::ALL_RIGHTS);
        $occupant = \Pimcore\Model\Asset::create($this->subfolder->getId(), ['filename' => 'source.txt', 'data' => 'pd-sec-webdav-occupant']);

        $status = $this->move('/' . self::FOLDER . '/source.txt', '/' . self::FOLDER . '/sub/source.txt');

        $this->assertSame(204, $status);
        $moved = \Pimcore\Model\Asset::getByPath('/' . self::FOLDER . '/sub/source.txt');
        $this->assertInstanceOf(\Pimcore\Model\Asset::class, $moved);
        $this->assertSame($this->source->getId(), $moved->getId());
        $this->assertSame(self::SOURCE_DATA, $moved->getData());
        $this->assertNull(\Pimcore\Model\Asset::getById($occupant->getId(), ['force' => true]));
    }

    private function move(string $sourcePath, string $destinationPath): int
    {
        return $this->request('MOVE', $sourcePath, $destinationPath);
    }

    private function assertAssetGone(int $id): void
    {
        $this->assertNull(\Pimcore\Model\Asset::getById($id, ['force' => true])?->getRealFullPath(), 'Asset ' . $id . ' still exists.');
    }

    private function destinationFor(string $operation, string $directory, string $name): string
    {
        return match ($operation) {
            'rename' => $directory . '/renamed.txt',
            'move' => '/' . self::FOLDER . '/sub/' . $name,
            'overwrite' => $directory . '/existing.txt',
        };
    }

    private function deleteGhostAsUser(): int
    {
        $ghost = $this->createTextAsset('ghost.txt', self::GHOST_DATA);
        $this->grantWorkspace(self::ALL_RIGHTS);

        $this->assertSame(204, $this->request('DELETE', '/' . self::FOLDER . '/ghost.txt'));
        $this->assertArrayHasKey('/' . self::FOLDER . '/ghost.txt', \Pimcore\Model\Asset\WebDAV\Service::getDeleteLog());
        $this->assertSame($this->user->getId(), \Pimcore\Model\Asset\WebDAV\Service::getDeleteLog()['/' . self::FOLDER . '/ghost.txt']['userId'] ?? null);
        $this->assertNull(\Pimcore\Model\Asset::getById($ghost->getId(), ['force' => true]));

        return $ghost->getId();
    }

    private function deleteGhostAsAdmin(): int
    {
        $ghost = $this->createTextAsset('ghost.txt', self::GHOST_DATA);
        $this->authenticate($this->admin);

        $this->assertSame(204, $this->request('DELETE', '/' . self::FOLDER . '/ghost.txt'));
        $this->assertArrayHasKey('/' . self::FOLDER . '/ghost.txt', \Pimcore\Model\Asset\WebDAV\Service::getDeleteLog());
        $this->assertSame($this->admin->getId(), \Pimcore\Model\Asset\WebDAV\Service::getDeleteLog()['/' . self::FOLDER . '/ghost.txt']['userId'] ?? null);
        $this->assertNull(\Pimcore\Model\Asset::getById($ghost->getId(), ['force' => true]));

        return $ghost->getId();
    }

    private function assertFixturesUnchanged(): void
    {
        $this->assertSourceUnchanged();

        $existing = \Pimcore\Model\Asset::getById($this->existing->getId(), ['force' => true]);
        $this->assertInstanceOf(\Pimcore\Model\Asset::class, $existing, 'Existing asset was deleted.');
        $this->assertSame(self::EXISTING_DATA, $existing->getData());
    }

    private function createDeepFolder(): \Pimcore\Model\Asset\Folder
    {
        $parent = $this->folder;
        foreach ([255, 255, 235] as $length) {
            $parent = $this->createAssetFolder(parentId: $parent->getId(), filename: str_repeat('d', $length));
        }

        return $parent;
    }

    private function reloadedSource(): \Pimcore\Model\Asset
    {
        $source = \Pimcore\Model\Asset::getById($this->source->getId(), ['force' => true]);
        $this->assertInstanceOf(\Pimcore\Model\Asset::class, $source);

        return $source;
    }

    private function assertSourceUnchanged(): void
    {
        $source = \Pimcore\Model\Asset::getById($this->source->getId(), ['force' => true]);
        $this->assertInstanceOf(\Pimcore\Model\Asset::class, $source, 'Source asset was deleted.');
        $this->assertSame('/' . self::FOLDER . '/source.txt', $source->getRealFullPath());
        $this->assertSame(self::SOURCE_DATA, $source->getData());
    }

    /**
     * @param array<string, bool> $rights
     */
    private function grantWorkspace(array $rights): void
    {
        $this->grant([$this->assetWorkspace($this->folder, $rights)]);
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

    private function createTextAsset(string $filename, string $data): \Pimcore\Model\Asset
    {
        return \Pimcore\Model\Asset::create($this->folder->getId(), [
            'filename' => $filename,
            'data' => $data,
        ]);
    }

    private function removeFixtures(): void
    {
        try {
            $this->deleteUserByName(self::USERNAME);
        } finally {
            try {
                $this->deleteUserByName(self::ADMIN_USERNAME);
            } finally {
                try {
                    $this->deleteAssetByPath('/' . self::FOLDER);
                } finally {
                    $this->pruneDeleteLog('/' . self::FOLDER . '/');
                }
            }
        }
    }
}
