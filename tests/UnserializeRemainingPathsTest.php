<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests;

#[\PHPUnit\Framework\Attributes\Group('CVE-2026-45162')]
final class UnserializeRemainingPathsTest extends \PHPUnit\Framework\TestCase
{
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\AdminUserSession;
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\AssetFolderFixture;
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\CarbonGadgetPayloads;
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\FactoryClassOverride;
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\RejectedSerializedPayloads;

    private const ADMIN_USERNAME = 'pd-sec-unserialize-remaining-admin';

    private const DASHBOARD_USERNAME = 'pd-sec-unserialize-remaining-dashboard';

    private const FOLDER = 'pd-sec-unserialize-remaining';

    private const SESSION_ID = 'pd-sec-unserialize-remaining-session';

    private const ERROR_LOG_URI = '/pd-sec-unserialize-remaining-error-log';

    private const BASE_URI = '/asset/webdav/';

    private const SOURCE_DATA = 'pd-sec-remaining-source-data';

    private const GHOST_DATA = 'pd-sec-remaining-ghost-data';

    private ?string $originalDeleteLog = null;

    /**
     * @var list<int>
     */
    private array $sessionAssets = [];

    /**
     * @var list<int>
     */
    private array $wildcardSiteIds = [];

    private ?string $originalDashboard = null;

    private ?\Pimcore\Model\User $dashboardUser = null;

    private ?\Pimcore\Model\Asset\Folder $folder = null;

    public static function setUpBeforeClass(): void
    {
        self::purgeFixtures();
    }

    public static function tearDownAfterClass(): void
    {
        self::purgeFixtures();
    }

    protected function setUp(): void
    {
        $this->resetCanary();
        $logFile = \Pimcore\Model\Asset\WebDAV\Service::getDeleteLogFile();
        $this->originalDeleteLog = is_file($logFile) ? (string) file_get_contents($logFile) : null;
    }

    protected function tearDown(): void
    {
        $this->authenticate(null);
        $this->restoreModelClassOverrides();
        $this->restoreDeleteLog();
        $this->restoreDashboard();
        $this->deleteErrorLogRow();
        $this->removeWildcardSites();
        $this->removeSessionRows();
        $this->deleteUserByName(self::ADMIN_USERNAME);
        self::purgeAssetTree(self::FOLDER);
        $this->resetCanary();
    }

    public function testDeleteLogWithTopLevelForeignObjectIsEmptyAndNotInstantiated(): void
    {
        $this->writeDeleteLog(serialize($this->canary()));
        $this->resetCanary();

        $this->assertSame([], \Pimcore\Model\Asset\WebDAV\Service::getDeleteLog());
        $this->assertSame(0, $this->canaryExecutions(), 'Magic methods of a foreign class ran while reading the WebDAV delete log.');
    }

    public function testDeleteLogEntryWithNestedForeignObjectIsNotInstantiated(): void
    {
        $this->writeDeleteLog($this->serialized(fn (): mixed => [
            '/pd-sec-remaining/a.txt' => ['id' => 1, 'timestamp' => time(), 'data' => 'x', 'extra' => $this->canary()],
        ]));

        \Pimcore\Model\Asset\WebDAV\Service::getDeleteLog();

        $this->assertSame(0, $this->canaryExecutions(), 'Magic methods of a foreign class ran while reading the WebDAV delete log.');
    }

    public function testDeleteLogEntryWithForeignObjectAsDeletedAssetIsDropped(): void
    {
        $this->writeDeleteLog($this->serialized(fn (): mixed => [
            '/pd-sec-remaining/a.txt' => ['id' => 1, 'timestamp' => time(), 'data' => serialize($this->canary())],
        ]));
        $this->resetCanary();

        $log = \Pimcore\Model\Asset\WebDAV\Service::getDeleteLog();

        $this->assertArrayNotHasKey('/pd-sec-remaining/a.txt', $log);
        $this->assertSame(0, $this->canaryExecutions(), 'Magic methods of a foreign class ran while reading the WebDAV delete log.');
    }

    public function testDeleteLogWithInvalidPayloadIsEmpty(): void
    {
        $this->writeDeleteLog('not a serialized payload');

        $this->assertSame([], \Pimcore\Model\Asset\WebDAV\Service::getDeleteLog());
    }

    public function testMoveOverDeleteLoggedPathNeverInstantiatesForeignClassFromLog(): void
    {
        $this->prepareFolder();
        $source = $this->createTextAsset('source.txt', self::SOURCE_DATA);
        $admin = $this->createAdmin();
        $this->authenticate($admin);
        $this->writeDeleteLog($this->serialized(fn (): mixed => [
            '/' . self::FOLDER . '/ghost.txt' => ['id' => 1, 'userId' => $admin->getId(), 'timestamp' => time(), 'data' => serialize($this->canary())],
        ]));
        $this->resetCanary();

        $status = $this->request('MOVE', '/' . self::FOLDER . '/source.txt', '/' . self::FOLDER . '/ghost.txt');

        $this->assertSame(0, $this->canaryExecutions(), 'Magic methods of a foreign class ran during a WebDAV MOVE.');
        $this->assertContains($status, [201, 204]);
        $moved = \Pimcore\Model\Asset::getById($source->getId(), ['force' => true]);
        $this->assertInstanceOf(\Pimcore\Model\Asset::class, $moved);
        $this->assertSame('/' . self::FOLDER . '/ghost.txt', $moved->getRealFullPath());
    }

    public function testMoveOverDeleteLoggedPathStillRestoresDeletedAsset(): void
    {
        $this->prepareFolder();
        $source = $this->createTextAsset('source.txt', self::SOURCE_DATA);
        $ghost = $this->createTextAsset('ghost.txt', self::GHOST_DATA);
        $this->authenticate($this->createAdmin());
        $this->assertSame(204, $this->request('DELETE', '/' . self::FOLDER . '/ghost.txt'));
        $this->assertArrayHasKey('/' . self::FOLDER . '/ghost.txt', \Pimcore\Model\Asset\WebDAV\Service::getDeleteLog());
        $this->assertNull(\Pimcore\Model\Asset::getById($ghost->getId(), ['force' => true]));

        $status = $this->request('MOVE', '/' . self::FOLDER . '/source.txt', '/' . self::FOLDER . '/ghost.txt');

        $this->assertContains($status, [201, 204]);
        $restored = \Pimcore\Model\Asset::getById($ghost->getId(), ['force' => true]);
        $this->assertInstanceOf(\Pimcore\Model\Asset::class, $restored);
        $this->assertSame('/' . self::FOLDER . '/ghost.txt', $restored->getRealFullPath());
        $this->assertSame(self::SOURCE_DATA, $restored->getData());
        $this->assertNull(\Pimcore\Model\Asset::getById($source->getId(), ['force' => true]));
    }

    public function testControlDeleteThenMoveRestoresDeletedAssetOfOverriddenClass(): void
    {
        $this->prepareFolder();
        $this->overrideModelClass(\Pimcore\Model\Asset\Text::class, \Portadesign\PimcoreSecurityPatches\Tests\Support\OverriddenTextAsset::class);
        $source = $this->createTextAsset('source.txt', self::SOURCE_DATA);
        $ghost = $this->createTextAsset('ghost.txt', self::GHOST_DATA);
        $this->assertInstanceOf(\Portadesign\PimcoreSecurityPatches\Tests\Support\OverriddenTextAsset::class, $ghost);
        $this->authenticate($this->createAdmin());

        $this->assertSame(204, $this->request('DELETE', '/' . self::FOLDER . '/ghost.txt'));
        $this->assertNull(\Pimcore\Model\Asset::getById($ghost->getId(), ['force' => true]));
        $this->assertArrayHasKey('/' . self::FOLDER . '/ghost.txt', \Pimcore\Model\Asset\WebDAV\Service::getDeleteLog());

        $this->assertSame(201, $this->request('MOVE', '/' . self::FOLDER . '/source.txt', '/' . self::FOLDER . '/ghost.txt'));

        $restored = \Pimcore\Model\Asset::getById($ghost->getId(), ['force' => true]);
        $this->assertInstanceOf(\Portadesign\PimcoreSecurityPatches\Tests\Support\OverriddenTextAsset::class, $restored);
        $this->assertSame('/' . self::FOLDER . '/ghost.txt', $restored->getRealFullPath());
        $this->assertSame(self::SOURCE_DATA, $restored->getData());
        $this->assertNull(\Pimcore\Model\Asset::getById($source->getId(), ['force' => true]));
    }

    public function testDeleteLogKeepsEntryOfOverriddenAssetClassAndDropsEntryWithForeignClass(): void
    {
        $this->prepareFolder();
        $this->overrideModelClass(\Pimcore\Model\Asset\Text::class, \Portadesign\PimcoreSecurityPatches\Tests\Support\OverriddenTextAsset::class);
        $ghost = $this->createTextAsset('ghost.txt', self::GHOST_DATA);
        $this->authenticate($this->createAdmin());
        $this->assertSame(204, $this->request('DELETE', '/' . self::FOLDER . '/ghost.txt'));
        $this->resetCanary();

        $log = \Pimcore\Model\Asset\WebDAV\Service::getDeleteLog();
        $log['/' . self::FOLDER . '/foreign.txt'] = ['id' => 1, 'timestamp' => time(), 'data' => serialize($this->canary())];
        \Pimcore\Model\Asset\WebDAV\Service::saveDeleteLog($log);
        $this->resetCanary();

        $kept = array_filter(
            \Pimcore\Model\Asset\WebDAV\Service::getDeleteLog(),
            static fn (string|int $path): bool => str_starts_with((string) $path, '/' . self::FOLDER . '/'),
            ARRAY_FILTER_USE_KEY,
        );

        $this->assertSame(['/' . self::FOLDER . '/ghost.txt'], array_keys($kept));
        $this->assertSame($ghost->getId(), $kept['/' . self::FOLDER . '/ghost.txt']['id']);
        $this->assertSame(0, $this->canaryExecutions(), 'Magic methods of a foreign class ran while reading the WebDAV delete log.');
    }

    public function testControlDeleteThenMoveRestoresAssetWithPropertiesAndDependencies(): void
    {
        $this->prepareFolder();
        $source = $this->createTextAsset('source.txt', self::SOURCE_DATA);
        $ghost = $this->createTextAsset('ghost.txt', self::GHOST_DATA);
        $ghost->setProperty('pd-sec-reference', 'asset', $this->folder, false, false);
        $ghost->setProperty('pd-sec-date', 'date', \Carbon\Carbon::parse('2024-01-02 03:04:05'), false, false);
        $ghost->save();
        $this->authenticate($this->createAdmin());

        $this->assertSame(204, $this->request('DELETE', '/' . self::FOLDER . '/ghost.txt'));
        $logged = \Pimcore\Model\Asset\WebDAV\Service::getDeleteLog();
        $this->assertArrayHasKey('/' . self::FOLDER . '/ghost.txt', $logged);

        $this->assertSame(201, $this->request('MOVE', '/' . self::FOLDER . '/source.txt', '/' . self::FOLDER . '/ghost.txt'));

        $restored = \Pimcore\Model\Asset::getById($ghost->getId(), ['force' => true]);
        $this->assertInstanceOf(\Pimcore\Model\Asset::class, $restored);
        $this->assertSame(self::SOURCE_DATA, $restored->getData());
        $this->assertSame($this->folder->getId(), $restored->getProperty('pd-sec-reference')->getId());
        $this->assertNull(\Pimcore\Model\Asset::getById($source->getId(), ['force' => true]));
    }

    public function testRenameAndDeleteStillWorkWithLegitimateLog(): void
    {
        $this->prepareFolder();
        $source = $this->createTextAsset('source.txt', self::SOURCE_DATA);
        $this->authenticate($this->createAdmin());

        $this->assertSame(201, $this->request('MOVE', '/' . self::FOLDER . '/source.txt', '/' . self::FOLDER . '/renamed.txt'));
        $renamed = \Pimcore\Model\Asset::getById($source->getId(), ['force' => true]);
        $this->assertInstanceOf(\Pimcore\Model\Asset::class, $renamed);
        $this->assertSame('/' . self::FOLDER . '/renamed.txt', $renamed->getRealFullPath());

        $this->assertSame(204, $this->request('DELETE', '/' . self::FOLDER . '/renamed.txt'));
        $this->assertNull(\Pimcore\Model\Asset::getById($source->getId(), ['force' => true]));
        $this->assertArrayHasKey('/' . self::FOLDER . '/renamed.txt', \Pimcore\Model\Asset\WebDAV\Service::getDeleteLog());
    }

    public function testTableColumnDataLoadsLegitimateRows(): void
    {
        $rows = [['a', 'b'], ['c', 'd']];

        $this->assertSame($rows, $this->tableField()->getDataFromResource(serialize($rows)));
    }

    public function testBlockReloadKeepsDateRangeAndHotspotimage(): void
    {
        $this->prepareFolder();
        $image = $this->createImageAsset();
        $range = new \Pimcore\Model\DataObject\ClassDefinition\Data\DateRange();
        $range->setName('range');
        $hotspot = new \Pimcore\Model\DataObject\ClassDefinition\Data\Hotspotimage();
        $hotspot->setName('hs');
        $block = new \Pimcore\Model\DataObject\ClassDefinition\Data\Block();
        $block->setName('blk');
        $block->setChildren([$range, $hotspot]);
        $params = ['owner' => new \Pimcore\Model\DataObject\Concrete(), 'fieldname' => 'blk'];
        $period = \Carbon\CarbonPeriod::create(\Carbon\Carbon::parse('2024-01-01'), \Carbon\Carbon::parse('2024-01-03'));
        $hotspotImage = new \Pimcore\Model\DataObject\Data\Hotspotimage($image, [['name' => 'h', 'data' => [$this->markerItem()]]], [['name' => 'm', 'data' => [$this->markerItem()]]], []);

        $stored = $block->getDataForResource([[
            'range' => new \Pimcore\Model\DataObject\Data\BlockElement('range', 'daterange', $period),
            'hs' => new \Pimcore\Model\DataObject\Data\BlockElement('hs', 'hotspotimage', $hotspotImage),
        ]], null, $params);
        $loaded = $block->getDataFromResource($stored, null, $params);

        $this->assertIsArray($loaded);
        $loadedRange = $loaded[0]['range']->getData();
        $this->assertInstanceOf(\Carbon\CarbonPeriod::class, $loadedRange);
        $this->assertSame('2024-01-01', $loadedRange->getStartDate()->format('Y-m-d'));
        $this->assertSame('2024-01-03', $loadedRange->getEndDate()->format('Y-m-d'));
        $loadedHotspot = $loaded[0]['hs']->getData();
        $this->assertInstanceOf(\Pimcore\Model\DataObject\Data\Hotspotimage::class, $loadedHotspot);
        $this->assertInstanceOf(\Pimcore\Model\Element\Data\MarkerHotspotItem::class, $loadedHotspot->getHotspots()[0]['data'][0]);
        $this->assertInstanceOf(\Pimcore\Model\Element\Data\MarkerHotspotItem::class, $loadedHotspot->getMarker()[0]['data'][0]);
    }

    public function testImageEditableReloadKeepsHotspotAndMarkerItems(): void
    {
        $this->prepareFolder();
        $image = $this->createImageAsset();
        $editable = new \Pimcore\Model\Document\Editable\Image();
        $editable->setName('img');

        $editable->setDataFromResource(serialize([
            'id' => $image->getId(),
            'alt' => 'pd-sec',
            'hotspots' => [['name' => 'h', 'data' => [$this->markerItem()]]],
            'marker' => [['name' => 'm', 'data' => [$this->markerItem()]]],
        ]));
        $editmode = $editable->getDataEditmode();

        $this->assertIsArray($editmode);
        $this->assertSame('label', $editmode['hotspots'][0]['data'][0]['name']);
        $this->assertSame('label', $editmode['marker'][0]['data'][0]['name']);
    }

    public function testImageGalleryReloadKeepsHotspotItems(): void
    {
        $this->prepareFolder();
        $image = $this->createImageAsset();
        $field = new \Pimcore\Model\DataObject\ClassDefinition\Data\ImageGallery();
        $field->setName('gal');
        $gallery = new \Pimcore\Model\DataObject\Data\ImageGallery([
            new \Pimcore\Model\DataObject\Data\Hotspotimage($image, [['name' => 'h', 'data' => [$this->markerItem()]]], [], []),
        ]);

        $loaded = $field->getDataFromResource($field->getDataForResource($gallery));

        $this->assertInstanceOf(\Pimcore\Model\DataObject\Data\ImageGallery::class, $loaded);
        $this->assertCount(1, $loaded->getItems());
        $this->assertSame($image->getId(), $loaded->getItems()[0]->getImage()->getId());
        $this->assertInstanceOf(\Pimcore\Model\Element\Data\MarkerHotspotItem::class, $loaded->getItems()[0]->getHotspots()[0]['data'][0]);
    }

    public function testVideoReloadKeepsValues(): void
    {
        $field = new \Pimcore\Model\DataObject\ClassDefinition\Data\Video();
        $video = new \Pimcore\Model\DataObject\Data\Video();
        $video->setType('youtube');
        $video->setData('pd-sec-video');
        $video->setTitle('pd-sec-title');

        $loaded = $field->getDataFromResource($field->getDataForResource($video));

        $this->assertInstanceOf(\Pimcore\Model\DataObject\Data\Video::class, $loaded);
        $this->assertSame('youtube', $loaded->getType());
        $this->assertSame('pd-sec-video', $loaded->getData());
        $this->assertSame('pd-sec-title', $loaded->getTitle());
    }

    public function testGeopolygonReloadKeepsCoordinates(): void
    {
        $field = new \Pimcore\Model\DataObject\ClassDefinition\Data\Geopolygon();
        $points = [new \Pimcore\Model\DataObject\Data\GeoCoordinates(1.5, 2.5), new \Pimcore\Model\DataObject\Data\GeoCoordinates(3.5, 4.5)];

        $loaded = $field->getDataFromResource($field->getDataForResource($points));

        $this->assertCount(2, $loaded);
        $this->assertInstanceOf(\Pimcore\Model\DataObject\Data\GeoCoordinates::class, $loaded[1]);
        $this->assertSame(3.5, $loaded[1]->getLatitude());
        $this->assertSame(4.5, $loaded[1]->getLongitude());
    }

    public function testAssetCustomSettingsKeepStdClassPayload(): void
    {
        $asset = new \Pimcore\Model\Asset\Text();

        $asset->setCustomSettings(serialize((object) ['pd-sec' => 'value']));

        $this->assertSame(['pd-sec' => 'value'], $asset->getCustomSettings());
    }

    public function testClassificationstoreTableMarshallerReloadsRows(): void
    {
        $marshaller = new \Pimcore\DataObject\ClassificationstoreDataMarshaller\Table();
        $rows = [['a', 'b'], ['c', 'd']];

        $this->assertSame($rows, $marshaller->unmarshal($marshaller->marshal($rows)));
    }

    public function testClassificationstoreQuantityValueRangeMarshallerReloadsRange(): void
    {
        $marshaller = new \Pimcore\DataObject\ClassificationstoreDataMarshaller\QuantityValueRange();
        $range = ['minimum' => 1, 'maximum' => 5, 'unitId' => 'pd-sec-unit'];

        $this->assertSame($range, $marshaller->unmarshal($marshaller->marshal($range)));
    }

    public function testSessionElementRoundTripsWhenSigned(): void
    {
        $asset = $this->sessionAsset();

        \Pimcore\Model\Element\Service::saveElementToSession($asset, self::SESSION_ID);
        $loaded = \Pimcore\Model\Element\Service::getElementFromSession('asset', $asset->getId(), self::SESSION_ID);

        $this->assertInstanceOf(\Pimcore\Model\Asset::class, $loaded);
        $this->assertSame($asset->getId(), $loaded->getId());
    }

    public function testSessionElementWithForeignClassInUnsignedRowIsRejected(): void
    {
        $asset = $this->sessionAsset();
        \Pimcore\Model\Tool\TmpStore::set($this->sessionKey($asset), $this->serialized(fn (): mixed => $this->canary()), 'asset-session');

        $loaded = \Pimcore\Model\Element\Service::getElementFromSession('asset', $asset->getId(), self::SESSION_ID);

        $this->assertNull($loaded);
        $this->assertSame(0, $this->canaryExecutions(), 'Magic methods of a foreign class ran while reading a session element.');
    }

    public function testSessionElementWithoutSignatureIsRejected(): void
    {
        $asset = $this->sessionAsset();
        \Pimcore\Model\Element\Service::saveElementToSession($asset, self::SESSION_ID);
        $stored = (string) \Pimcore\Model\Tool\TmpStore::get($this->sessionKey($asset))?->getData();
        \Pimcore\Model\Tool\TmpStore::set($this->sessionKey($asset), substr($stored, 64), 'asset-session');

        $this->assertNull(\Pimcore\Model\Element\Service::getElementFromSession('asset', $asset->getId(), self::SESSION_ID));
    }

    public function testSessionElementWithTamperedPayloadIsRejected(): void
    {
        $asset = $this->sessionAsset();
        \Pimcore\Model\Element\Service::saveElementToSession($asset, self::SESSION_ID);
        $stored = (string) \Pimcore\Model\Tool\TmpStore::get($this->sessionKey($asset))?->getData();
        $stored[100] = 'a' === $stored[100] ? 'b' : 'a';
        \Pimcore\Model\Tool\TmpStore::set($this->sessionKey($asset), $stored, 'asset-session');

        $this->assertNull(\Pimcore\Model\Element\Service::getElementFromSession('asset', $asset->getId(), self::SESSION_ID));
    }

    public function testSessionElementSignedForAnotherKeyIsRejected(): void
    {
        $asset = $this->sessionAsset();
        \Pimcore\Model\Element\Service::saveElementToSession($asset, self::SESSION_ID);
        $stored = (string) \Pimcore\Model\Tool\TmpStore::get($this->sessionKey($asset))?->getData();
        \Pimcore\Model\Tool\TmpStore::set(\Pimcore\Model\Element\Service::getSessionKey('asset', $asset->getId(), self::SESSION_ID, '_other'), $stored, 'asset-session_other');

        $this->assertNull(\Pimcore\Model\Element\Service::getElementFromSession('asset', $asset->getId(), self::SESSION_ID, '_other'));
    }

    /**
     * @return array<string, array{class-string<\Pimcore\Model\DataObject\ClassDefinition\Data>}>
     */
    public static function geoPointListFieldProvider(): array
    {
        return [
            'geopolygon' => [\Pimcore\Model\DataObject\ClassDefinition\Data\Geopolygon::class],
            'geopolyline' => [\Pimcore\Model\DataObject\ClassDefinition\Data\Geopolyline::class],
        ];
    }

    /**
     * @param class-string<\Pimcore\Model\DataObject\ClassDefinition\Data\Geopolygon|\Pimcore\Model\DataObject\ClassDefinition\Data\Geopolyline> $fieldClass
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('geoPointListFieldProvider')]
    public function testGeoPointListKeepsCoordinates(string $fieldClass): void
    {
        $loaded = (new $fieldClass())->getDataFromResource(serialize([new \Pimcore\Model\DataObject\Data\GeoCoordinates(1.5, 2.5), new \Pimcore\Model\DataObject\Data\GeoCoordinates(3.5, 4.5)]));

        $this->assertCount(2, $loaded);
        $this->assertSame(3.5, $loaded[1]->getLatitude());
        $this->assertSame(4.5, $loaded[1]->getLongitude());
    }

    public function testDeleteLogIgnoresMalformedEntriesAndStaysUsable(): void
    {
        $valid = ['id' => 1, 'timestamp' => time(), 'data' => serialize(['plain' => 1])];
        $this->writeDeleteLog(serialize([
            '/pd-sec-remaining/not-an-array' => 'text',
            '/pd-sec-remaining/no-timestamp' => ['id' => 1, 'data' => serialize(['plain' => 1])],
            '/pd-sec-remaining/no-data' => ['id' => 1, 'timestamp' => time()],
            '/pd-sec-remaining/data-not-string' => ['id' => 1, 'timestamp' => time(), 'data' => ['plain' => 1]],
            '/pd-sec-remaining/valid' => $valid,
        ]));

        $log = \Pimcore\Model\Asset\WebDAV\Service::getDeleteLog();

        $this->assertSame(['/pd-sec-remaining/valid'], array_keys($log));
        \Pimcore\Model\Asset\WebDAV\Service::saveDeleteLog($log);
        $this->assertSame($log, \Pimcore\Model\Asset\WebDAV\Service::getDeleteLog());
    }

    public function testLinkFieldLoadsLegitimateLink(): void
    {
        $link = new \Pimcore\Model\DataObject\Data\Link();
        $link->setLinktype('direct');
        $link->setDirect('https://example.com/pd-sec');
        $link->setText('pd-sec');

        $result = (new \Pimcore\Model\DataObject\ClassDefinition\Data\Link())->getDataFromResource(serialize($link));

        $this->assertInstanceOf(\Pimcore\Model\DataObject\Data\Link::class, $result);
        $this->assertSame('https://example.com/pd-sec', $result->getDirect());
    }

    public function testDashboardConfigFileWithForeignClassIsRejected(): void
    {
        $dashboard = $this->dashboardWithFile($this->serialized(fn (): mixed => $this->canary()));

        $dashboards = $dashboard->getAllDashboards();

        $this->assertIsArray($dashboards);
        $this->assertSame(0, $this->canaryExecutions(), 'Magic methods of a foreign class ran while reading the dashboard config.');
    }

    public function testDashboardConfigFileWithNestedForeignClassIsNotInstantiated(): void
    {
        $dashboard = $this->dashboardWithFile($this->serialized(fn (): mixed => ['custom' => ['positions' => [[], []], 'gadget' => $this->canary()]]));

        $dashboards = $dashboard->getAllDashboards();

        $this->assertArrayNotHasKey('custom', $dashboards);
        \Portadesign\PimcoreSecurityPatches\Tests\Support\IncompleteClassFinder::assertNoneSurvives($dashboards);
        $this->assertSame(0, $this->canaryExecutions(), 'Magic methods of a foreign class ran while reading the dashboard config.');
    }

    public function testDashboardConfigFileLoadsLegitimateConfiguration(): void
    {
        $dashboard = $this->dashboardWithFile(serialize(['pd-sec-custom' => ['positions' => [[['id' => 1, 'type' => 'pimcore.layout.portlets.modificationStatistic', 'config' => null]], []]]]));

        $dashboards = $dashboard->getAllDashboards();

        $this->assertIsArray($dashboards);
        $this->assertSame('pimcore.layout.portlets.modificationStatistic', $dashboards['pd-sec-custom']['positions'][0][0]['type']);
    }

    public function testErrorLogDetailDoesNotInstantiateForeignClassInParameters(): void
    {
        $response = $this->errorLogDetail($this->serialized(fn (): mixed => $this->canary()));

        $this->assertSame(200, $response->getStatusCode());
        $this->assertStringContainsString(self::ERROR_LOG_URI, (string) $response->getContent());
        $this->assertSame(0, $this->canaryExecutions(), 'Magic methods of a foreign class ran while rendering the HTTP error log detail.');
    }

    public function testErrorLogDetailDoesNotInstantiateNestedForeignClassInParameters(): void
    {
        $this->errorLogDetail($this->serialized(fn (): mixed => ['q' => 'v', 'gadget' => $this->canary()]));

        $this->assertSame(0, $this->canaryExecutions(), 'Magic methods of a foreign class ran while rendering the HTTP error log detail.');
    }

    public function testErrorLogDetailShowsLegitimateParameters(): void
    {
        $response = $this->errorLogDetail(serialize(['pd-sec-key' => 'pd-sec-value']));

        $this->assertSame(200, $response->getStatusCode());
        $this->assertStringContainsString('pd-sec-key', (string) $response->getContent());
        $this->assertStringContainsString('pd-sec-value', (string) $response->getContent());
    }

    /**
     * @return array<string, array{\Closure(self): mixed, mixed}>
     */
    public static function deniedSinkProvider(): array
    {
        $hotspotMetadata = static function (self $test, \Closure $metadata): array {
            $value = $test->hotspotField()->getDataFromResource([
                'hs__image' => $test->imageId(),
                'hs__hotspots' => $test->serialized($metadata),
            ]);

            return [$value->getHotspots(), $value->getMarker(), $value->getCrop()];
        };
        $geoPayload = static fn (self $test): string => $test->serialized(fn (): mixed => [new \Pimcore\Model\DataObject\Data\GeoCoordinates(1.5, 2.5), $test->canary()]);

        return [
            'hotspotimage crop' => [
                static fn (self $test): mixed => $hotspotMetadata($test, fn (): mixed => ['hotspots' => [], 'marker' => [], 'crop' => ['cropWidth' => 10, 'gadget' => $test->canary()]]),
                [[], [], []],
            ],
            'hotspotimage hotspot item' => [
                static fn (self $test): mixed => $hotspotMetadata($test, fn (): mixed => ['hotspots' => [['name' => 'spot', 'data' => [$test->canary()]]], 'marker' => [], 'crop' => []]),
                [[], [], []],
            ],
            'block element' => [
                static function (self $test): mixed {
                    $input = new \Pimcore\Model\DataObject\ClassDefinition\Data\Input();
                    $input->setName('inp');
                    $block = new \Pimcore\Model\DataObject\ClassDefinition\Data\Block();
                    $block->setName('blk');
                    $block->setChildren([$input]);

                    return $block->getDataFromResource(
                        $test->serialized(fn (): mixed => [['inp' => ['name' => 'inp', 'type' => 'input', 'data' => ['gadget' => $test->canary()]]]]),
                        null,
                        ['owner' => new \Pimcore\Model\DataObject\Concrete(), 'fieldname' => 'blk'],
                    );
                },
                [],
            ],
            'table' => [
                static fn (self $test): mixed => $test->tableField()->getDataFromResource($test->serialized(fn (): mixed => [['a', $test->canary()]])),
                [],
            ],
            'site domains' => [
                static function (self $test): mixed {
                    $site = new \Pimcore\Model\Site();
                    $site->setDomains($test->serialized(fn (): mixed => ['a.example.com', $test->canary()]));

                    return $site->getDomains();
                },
                [],
            ],
            'site localized error documents' => [
                static function (self $test): mixed {
                    $site = new \Pimcore\Model\Site();
                    $site->setLocalizedErrorDocuments($test->serialized(fn (): mixed => ['en' => '/error', 'cs' => $test->canary()]));

                    return $site->getLocalizedErrorDocuments();
                },
                [],
            ],
            'asset custom settings' => [
                static function (self $test): mixed {
                    $asset = new \Pimcore\Model\Asset\Text();
                    $asset->setCustomSettings($test->serialized(fn (): mixed => (object) ['gadget' => $test->canary()]));

                    return $asset->getCustomSettings();
                },
                [],
            ],
            'link' => [
                static function (self $test): mixed {
                    $payload = \Portadesign\PimcoreSecurityPatches\Tests\Support\SerializedTokens::withProperty(
                        serialize(new \Pimcore\Model\DataObject\Data\Link()),
                        'gadget',
                        $test->serialized(fn (): mixed => $test->canary()),
                    );

                    return (new \Pimcore\Model\DataObject\ClassDefinition\Data\Link())->getDataFromResource($payload);
                },
                null,
            ],
            'geopolygon' => [
                static fn (self $test): mixed => (new \Pimcore\Model\DataObject\ClassDefinition\Data\Geopolygon())->getDataFromResource($geoPayload($test)),
                null,
            ],
            'geopolyline' => [
                static fn (self $test): mixed => (new \Pimcore\Model\DataObject\ClassDefinition\Data\Geopolyline())->getDataFromResource($geoPayload($test)),
                null,
            ],
            'video' => [
                static fn (self $test): mixed => (new \Pimcore\Model\DataObject\ClassDefinition\Data\Video())->getDataFromResource(
                    $test->serialized(fn (): mixed => ['type' => 'youtube', 'data' => 'pd-sec-video', 'poster' => null, 'title' => 'pd-sec', 'description' => '', 'gadget' => $test->canary()]),
                ),
                null,
            ],
            'classificationstore table' => [
                static fn (self $test): mixed => (new \Pimcore\DataObject\ClassificationstoreDataMarshaller\Table())->unmarshal(['value' => $test->serialized(fn (): mixed => [['a', $test->canary()]])]),
                null,
            ],
            'classificationstore quantity value range' => [
                static fn (self $test): mixed => (new \Pimcore\DataObject\ClassificationstoreDataMarshaller\QuantityValueRange())->unmarshal([
                    'value' => $test->serialized(fn (): mixed => ['minimum' => 5, 'maximum' => $test->canary()]),
                    'value2' => null,
                ]),
                ['minimum' => null, 'maximum' => null, 'unitId' => null],
            ],
            'date property top level' => [
                static function (self $test): mixed {
                    $property = new \Pimcore\Model\Property();
                    $property->setType('date');
                    $property->setDataFromResource($test->serialized(fn (): mixed => $test->canary()));

                    return $property->getData();
                },
                null,
            ],
            'date property nested' => [
                static function (self $test): mixed {
                    $property = new \Pimcore\Model\Property();
                    $property->setType('date');
                    $property->setDataFromResource($test->serialized(fn (): mixed => ['gadget' => $test->canary()]));

                    return $property->getData();
                },
                null,
            ],
            'image editable' => [
                static function (self $test): mixed {
                    $editable = new \Pimcore\Model\Document\Editable\Image();
                    $editable->setName('img');
                    $editable->setDataFromResource($test->serialized(fn (): mixed => ['id' => 4711, 'hotspots' => [['name' => 'h', 'data' => [$test->canary()]]], 'marker' => []]));
                    $data = $editable->getData();

                    return [$data['id'], $data['hotspots'], $data['marker']];
                },
                [null, [], []],
            ],
        ];
    }

    /**
     * @param \Closure(self): mixed $load
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('deniedSinkProvider')]
    public function testSinkRejectsWholePayloadWhenForeignClassIsNested(\Closure $load, mixed $expectedEmptyValue): void
    {
        $this->prepareFolder();

        try {
            $result = $load($this);
        } finally {
            $this->assertSame(0, $this->canaryExecutions(), 'Magic methods of a foreign class ran while loading the payload.');
        }

        \Portadesign\PimcoreSecurityPatches\Tests\Support\IncompleteClassFinder::assertNoneSurvives($result);
        $this->assertSame($expectedEmptyValue, $result);
    }

    public function testLinkEditableMigrationSkipsPayloadWithForeignClassAndStillConvertsLegitimateLink(): void
    {
        $db = \Pimcore\Db::get();
        $migration = new \Pimcore\Bundle\CoreBundle\Migrations\Version20230424084415($db, new \Psr\Log\NullLogger());
        $schema = $db->createSchemaManager()->createSchema();
        $poisonedId = 2147480001;
        $legitimateId = 2147480002;
        $poisoned = $this->serialized(fn (): mixed => ['text' => 'pd-sec-link', 'attributes' => 'x', 'gadget' => $this->canary()]);

        $db->beginTransaction();

        try {
            $db->executeStatement('SET foreign_key_checks = 0');
            $db->insert('documents_editables', ['documentId' => $poisonedId, 'name' => 'pd-sec-link', 'type' => 'link', 'data' => $poisoned]);
            $db->insert('documents_editables', ['documentId' => $legitimateId, 'name' => 'pd-sec-link', 'type' => 'link', 'data' => serialize(['text' => 'pd-sec-link', 'attributes' => 'x'])]);
            $this->resetCanary();

            try {
                $migration->up($schema);
            } finally {
                $this->assertSame(0, $this->canaryExecutions(), 'Magic methods of a foreign class ran in the link editable migration.');
            }

            $this->assertSame($poisoned, $db->fetchOne('SELECT data FROM documents_editables WHERE documentId = ? AND name = ?', [$poisonedId, 'pd-sec-link']));
            $this->assertSame(serialize(['text' => 'pd-sec-link']), $db->fetchOne('SELECT data FROM documents_editables WHERE documentId = ? AND name = ?', [$legitimateId, 'pd-sec-link']));
        } finally {
            $db->rollBack();
            $db->executeStatement('SET foreign_key_checks = 1');
        }

        $this->assertSame('0', (string) $db->fetchOne('SELECT COUNT(*) FROM documents_editables WHERE documentId IN (?, ?)', [$poisonedId, $legitimateId]));
    }

    public function testImageGalleryKeepsImagesAndDropsHotspotsOfRejectedPayload(): void
    {
        $this->prepareFolder();
        $imageId = $this->createImageAsset()->getId();
        $field = new \Pimcore\Model\DataObject\ClassDefinition\Data\ImageGallery();
        $field->setName('gal');
        $hotspotColumn = $this->serialized(fn (): mixed => [serialize(['hotspots' => [['name' => 'h', 'data' => [$this->canary()]]]])]);

        try {
            $loaded = $field->getDataFromResource(['gal__images' => ',' . $imageId . ',', 'gal__hotspots' => $hotspotColumn]);
        } finally {
            $this->assertSame(0, $this->canaryExecutions(), 'Magic methods of a foreign class ran while loading the gallery.');
        }

        $this->assertCount(1, $loaded->getItems());
        $this->assertSame($imageId, $loaded->getItems()[0]->getImage()->getId());
        $this->assertSame([], $loaded->getItems()[0]->getHotspots());
    }

    public function testImageGalleryDropsHotspotsWhenHotspotColumnIsRejected(): void
    {
        $this->prepareFolder();
        $imageId = $this->createImageAsset()->getId();
        $field = new \Pimcore\Model\DataObject\ClassDefinition\Data\ImageGallery();
        $field->setName('gal');
        $hotspotColumn = $this->serialized(fn (): mixed => [$this->canary()]);

        try {
            $loaded = $field->getDataFromResource(['gal__images' => ',' . $imageId . ',', 'gal__hotspots' => $hotspotColumn]);
        } finally {
            $this->assertSame(0, $this->canaryExecutions(), 'Magic methods of a foreign class ran while loading the gallery.');
        }

        $this->assertCount(1, $loaded->getItems());
        $this->assertSame($imageId, $loaded->getItems()[0]->getImage()->getId());
        $this->assertSame([], $loaded->getItems()[0]->getHotspots());
    }

    public function testSiteWildcardLookupIgnoresDomainListWithForeignClass(): void
    {
        $this->insertWildcardSite($this->serialized(fn (): mixed => ['*.pd-sec-wildcard.example', $this->canary()]));

        $this->expectException(\Pimcore\Model\Exception\NotFoundException::class);

        try {
            (new \Pimcore\Model\Site())->getDao()->getByDomain('shop.pd-sec-wildcard.example');
        } finally {
            $this->assertSame(0, $this->canaryExecutions(), 'Magic methods of a foreign class ran in Site\\Dao::getByDomain().');
        }
    }

    /**
     * @return array<string, array{string}>
     */
    public static function objectLikeTextProvider(): array
    {
        return [
            'object header' => ['O:4:"Evil":0:{}'],
            'custom serialised header' => ['C:4:"Evil":0:{}'],
            'enum header' => ['E:8:"Evil:One";'],
            'escaped string header' => ['S:1:"\61";'],
            'nested header' => ['a:1:{i:0;O:4:"Evil":0:{}}'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('objectLikeTextProvider')]
    public function testTableCellKeepsObjectLikeText(string $text): void
    {
        $rows = [['label', $text]];

        $this->assertSame($rows, $this->tableField()->getDataFromResource(serialize($rows)));
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('objectLikeTextProvider')]
    public function testErrorLogDetailKeepsObjectLikeText(string $text): void
    {
        $response = $this->errorLogDetail(serialize(['pd-sec-key' => $text]));

        $this->assertSame(200, $response->getStatusCode());
        $this->assertStringContainsString('pd-sec-key', (string) $response->getContent());
    }

    public function testErrorLogDetailDropsParametersWrittenWithEscapedStringTokens(): void
    {
        $payload = 'a:1:{' . \Portadesign\PimcoreSecurityPatches\Tests\Support\SerializedTokens::escapedString('pd-sec-escaped-key') . 's:1:"v";}';

        $response = $this->errorLogDetail($payload);

        $this->assertSame(200, $response->getStatusCode());
        $this->assertStringNotContainsString('pd-sec-escaped-key', (string) $response->getContent());
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('escapedStringPayloadProvider')]
    public function testDeleteLogDropsEntryWithEscapedStringToken(string $payload): void
    {
        $this->writeDeleteLog(serialize([
            '/pd-sec-remaining/escaped.txt' => ['id' => 1, 'timestamp' => time(), 'data' => $payload],
            '/pd-sec-remaining/plain.txt' => ['id' => 2, 'timestamp' => time(), 'data' => serialize(['plain' => 1])],
        ]));

        $this->assertSame(['/pd-sec-remaining/plain.txt'], array_keys(\Pimcore\Model\Asset\WebDAV\Service::getDeleteLog()));
    }

    public function testDeleteLogKeepsEntryHoldingObjectLikeText(): void
    {
        $this->writeDeleteLog(serialize([
            '/pd-sec-remaining/text.txt' => ['id' => 1, 'timestamp' => time(), 'data' => serialize(['note' => 'O:4:"Evil":0:{}'])],
        ]));

        $this->assertSame(['/pd-sec-remaining/text.txt'], array_keys(\Pimcore\Model\Asset\WebDAV\Service::getDeleteLog()));
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('carbonGadgetSampleProvider')]
    public function testMoveOverDeleteLoggedPathNeverRunsCarbonGadget(string $payload): void
    {
        $this->prepareFolder();
        $source = $this->createTextAsset('source.txt', self::SOURCE_DATA);
        $admin = $this->createAdmin();
        $this->authenticate($admin);
        $this->writeDeleteLog($this->serialized(fn (): mixed => [
            '/' . self::FOLDER . '/ghost.txt' => ['id' => 1, 'userId' => $admin->getId(), 'timestamp' => time(), 'data' => $payload],
        ]));
        $this->resetCanary();

        try {
            $status = $this->request('MOVE', '/' . self::FOLDER . '/source.txt', '/' . self::FOLDER . '/ghost.txt');
        } finally {
            $this->assertSame(0, $this->canaryExecutions(), 'A Carbon payload in the delete log ran a foreign class during a WebDAV MOVE.');
        }

        $this->assertContains($status, [201, 204]);
        $this->assertSame('/' . self::FOLDER . '/ghost.txt', \Pimcore\Model\Asset::getById($source->getId(), ['force' => true])?->getRealFullPath());
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('carbonGadgetSampleProvider')]
    public function testDatePropertyRejectsCarbonGadget(string $payload): void
    {
        $property = new \Pimcore\Model\Property();
        $property->setType('date');

        try {
            $property->setDataFromResource($payload);
        } finally {
            $this->assertSame(0, $this->canaryExecutions(), 'A Carbon payload ran a foreign class while loading a date property.');
        }

        $this->assertNull($property->getData());
    }

    public function testDatePropertyRejectsReferenceIntoACarbonDumpObject(): void
    {
        $property = new \Pimcore\Model\Property();
        $property->setType('date');

        $property->setDataFromResource(self::referenceIntoCarbonPayloadProvider()['reference to the dump time zone'][0]);

        $this->assertNull($property->getData());
    }

    /**
     * @param class-string<\DateTimeInterface> $expectedClass
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('legitimateDatePayloadProvider')]
    public function testDatePropertyKeepsLegitimateDates(string $payload, string $expectedClass, string $expectedLocalTime): void
    {
        $property = new \Pimcore\Model\Property();
        $property->setType('date');

        $property->setDataFromResource($payload);

        $this->assertInstanceOf($expectedClass, $property->getData());
        $this->assertSame($expectedLocalTime, $property->getData()->format('Y-m-d H:i:s'));
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('blockCarbonGadgetSampleProvider')]
    public function testBlockRejectsCarbonGadget(string $payload): void
    {
        $input = new \Pimcore\Model\DataObject\ClassDefinition\Data\Input();
        $input->setName('inp');
        $block = new \Pimcore\Model\DataObject\ClassDefinition\Data\Block();
        $block->setName('blk');
        $block->setChildren([$input]);
        $data = self::carbonBlockData($payload);

        try {
            $result = $block->getDataFromResource($data, null, ['owner' => new \Pimcore\Model\DataObject\Concrete(), 'fieldname' => 'blk']);
        } finally {
            $this->assertSame(0, $this->canaryExecutions(), 'A Carbon payload ran a foreign class while loading Block data.');
        }

        $this->assertSame([], $result);
    }

    /**
     * @param class-string<\DateTimeInterface> $expectedClass
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('msgpackDatePayloadProvider')]
    public function testDatePropertyKeepsMsgpackDates(string $payload, string $expectedClass, string $expectedInstant, string $expectedZone): void
    {
        $property = new \Pimcore\Model\Property();
        $property->setType('date');

        $property->setDataFromResource($payload);

        $this->assertInstanceOf($expectedClass, $property->getData());
        $this->assertSame($expectedInstant, $property->getData()->format('c'));
        $this->assertSame($expectedZone, $property->getData()->getTimezone()->getName());
    }

    /**
     * @param class-string<\DateTimeInterface> $expectedClass
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('msgpackDatePayloadProvider')]
    public function testDeleteLogKeepsEntryHoldingMsgpackDate(string $payload, string $expectedClass, string $expectedInstant, string $expectedZone): void
    {
        $this->writeDeleteLog(serialize([
            '/pd-sec-remaining/date.txt' => ['id' => 1, 'timestamp' => time(), 'data' => $payload],
        ]));

        $this->assertSame(['/pd-sec-remaining/date.txt'], array_keys(\Pimcore\Model\Asset\WebDAV\Service::getDeleteLog()));
    }

    /**
     * @param class-string<\DateTimeInterface> $expectedClass
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('msgpackDatePayloadProvider')]
    public function testBlockKeepsMsgpackDateInElementData(string $payload, string $expectedClass, string $expectedInstant, string $expectedZone): void
    {
        $input = new \Pimcore\Model\DataObject\ClassDefinition\Data\Input();
        $input->setName('inp');
        $block = new \Pimcore\Model\DataObject\ClassDefinition\Data\Block();
        $block->setName('blk');
        $block->setChildren([$input]);

        $result = $block->getDataFromResource(self::carbonBlockData($payload), null, ['owner' => new \Pimcore\Model\DataObject\Concrete(), 'fieldname' => 'blk']);

        $this->assertInstanceOf($expectedClass, $result[0]['inp']->getData());
        $this->assertSame($expectedInstant, $result[0]['inp']->getData()->format('c'));
        $this->assertSame($expectedZone, $result[0]['inp']->getData()->getTimezone()->getName());
    }

    public function testBlockKeepsCarbonDateInElementData(): void
    {
        $input = new \Pimcore\Model\DataObject\ClassDefinition\Data\Input();
        $input->setName('inp');
        $block = new \Pimcore\Model\DataObject\ClassDefinition\Data\Block();
        $block->setName('blk');
        $block->setChildren([$input]);
        $date = \Carbon\Carbon::parse('2024-05-06 07:08:09', 'UTC')->locale('cs_CZ');
        $data = serialize([['inp' => ['name' => 'inp', 'type' => 'input', 'data' => $date]]]);

        $result = $block->getDataFromResource($data, null, ['owner' => new \Pimcore\Model\DataObject\Concrete(), 'fieldname' => 'blk']);

        $this->assertInstanceOf(\Carbon\Carbon::class, $result[0]['inp']->getData());
        $this->assertSame('2024-05-06 07:08:09', $result[0]['inp']->getData()->format('Y-m-d H:i:s'));
    }

    private function hotspotField(): \Pimcore\Model\DataObject\ClassDefinition\Data\Hotspotimage
    {
        $field = new \Pimcore\Model\DataObject\ClassDefinition\Data\Hotspotimage();
        $field->setName('hs');

        return $field;
    }

    private function imageId(): int
    {
        return $this->createImageAsset()->getId();
    }

    private function insertWildcardSite(string $serializedDomains): void
    {
        $db = \Pimcore\Db::get();
        $db->insert('sites', ['domains' => $serializedDomains]);
        $this->wildcardSiteIds[] = (int) $db->lastInsertId();
    }

    private function errorLogDetail(string $parametersGet): \Symfony\Component\HttpFoundation\Response
    {
        $controllerClass = 'Pimcore\\Bundle\\SeoBundle\\Controller\\MiscController';
        $db = \Pimcore\Db::get();
        if (!class_exists($controllerClass) || !$db->createSchemaManager()->tablesExist(['http_error_log'])) {
            self::markTestSkipped('The SEO bundle with its http_error_log table is not installed.');
        }

        $this->deleteErrorLogRow();
        $db->insert('http_error_log', ['uri' => self::ERROR_LOG_URI, 'code' => 404, 'parametersGet' => $parametersGet, 'date' => time(), 'count' => 1]);
        $this->authenticate($this->createAdmin());
        $this->resetCanary();

        return \Pimcore::getContainer()->get($controllerClass)->httpErrorLogDetailAction(
            new \Symfony\Component\HttpFoundation\Request(['uri' => self::ERROR_LOG_URI]),
            null,
        );
    }

    private function deleteErrorLogRow(): void
    {
        $db = \Pimcore\Db::get();
        if ($db->createSchemaManager()->tablesExist(['http_error_log'])) {
            $db->delete('http_error_log', ['uri' => self::ERROR_LOG_URI]);
        }
    }

    private function markerItem(): \Pimcore\Model\Element\Data\MarkerHotspotItem
    {
        return new \Pimcore\Model\Element\Data\MarkerHotspotItem(['name' => 'label', 'type' => 'input', 'value' => 'v']);
    }

    private function createImageAsset(): \Pimcore\Model\Asset\Image
    {
        $image = \Pimcore\Model\Asset::create($this->folder->getId(), [
            'filename' => 'pixel.png',
            'data' => (string) base64_decode('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=='),
        ]);
        self::assertInstanceOf(\Pimcore\Model\Asset\Image::class, $image);

        return $image;
    }

    private function sessionAsset(): \Pimcore\Model\Asset
    {
        $this->prepareFolder();
        $asset = $this->createTextAsset('session.txt', 'pd-sec-session');
        $this->sessionAssets[] = $asset->getId();

        return $asset;
    }

    private function sessionKey(\Pimcore\Model\Asset $asset): string
    {
        return \Pimcore\Model\Element\Service::getSessionKey('asset', $asset->getId(), self::SESSION_ID);
    }

    private function removeSessionRows(): void
    {
        foreach ($this->sessionAssets as $assetId) {
            foreach (['', '_other'] as $postfix) {
                \Pimcore\Model\Element\Service::removeElementFromSession('asset', $assetId, self::SESSION_ID, $postfix);
            }
        }

        $this->sessionAssets = [];
    }

    private function tableField(): \Pimcore\Model\DataObject\ClassDefinition\Data\Table
    {
        $field = new \Pimcore\Model\DataObject\ClassDefinition\Data\Table();
        $field->setName('tbl');

        return $field;
    }

    private function dashboardWithFile(string $contents): \Pimcore\Bundle\AdminBundle\Helper\Dashboard
    {
        $this->dashboardUser = \Pimcore\Model\User::getByName(self::DASHBOARD_USERNAME);
        if (!$this->dashboardUser instanceof \Pimcore\Model\User) {
            $this->dashboardUser = \Pimcore\Model\User::create([
                'parentId' => 0,
                'name' => self::DASHBOARD_USERNAME,
                'password' => password_hash(bin2hex(random_bytes(16)), PASSWORD_DEFAULT),
                'active' => false,
            ]);
        }
        $this->authenticate($this->dashboardUser);
        $dashboard = new \Pimcore\Bundle\AdminBundle\Helper\Dashboard($this->dashboardUser);
        $file = $this->dashboardFile();
        if (!is_dir(dirname($file))) {
            mkdir(dirname($file), 0775, true);
        }
        $this->originalDashboard = is_file($file) ? (string) file_get_contents($file) : null;
        file_put_contents($file, $contents);
        $this->resetCanary();

        return $dashboard;
    }

    private function dashboardFile(): string
    {
        return PIMCORE_CONFIGURATION_DIRECTORY . '/portal/dashboards_' . $this->dashboardUser?->getId() . '.psf';
    }

    private function restoreDashboard(): void
    {
        if (!$this->dashboardUser instanceof \Pimcore\Model\User) {
            return;
        }

        $file = $this->dashboardFile();
        if (null === $this->originalDashboard) {
            @unlink($file);
        } else {
            file_put_contents($file, $this->originalDashboard);
        }

        $this->dashboardUser->delete();
        $this->dashboardUser = null;
    }

    private function writeDeleteLog(string $contents): void
    {
        file_put_contents(\Pimcore\Model\Asset\WebDAV\Service::getDeleteLogFile(), $contents);
    }

    private function restoreDeleteLog(): void
    {
        $logFile = \Pimcore\Model\Asset\WebDAV\Service::getDeleteLogFile();
        if (null === $this->originalDeleteLog) {
            @unlink($logFile);
        } else {
            file_put_contents($logFile, $this->originalDeleteLog);
        }
    }

    private function removeWildcardSites(): void
    {
        foreach ($this->wildcardSiteIds as $siteId) {
            \Pimcore\Db::get()->delete('sites', ['id' => $siteId]);
        }

        $this->wildcardSiteIds = [];
    }

    private static function purgeFixtures(): void
    {
        self::purgeAssetTree(self::FOLDER);
        foreach ([self::ADMIN_USERNAME, self::DASHBOARD_USERNAME] as $username) {
            \Pimcore\Model\User::getByName($username)?->delete();
        }
        $db = \Pimcore\Db::get();
        if ($db->createSchemaManager()->tablesExist(['http_error_log'])) {
            $db->delete('http_error_log', ['uri' => self::ERROR_LOG_URI]);
        }
    }

    private function prepareFolder(): void
    {
        self::purgeAssetTree(self::FOLDER);
        $this->folder = $this->createAssetFolder(parentId: 1, filename: self::FOLDER);
    }

    private function createAdmin(): \Pimcore\Model\User
    {
        $this->deleteUserByName(self::ADMIN_USERNAME);

        return \Pimcore\Model\User::create([
            'parentId' => 0,
            'name' => self::ADMIN_USERNAME,
            'password' => password_hash(bin2hex(random_bytes(16)), PASSWORD_DEFAULT),
            'active' => false,
            'admin' => true,
        ]);
    }

    private function createTextAsset(string $filename, string $data): \Pimcore\Model\Asset
    {
        return \Pimcore\Model\Asset::create($this->folder->getId(), [
            'filename' => $filename,
            'data' => $data,
        ]);
    }

    private function request(string $method, string $path, ?string $destinationPath = null): int
    {
        $tree = new \Pimcore\Model\Asset\WebDAV\Tree(new \Pimcore\Model\Asset\WebDAV\Folder(\Pimcore\Model\Asset::getById(1)));
        $server = new \Sabre\DAV\Server($tree);
        $server->setBaseUri(self::BASE_URI);

        $headers = null === $destinationPath ? [] : [
            'Destination' => self::BASE_URI . ltrim($destinationPath, '/'),
            'Overwrite' => 'T',
        ];
        $request = new \Sabre\HTTP\Request($method, self::BASE_URI . ltrim($path, '/'), $headers);
        $request->setBaseUrl(self::BASE_URI);
        $response = new \Sabre\HTTP\Response();

        try {
            $server->invokeMethod($request, $response, false);
        } catch (\Sabre\DAV\Exception $e) {
            return $e->getHTTPCode();
        }

        return $response->getStatus();
    }

    private function canary(): object
    {
        return new \Portadesign\PimcoreSecurityPatches\Tests\Support\DeserializationCanary();
    }

    private function serialized(\Closure $factory): string
    {
        return \Portadesign\PimcoreSecurityPatches\Tests\Support\DeserializationCanary::serialized($factory);
    }

    private function resetCanary(): void
    {
        gc_collect_cycles();
        \Portadesign\PimcoreSecurityPatches\Tests\Support\DeserializationCanary::reset();
    }

    private function canaryExecutions(): int
    {
        return \Portadesign\PimcoreSecurityPatches\Tests\Support\DeserializationCanary::$executions;
    }
}
