<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests;

#[\PHPUnit\Framework\Attributes\Group('CVE-2026-45162')]
final class UnserializeRemainingPathsTest extends \PHPUnit\Framework\TestCase
{
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\AdminUserSession;
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\AssetFolderFixture;
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\CarbonGadgetPayloads;
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\RejectedSerializedPayloads;
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\HostResidueGuard;

    private const ADMIN_USERNAME = 'pd-sec-unserialize-remaining-admin';

    private const FOLDER = 'pd-sec-unserialize-remaining';

    private const ERROR_LOG_URI = '/pd-sec-unserialize-remaining-error-log';

    private const SOURCE_DATA = 'pd-sec-remaining-source-data';

    private const GHOST_DATA = 'pd-sec-remaining-ghost-data';

    private ?string $originalDeleteLog = null;

    /**
     * @var list<\Closure>
     */
    private array $cleanups = [];

    protected function setUp(): void
    {
        $this->resetCanary();
        $logFile = \Pimcore\Model\Asset\WebDAV\Service::getDeleteLogFile();
        $this->originalDeleteLog = is_file($logFile) ? (string) file_get_contents($logFile) : null;
    }

    protected function tearDown(): void
    {
        $this->authenticate(null);
        foreach (array_reverse($this->cleanups) as $cleanup) {
            $cleanup();
        }
        $this->cleanups = [];
        $this->restoreDeleteLog();
        $this->deleteUserByName(self::ADMIN_USERNAME);
        $this->deleteAssetByPath('/' . self::FOLDER);
        $this->resetCanary();
    }

    public function testDeleteLogWithTopLevelForeignObjectIsEmptyAndNotInstantiated(): void
    {
        $this->writeDeleteLog(serialize($this->canary()));
        $this->resetCanary();

        $this->assertSame([], \Pimcore\Model\Asset\WebDAV\Service::getDeleteLog());
        $this->assertSame(0, $this->canaryExecutions(), 'Magic methods of a foreign class ran while reading the WebDAV delete log.');
    }

    public function testDeleteLogEntryWithForeignObjectAsDeletedAssetIsDropped(): void
    {
        $this->writeDeleteLog($this->serialized(fn (): mixed => [
            '/pd-sec-remaining/a.txt' => ['id' => 1, 'timestamp' => time(), 'data' => serialize($this->canary())],
        ]));
        $this->resetCanary();

        $log = \Pimcore\Model\Asset\WebDAV\Service::getDeleteLog();

        $this->assertSame([], $log);
        $this->assertSame(0, $this->canaryExecutions(), 'Magic methods of a foreign class ran while reading the WebDAV delete log.');
    }

    public function testDeleteLogWithInvalidPayloadIsEmpty(): void
    {
        $this->writeDeleteLog('not a serialized payload');

        $this->assertSame([], \Pimcore\Model\Asset\WebDAV\Service::getDeleteLog());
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

    #[\PHPUnit\Framework\Attributes\DataProvider('carbonGadgetSampleProvider')]
    public function testMoveOverDeleteLoggedPathNeverRunsCarbonGadget(string $payload): void
    {
        $this->prepareFolder();
        $source = \Pimcore\Model\Asset::create($this->folderId(), ['filename' => 'source.txt', 'data' => self::SOURCE_DATA]);
        $admin = $this->createAdmin();
        $this->authenticate($admin);
        $this->writeDeleteLog($this->serialized(fn (): mixed => [
            '/' . self::FOLDER . '/ghost.txt' => ['id' => 1, 'userId' => $admin->getId(), 'timestamp' => time(), 'data' => $payload],
        ]));
        $this->resetCanary();

        try {
            $status = $this->webDavRequest('MOVE', '/' . self::FOLDER . '/source.txt', '/' . self::FOLDER . '/ghost.txt');
        } finally {
            $this->assertSame(0, $this->canaryExecutions(), 'A Carbon payload in the delete log ran a foreign class during a WebDAV MOVE.');
        }

        $this->assertContains($status, [201, 204]);
        $this->assertSame('/' . self::FOLDER . '/ghost.txt', \Pimcore\Model\Asset::getById($source->getId(), ['force' => true])?->getRealFullPath());
    }

    public function testDeleteThenMoveRestoresDeletedAssetWithItsProperties(): void
    {
        $this->prepareFolder();
        $source = \Pimcore\Model\Asset::create($this->folderId(), ['filename' => 'source.txt', 'data' => self::SOURCE_DATA]);
        $ghost = \Pimcore\Model\Asset::create($this->folderId(), ['filename' => 'ghost.txt', 'data' => self::GHOST_DATA]);
        $ghost->setProperty('pd-sec-text', 'text', 'pd-sec-kept', false, false);
        $ghost->save();
        $this->authenticate($this->createAdmin());

        $this->assertSame(204, $this->webDavRequest('DELETE', '/' . self::FOLDER . '/ghost.txt'));
        $this->assertArrayHasKey('/' . self::FOLDER . '/ghost.txt', \Pimcore\Model\Asset\WebDAV\Service::getDeleteLog());
        $this->assertContains($this->webDavRequest('MOVE', '/' . self::FOLDER . '/source.txt', '/' . self::FOLDER . '/ghost.txt'), [201, 204]);

        $restored = \Pimcore\Model\Asset::getById($ghost->getId(), ['force' => true]);
        $this->assertInstanceOf(\Pimcore\Model\Asset::class, $restored);
        $this->assertSame(self::SOURCE_DATA, $restored->getData());
        $this->assertSame('pd-sec-kept', $restored->getProperty('pd-sec-text'));
        $this->assertNull(\Pimcore\Model\Asset::getById($source->getId(), ['force' => true]));
    }

    public function testWebDavFileDeleteLogsImageWithPropertiesAndMetadata(): void
    {
        $this->prepareFolder();
        $image = \Pimcore\Model\Asset::create($this->folderId(), [
            'filename' => 'logged.png',
            'data' => (string) base64_decode('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=='),
        ]);
        $image->setProperty('pd-sec-text', 'text', 'value');
        $image->setProperty('pd-sec-date', 'date', \Carbon\Carbon::parse('2024-01-03'));
        $image->addMetadata('title', 'input', 'pd-sec-title');
        $image->save();
        $imageId = $image->getId();
        $admin = $this->createAdmin();
        $this->authenticate($admin);

        (new \Pimcore\Model\Asset\WebDAV\File($image))->delete();
        $log = \Pimcore\Model\Asset\WebDAV\Service::getDeleteLog();

        $this->assertSame(['/' . self::FOLDER . '/logged.png'], array_keys($log));
        $this->assertSame($imageId, $log['/' . self::FOLDER . '/logged.png']['id']);
    }

    /**
     * @return array<string, array{\Closure(self): string, \Closure(self, string): mixed, mixed}>
     */
    public static function deniedSinkProvider(): array
    {
        $geoPayload = static fn (self $test): string => $test->serialized(fn (): mixed => [new \Pimcore\Model\DataObject\Data\GeoCoordinates(1.5, 2.5), $test->canary()]);
        $property = static function (self $test, string $payload): mixed {
            $property = new \Pimcore\Model\Property();
            $property->setType('date');
            $property->setDataFromResource($payload);

            return $property->getData();
        };
        $targetingRule = static function (self $test, string $payload, bool $conditions): mixed {
            $id = $test->insertTargetingRule($conditions ? $payload : serialize([]), $conditions ? serialize([]) : $payload);
            $rule = \Pimcore\Model\Tool\Targeting\Rule::getById($id);

            return $conditions ? $rule->getConditions() : $rule->getActions();
        };

        return [
            'delete log outer array' => [
                static fn (self $test): string => $test->serialized(fn (): mixed => ['/pd-sec-remaining/a.txt' => ['id' => 1, 'timestamp' => time(), 'data' => 'x', 'extra' => $test->canary()]]),
                static function (self $test, string $payload): mixed {
                    $test->writeDeleteLog($payload);

                    return \Pimcore\Model\Asset\WebDAV\Service::getDeleteLog();
                },
                [],
            ],
            'table' => [
                static fn (self $test): string => $test->serialized(fn (): mixed => [['a', $test->canary()]]),
                static fn (self $test, string $payload): mixed => $test->tableField()->getDataFromResource($payload),
                [],
            ],
            'link' => [
                static fn (self $test): string => \Portadesign\PimcoreSecurityPatches\Tests\Support\SerializedTokens::withProperty(
                    serialize(new \Pimcore\Model\DataObject\Data\Link()),
                    'gadget',
                    $test->serialized(fn (): mixed => $test->canary()),
                ),
                static fn (self $test, string $payload): mixed => (new \Pimcore\Model\DataObject\ClassDefinition\Data\Link())->getDataFromResource($payload),
                null,
            ],
            'geopolygon' => [
                $geoPayload,
                static fn (self $test, string $payload): mixed => (new \Pimcore\Model\DataObject\ClassDefinition\Data\Geopolygon())->getDataFromResource($payload),
                null,
            ],
            'geopolyline' => [
                $geoPayload,
                static fn (self $test, string $payload): mixed => (new \Pimcore\Model\DataObject\ClassDefinition\Data\Geopolyline())->getDataFromResource($payload),
                null,
            ],
            'encrypted geo value' => [
                $geoPayload,
                static fn (self $test, string $payload): mixed => (new \Pimcore\Model\DataObject\ClassDefinition\Data\Geopoint())->unmarshalAfterDecryption($payload),
                null,
            ],
            'encrypted rgba color' => [
                static fn (self $test): string => \Portadesign\PimcoreSecurityPatches\Tests\Support\SerializedTokens::withProperty(
                    serialize(new \Pimcore\Model\DataObject\Data\RgbaColor(10, 20, 30, 40)),
                    'gadget',
                    $test->serialized(fn (): mixed => $test->canary()),
                ),
                static fn (self $test, string $payload): mixed => (new \Pimcore\Model\DataObject\ClassDefinition\Data\RgbaColor())->unmarshalAfterDecryption($payload),
                null,
            ],
            'classificationstore table' => [
                static fn (self $test): string => $test->serialized(fn (): mixed => [['a', $test->canary()]]),
                static fn (self $test, string $payload): mixed => (new \Pimcore\DataObject\ClassificationstoreDataMarshaller\Table())->unmarshal(['value' => $payload]),
                null,
            ],
            'asset custom settings' => [
                static fn (self $test): string => $test->serialized(fn (): mixed => (object) ['gadget' => $test->canary()]),
                static function (self $test, string $payload): mixed {
                    $asset = new \Pimcore\Model\Asset\Text();
                    $asset->setCustomSettings($payload);

                    return $asset->getCustomSettings();
                },
                [],
            ],
            'date property top level' => [
                static fn (self $test): string => $test->serialized(fn (): mixed => $test->canary()),
                $property,
                null,
            ],
            'date property nested' => [
                static fn (self $test): string => $test->serialized(fn (): mixed => ['gadget' => $test->canary()]),
                $property,
                null,
            ],
            'page meta data' => [
                static fn (self $test): string => $test->serialized(fn (): mixed => [['name' => 'robots', 'value' => $test->canary()]]),
                static function (self $test, string $payload): mixed {
                    $id = $test->createPage();
                    \Pimcore\Db::get()->update('documents_page', ['metaData' => $payload], ['id' => $id]);

                    return \Pimcore\Model\Document\Page::getById($id, ['force' => true])->getMetaData();
                },
                [],
            ],
            'targeting rule conditions' => [
                static fn (self $test): string => $test->serialized(fn (): mixed => [['type' => 'country', 'gadget' => $test->canary()]]),
                static fn (self $test, string $payload): mixed => $targetingRule($test, $payload, true),
                [],
            ],
            'targeting rule actions' => [
                static fn (self $test): string => $test->serialized(fn (): mixed => [['type' => 'redirect', 'gadget' => $test->canary()]]),
                static fn (self $test, string $payload): mixed => $targetingRule($test, $payload, false),
                [],
            ],
            'error log detail' => [
                static fn (self $test): string => $test->serialized(fn (): mixed => ['pd-sec-key' => 'pd-sec-value', 'gadget' => $test->canary()]),
                static function (self $test, string $payload): mixed {
                    $response = $test->errorLogDetail($payload);

                    return [$response->getStatusCode(), str_contains((string) $response->getContent(), 'pd-sec-key')];
                },
                [200, false],
            ],
            'print processing options file' => [
                static fn (self $test): string => $test->serialized(fn (): mixed => ['dpi' => '300', 'gadget' => $test->canary()]),
                static function (self $test, string $payload): mixed {
                    $admin = $test->createAdmin();
                    $test->authenticate($admin);
                    $test->writeTempFile(PIMCORE_SYSTEM_TEMP_DIRECTORY . DIRECTORY_SEPARATOR . 'web2print-processingoptions-987654_' . $admin->getId() . '.psf', $payload);

                    return $test->storedPrintOptions(987654);
                },
                [],
            ],
            'object grid configuration file' => [
                static fn (self $test): string => $test->serialized(fn (): mixed => ['classId' => $test->childClassId(), 'gadget' => $test->canary()]),
                static function (self $test, string $payload): mixed {
                    $admin = $test->createAdmin();
                    $test->authenticate($admin);
                    $test->writeTempFile(PIMCORE_CONFIGURATION_DIRECTORY . '/object/grid/1-user_' . $admin->getId() . '.psf', $payload);

                    return json_decode((string) $test->folderAction()->getContent(), true)['selectedClass'] ?? null;
                },
                null,
            ],
            'dashboard configuration file' => [
                static fn (self $test): string => $test->serialized(fn (): mixed => ['pd-sec-custom' => ['positions' => [[], []], 'gadget' => $test->canary()]]),
                static fn (self $test, string $payload): mixed => $test->dashboardWithFile($payload)->getAllDashboards()['pd-sec-custom'] ?? null,
                null,
            ],
        ];
    }

    /**
     * @param \Closure(self): string $payload
     * @param \Closure(self, string): mixed $load
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('deniedSinkProvider')]
    public function testSinkRejectsWholePayloadWhenForeignClassIsNested(\Closure $payload, \Closure $load, mixed $expectedEmptyValue): void
    {
        $this->prepareFolder();
        $serialized = $payload($this);
        $this->resetCanary();

        try {
            $result = $load($this, $serialized);
        } finally {
            $this->assertSame(0, $this->canaryExecutions(), 'Magic methods of a foreign class ran while loading the payload.');
        }

        \Portadesign\PimcoreSecurityPatches\Tests\Support\IncompleteClassFinder::assertNoneSurvives($result);
        $this->assertSame($expectedEmptyValue, $result);
    }

    /**
     * @param \Closure(self): string $payload
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('deniedSinkProvider')]
    public function testSinkPayloadReachesTheCanaryWithPlainUnserialize(\Closure $payload): void
    {
        $this->prepareFolder();
        $serialized = $payload($this);
        $this->resetCanary();

        unserialize($serialized, ['allowed_classes' => true]);
        gc_collect_cycles();

        $this->assertGreaterThan(0, $this->canaryExecutions(), 'The row is malformed: plain unserialize() never reached the canary.');
    }

    public function testTableColumnDataLoadsLegitimateRows(): void
    {
        $rows = [['a', 'b'], ['c', 'd']];

        $this->assertSame($rows, $this->tableField()->getDataFromResource(serialize($rows)));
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

    public function testLinkFieldLoadsLegitimateLink(): void
    {
        $link = new \Pimcore\Model\DataObject\Data\Link();
        $link->setLinktype('direct');
        $link->setDirect('https://example.com/pd-sec');
        $link->setText('pd-sec');

        $result = (new \Pimcore\Model\DataObject\ClassDefinition\Data\Link())->getDataFromResource(serialize($link));

        $this->assertInstanceOf(\Pimcore\Model\DataObject\Data\Link::class, $result);
        $this->assertSame(['https://example.com/pd-sec', 'pd-sec'], [$result->getDirect(), $result->getText()]);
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
    public function testGeoPointListReloadKeepsCoordinates(string $fieldClass): void
    {
        $field = new $fieldClass();
        $points = [new \Pimcore\Model\DataObject\Data\GeoCoordinates(1.5, 2.5), new \Pimcore\Model\DataObject\Data\GeoCoordinates(3.5, 4.5)];

        $loaded = $field->getDataFromResource($field->getDataForResource($points));

        $this->assertCount(2, $loaded);
        $this->assertSame([[1.5, 2.5], [3.5, 4.5]], array_map(static fn (\Pimcore\Model\DataObject\Data\GeoCoordinates $point): array => [$point->getLatitude(), $point->getLongitude()], $loaded));
    }

    /**
     * @return array<string, array{class-string<\Pimcore\Model\DataObject\ClassDefinition\Data>, \Closure(): mixed}>
     */
    public static function legitimateDecryptedValueProvider(): array
    {
        return [
            'geopoint' => [
                \Pimcore\Model\DataObject\ClassDefinition\Data\Geopoint::class,
                static fn (): mixed => new \Pimcore\Model\DataObject\Data\GeoCoordinates(1.5, 2.5),
            ],
            'geobounds' => [
                \Pimcore\Model\DataObject\ClassDefinition\Data\Geobounds::class,
                static fn (): mixed => new \Pimcore\Model\DataObject\Data\Geobounds(
                    new \Pimcore\Model\DataObject\Data\GeoCoordinates(4.5, 5.5),
                    new \Pimcore\Model\DataObject\Data\GeoCoordinates(1.5, 2.5),
                ),
            ],
            'geopolygon' => [
                \Pimcore\Model\DataObject\ClassDefinition\Data\Geopolygon::class,
                static fn (): mixed => [
                    new \Pimcore\Model\DataObject\Data\GeoCoordinates(1.5, 2.5),
                    new \Pimcore\Model\DataObject\Data\GeoCoordinates(3.5, 4.5),
                ],
            ],
            'rgba color' => [
                \Pimcore\Model\DataObject\ClassDefinition\Data\RgbaColor::class,
                static fn (): mixed => new \Pimcore\Model\DataObject\Data\RgbaColor(10, 20, 30, 40),
            ],
        ];
    }

    /**
     * @param class-string<\Pimcore\Model\DataObject\ClassDefinition\Data> $fieldClass
     * @param \Closure(): mixed $factory
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('legitimateDecryptedValueProvider')]
    public function testEncryptedValueRoundTripsLegitimateValue(string $fieldClass, \Closure $factory): void
    {
        $field = new $fieldClass();
        $value = $factory();

        $restored = $field->unmarshalAfterDecryption($field->marshalBeforeEncryption($value));

        $this->assertEquals($value, $restored);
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
     * @return array<string, array{\Closure(): \DateTimeInterface, class-string<\DateTimeInterface>, string, string}>
     */
    public static function storedDateProvider(): array
    {
        return [
            'carbon in a named zone' => [static fn (): \DateTimeInterface => \Carbon\Carbon::create(2024, 1, 2, 3, 4, 5, 'Europe/Prague'), \Carbon\Carbon::class, '2024-01-02T03:04:05+01:00', 'Europe/Prague'],
            'carbon immutable in a named zone' => [static fn (): \DateTimeInterface => \Carbon\CarbonImmutable::create(2024, 7, 2, 3, 4, 5, 'Europe/Prague'), \Carbon\CarbonImmutable::class, '2024-07-02T03:04:05+02:00', 'Europe/Prague'],
            'carbon in UTC' => [static fn (): \DateTimeInterface => \Carbon\Carbon::create(2024, 1, 2, 3, 4, 5, 'UTC'), \Carbon\Carbon::class, '2024-01-02T03:04:05+00:00', 'UTC'],
            'carbon with an offset zone' => [static fn (): \DateTimeInterface => new \Carbon\Carbon('2024-01-02 03:04:05', new \DateTimeZone('+05:30')), \Carbon\Carbon::class, '2024-01-02T03:04:05+05:30', '+05:30'],
            'date time in a named zone' => [static fn (): \DateTimeInterface => new \DateTime('2024-01-02 03:04:05', new \DateTimeZone('America/New_York')), \DateTime::class, '2024-01-02T03:04:05-05:00', 'America/New_York'],
            'date time immutable with an abbreviation zone' => [static fn (): \DateTimeInterface => new \DateTimeImmutable('2024-01-02 03:04:05 EST'), \DateTimeImmutable::class, '2024-01-02T03:04:05-05:00', 'EST'],
        ];
    }

    /**
     * @param \Closure(): \DateTimeInterface $factory
     * @param class-string<\DateTimeInterface> $expectedClass
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('storedDateProvider')]
    public function testStoredDatePropertyReloadsWithInstantAndZone(\Closure $factory, string $expectedClass, string $expectedInstant, string $expectedZone): void
    {
        $property = new \Pimcore\Model\Property();
        $property->setType('date');
        $property->setDataFromResource(\Pimcore\Tool\Serialize::serialize($factory()));

        $reloaded = $property->getData();

        $this->assertInstanceOf($expectedClass, $reloaded);
        $this->assertSame($expectedInstant, $reloaded->format('c'));
        $this->assertSame($expectedZone, $reloaded->getTimezone()->getName());
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('blockCarbonGadgetSampleProvider')]
    public function testBlockRejectsCarbonGadget(string $payload): void
    {
        $block = $this->inputBlock();

        try {
            $result = $block->getDataFromResource(self::carbonBlockData($payload), null, ['owner' => new \Pimcore\Model\DataObject\Concrete(), 'fieldname' => 'blk']);
        } finally {
            $this->assertSame(0, $this->canaryExecutions(), 'A Carbon payload ran a foreign class while loading Block data.');
        }

        $this->assertNull($result);
    }

    /**
     * @param class-string<\DateTimeInterface> $expectedClass
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('msgpackDatePayloadProvider')]
    public function testBlockKeepsMsgpackDateInElementData(string $payload, string $expectedClass, string $expectedInstant, string $expectedZone): void
    {
        $result = $this->inputBlock()->getDataFromResource(self::carbonBlockData($payload), null, ['owner' => new \Pimcore\Model\DataObject\Concrete(), 'fieldname' => 'blk']);

        $this->assertInstanceOf($expectedClass, $result[0]['inp']->getData());
        $this->assertSame($expectedInstant, $result[0]['inp']->getData()->format('c'));
        $this->assertSame($expectedZone, $result[0]['inp']->getData()->getTimezone()->getName());
    }

    public function testAssetCustomSettingsKeepStdClassPayload(): void
    {
        $asset = new \Pimcore\Model\Asset\Text();

        $asset->setCustomSettings(serialize((object) ['pd-sec' => 'value', 'nested' => ['a' => 1]]));

        $this->assertSame(['pd-sec' => 'value', 'nested' => ['a' => 1]], $asset->getCustomSettings());
    }

    public function testClassificationstoreTableMarshallerReloadsRows(): void
    {
        $marshaller = new \Pimcore\DataObject\ClassificationstoreDataMarshaller\Table();
        $rows = [['a', 'b'], ['c', 'd']];

        $this->assertSame($rows, $marshaller->unmarshal($marshaller->marshal($rows)));
    }

    public function testPageMetaDataFromDatabaseKeepsLegitimateEntries(): void
    {
        $id = $this->createPage();
        $entries = [['name' => 'robots', 'value' => 'noindex']];
        \Pimcore\Db::get()->update('documents_page', ['metaData' => serialize($entries)], ['id' => $id]);

        $page = \Pimcore\Model\Document\Page::getById($id, ['force' => true]);

        $this->assertSame($entries, $page->getMetaData());
    }

    public function testTargetingRuleKeepsLegitimateConditionsAndActions(): void
    {
        $conditions = [['type' => 'country', 'countries' => ['CZ']]];
        $actions = [['type' => 'redirect', 'url' => '/pd-sec']];
        $id = $this->insertTargetingRule(serialize($conditions), serialize($actions));

        $rule = \Pimcore\Model\Tool\Targeting\Rule::getById($id);

        $this->assertSame([$conditions, $actions], [$rule->getConditions(), $rule->getActions()]);
    }

    public function testErrorLogDetailTopLevelForeignClassShowsNoParameters(): void
    {
        $response = $this->errorLogDetail($this->serialized(fn (): mixed => $this->canary()));

        $this->assertSame(200, $response->getStatusCode());
        $this->assertStringContainsString(self::ERROR_LOG_URI, (string) $response->getContent());
        $this->assertSame(0, $this->canaryExecutions(), 'Magic methods of a foreign class ran while rendering the HTTP error log detail.');
    }

    public function testErrorLogDetailShowsLegitimateParameters(): void
    {
        $response = $this->errorLogDetail(serialize(['pd-sec-key' => 'pd-sec-value']));

        $this->assertSame(200, $response->getStatusCode());
        $this->assertStringContainsString('pd-sec-key', (string) $response->getContent());
        $this->assertStringContainsString('pd-sec-value', (string) $response->getContent());
    }

    public function testErrorLogDetailKeepsObjectLikeText(): void
    {
        $response = $this->errorLogDetail(serialize(['pd-sec-key' => 'O:4:"Evil":0:{}']));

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

    public function testPrintProcessingOptionsFileKeepsLegitimateOptions(): void
    {
        $admin = $this->createAdmin();
        $this->authenticate($admin);
        $file = PIMCORE_SYSTEM_TEMP_DIRECTORY . DIRECTORY_SEPARATOR . 'web2print-processingoptions-987655_' . $admin->getId() . '.psf';
        $this->writeTempFile($file, serialize(['dpi' => '300', 'color' => true]));

        $this->assertSame(['dpi' => '300', 'color' => true], $this->storedPrintOptions(987655));
    }

    public function testObjectGridConfigFileSelectsSavedClass(): void
    {
        $admin = $this->createAdmin();
        $this->authenticate($admin);
        $classId = $this->childClassId();
        $this->writeTempFile(PIMCORE_CONFIGURATION_DIRECTORY . '/object/grid/1-user_' . $admin->getId() . '.psf', serialize(['classId' => $classId]));

        $data = json_decode((string) $this->folderAction()->getContent(), true);

        $this->assertSame($classId, $data['selectedClass']);
    }

    public function testDashboardConfigFileLoadsLegitimateConfiguration(): void
    {
        $positions = [[['id' => 1, 'type' => 'pimcore.layout.portlets.modificationStatistic', 'config' => null]], []];
        $dashboard = $this->dashboardWithFile(serialize(['pd-sec-custom' => ['positions' => $positions]]));

        $this->assertSame($positions, $dashboard->getAllDashboards()['pd-sec-custom']['positions']);
    }

    /**
     * @return array<string, array{class-string<\Pimcore\Model\Document\Editable>, \Closure(self): string}>
     */
    public static function hostileEditableProvider(): array
    {
        $payload = static fn (\Closure $data): \Closure => static fn (self $test): string => $test->serialized(fn (): mixed => $data($test));
        $rows = [
            'Area' => static fn (self $test): array => ['type' => $test->canary()],
            'Areablock' => static fn (self $test): array => [$test->canary()],
            'Block' => static fn (self $test): array => [$test->canary()],
            'Embed' => static fn (self $test): array => ['url' => $test->canary()],
            'Image' => static fn (self $test): array => ['id' => 4711, 'hotspots' => [['name' => 'h', 'data' => [$test->canary()]]], 'marker' => []],
            'Link' => static fn (self $test): array => ['text' => $test->canary(), 'path' => '/pd-sec'],
            'Multiselect' => static fn (self $test): array => ['a', $test->canary()],
            'Pdf' => static fn (self $test): array => ['id' => $test->canary()],
            'Relation' => static fn (self $test): array => ['id' => $test->canary(), 'type' => 'asset', 'subtype' => 'folder'],
            'Relations' => static fn (self $test): array => [['id' => 1, 'type' => 'asset', 'subtype' => 'folder'], $test->canary()],
            'Renderlet' => static fn (self $test): array => ['id' => $test->canary(), 'type' => 'asset', 'subtype' => 'folder'],
            'Table' => static fn (self $test): array => [['a', $test->canary()]],
            'Video' => static fn (self $test): array => ['id' => 'pd-sec', 'type' => 'youtube', 'poster' => $test->canary(), 'title' => 'pd-sec', 'description' => ''],
        ];
        $cases = [];
        foreach ($rows as $name => $data) {
            $cases[$name] = ['Pimcore\\Model\\Document\\Editable\\' . $name, $payload($data)];
        }

        return $cases;
    }

    /**
     * @param class-string<\Pimcore\Model\Document\Editable> $class
     * @param \Closure(self): string $payload
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('hostileEditableProvider')]
    public function testEditableDropsWholePayloadWhenForeignClassIsNested(string $class, \Closure $payload): void
    {
        $editable = new $class();
        $editable->setName('pd-sec');
        $serialized = $payload($this);
        $this->resetCanary();
        $warnings = [];
        set_error_handler(static function (int $level, string $message) use (&$warnings): bool {
            $warnings[] = $message;

            return true;
        });

        try {
            $editable->setDataFromResource($serialized);
        } finally {
            restore_error_handler();
            $this->assertSame(0, $this->canaryExecutions(), 'Magic methods of a foreign class ran in ' . $class . '.');
        }

        \Portadesign\PimcoreSecurityPatches\Tests\Support\IncompleteClassFinder::assertNoneSurvives($editable);
        $this->assertSame([], $warnings);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function rejectedAndShortImageValueProvider(): array
    {
        return [
            'rejected payload' => ['SERIALIZED'],
            'two byte value' => ['N;'],
            'empty value' => [''],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('rejectedAndShortImageValueProvider')]
    public function testImageEditableLoadsEmptyFromRejectedOrShortValue(string $stored): void
    {
        if ('SERIALIZED' === $stored) {
            $stored = $this->serialized(fn (): mixed => ['id' => 4711, 'hotspots' => [['name' => 'h', 'data' => [$this->canary()]]], 'marker' => []]);
        }
        $this->resetCanary();
        $editable = new \Pimcore\Model\Document\Editable\Image();

        $editable->setDataFromResource($stored);

        $this->assertSame(0, $this->canaryExecutions());
        $this->assertNull($editable->getId());
        $this->assertNull($editable->getHotspots());
        $this->assertNull($editable->getMarker());
        $this->assertNull($editable->getAlt());
        $this->assertTrue($editable->isEmpty());
    }

    public function testBlockEditableLoadsEmptyFromRejectedPayload(): void
    {
        $editable = new \Pimcore\Model\Document\Editable\Block();
        $editable->setName('pd-sec');
        $payload = $this->serialized(fn (): mixed => [$this->canary()]);
        $this->resetCanary();

        $editable->setDataFromResource($payload);

        $this->assertSame(0, $this->canaryExecutions());
        $this->assertSame(0, $editable->getCount());
        $this->assertTrue($editable->isEmpty());
        $this->assertSame([], $editable->getData());
    }

    public function testMultiselectEditableLoadsEmptyFromRejectedPayload(): void
    {
        $editable = new \Pimcore\Model\Document\Editable\Multiselect();
        $editable->setName('pd-sec');
        $payload = $this->serialized(fn (): mixed => ['a', $this->canary()]);
        $this->resetCanary();

        $editable->setDataFromResource($payload);

        $this->assertSame(0, $this->canaryExecutions());
        $this->assertSame('', $editable->frontend());
        $this->assertSame([], $editable->getData());
        $this->assertTrue($editable->isEmpty());
    }

    /**
     * @param class-string<\Pimcore\Model\Document\Editable> $class
     * @param \Closure(self): string $payload
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('hostileEditableProvider')]
    public function testEditablePayloadReachesTheCanaryWithPlainUnserialize(string $class, \Closure $payload): void
    {
        $serialized = $payload($this);
        $this->resetCanary();

        unserialize($serialized, ['allowed_classes' => true]);
        gc_collect_cycles();

        $this->assertGreaterThan(0, $this->canaryExecutions(), 'The row is malformed: plain unserialize() never reached the canary.');
    }

    /**
     * @return array<string, array{class-string<\Pimcore\Model\Document\Editable>, \Closure(\Pimcore\Model\Document\Editable, self): void, mixed}>
     */
    public static function storedEditableProvider(): array
    {
        $element = static fn (self $test): array => ['id' => $test->folderId(), 'type' => 'asset', 'subtype' => 'folder'];

        return [
            'Area' => [\Pimcore\Model\Document\Editable\Area::class, static fn ($editable, self $test) => $editable->setDataFromEditmode(['type' => 'gallery']), ['type' => 'gallery']],
            'Areablock' => [\Pimcore\Model\Document\Editable\Areablock::class, static fn ($editable, self $test) => $editable->setDataFromEditmode([['key' => 1, 'type' => 'text', 'hidden' => false]]), [['key' => 1, 'type' => 'text', 'hidden' => false]]],
            'Block' => [\Pimcore\Model\Document\Editable\Block::class, static fn ($editable, self $test) => $editable->setDataFromEditmode([1, 2, 3]), [1, 2, 3]],
            'Embed' => [\Pimcore\Model\Document\Editable\Embed::class, static fn ($editable, self $test) => $editable->setDataFromEditmode(['url' => 'https://example.com/pd-sec']), ['url' => 'https://example.com/pd-sec']],
            'Multiselect' => [\Pimcore\Model\Document\Editable\Multiselect::class, static fn ($editable, self $test) => $editable->setDataFromEditmode(['a', 'b']), ['a', 'b']],
            'Pdf' => [\Pimcore\Model\Document\Editable\Pdf::class, static fn ($editable, self $test) => (new \ReflectionProperty($editable, 'id'))->setValue($editable, 4711), ['id' => 4711]],
            'Relation' => [\Pimcore\Model\Document\Editable\Relation::class, static fn ($editable, self $test) => $editable->setDataFromEditmode($element($test)), 'element'],
            'Relations' => [\Pimcore\Model\Document\Editable\Relations::class, static fn ($editable, self $test) => $editable->setDataFromEditmode([$element($test)]), 'elements'],
            'Renderlet' => [\Pimcore\Model\Document\Editable\Renderlet::class, static fn ($editable, self $test) => $editable->setDataFromEditmode($element($test)), 'element'],
            'Table' => [\Pimcore\Model\Document\Editable\Table::class, static fn ($editable, self $test) => $editable->setDataFromEditmode([['a', 'b'], ['c', 'd']]), [['a', 'b'], ['c', 'd']]],
            'Video' => [\Pimcore\Model\Document\Editable\Video::class, static fn ($editable, self $test) => $editable->setDataFromEditmode(['type' => 'youtube', 'path' => 'pd-sec-id', 'poster' => '/pd-sec-no-poster', 'title' => 'pd-sec-title', 'description' => 'pd-sec-description']), 'video'],
        ];
    }

    /**
     * @param class-string<\Pimcore\Model\Document\Editable> $class
     * @param \Closure(\Pimcore\Model\Document\Editable, self): void $edit
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('storedEditableProvider')]
    public function testEditableReloadsWhatItStored(string $class, \Closure $edit, mixed $expectedStored): void
    {
        $this->prepareFolder();
        $original = new $class();
        $original->setName('pd-sec');
        $edit($original, $this);
        $stored = $original->getDataForResource();
        $reloaded = new $class();
        $reloaded->setName('pd-sec');

        $reloaded->setDataFromResource(\Pimcore\Tool\Serialize::serialize($stored));

        $this->assertNotEmpty(array_filter((array) $stored, static fn (mixed $value): bool => null !== $value && [] !== $value));
        $this->assertSame($stored, $reloaded->getDataForResource());
        if (!is_string($expectedStored)) {
            $this->assertSame($expectedStored, $stored);
        }
        if ('element' === $expectedStored) {
            $this->assertSame(['id' => $this->folderId(), 'type' => 'asset', 'subtype' => 'folder'], $reloaded->getData());
        }
        if ('elements' === $expectedStored) {
            $this->assertSame([$this->folderId()], array_map(static fn (\Pimcore\Model\Element\ElementInterface $element): int => $element->getId(), $reloaded->getData()));
        }
        if ('video' === $expectedStored) {
            $videoData = $reloaded->getData();
            $this->assertSame(['youtube', 'pd-sec-title', 'pd-sec-description'], [$videoData['type'], $videoData['title'], $videoData['description']]);
        }
    }

    public function testLinkEditableLoadsData(): void
    {
        $editable = new \Pimcore\Model\Document\Editable\Link();

        $editable->setDataFromResource(serialize(['text' => 'pd-sec', 'path' => '/pd-sec']));

        $this->assertSame(['text' => 'pd-sec', 'path' => '/pd-sec'], $editable->getData());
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

        $this->assertSame($image->getId(), $editable->getData()['id']);
        $this->assertSame('label', $editmode['hotspots'][0]['data'][0]['name']);
        $this->assertSame('label', $editmode['marker'][0]['data'][0]['name']);
    }

    public function testSessionElementWithForeignClassInUnsignedRowIsRejected(): void
    {
        $asset = $this->sessionAsset('sessionaaa.txt');
        \Pimcore\Model\Tool\TmpStore::set($this->sessionKey($asset), $this->serialized(fn (): mixed => $this->canary()), 'asset-session');

        $loaded = \Pimcore\Model\Element\Service::getElementFromSession('asset', $asset->getId());

        $this->assertNull($loaded);
        $this->assertSame(0, $this->canaryExecutions(), 'Magic methods of a foreign class ran while reading a session element.');
    }

    public function testSessionElementWithoutSignatureIsRejected(): void
    {
        $asset = $this->sessionAsset('sessionaaa.txt');
        \Pimcore\Model\Tool\TmpStore::set($this->sessionKey($asset), serialize($asset), 'asset-session');

        $this->assertNull(\Pimcore\Model\Element\Service::getElementFromSession('asset', $asset->getId()));
    }

    public function testSessionElementWithTamperedPayloadIsRejected(): void
    {
        $asset = $this->sessionAsset('sessionaaa.txt');
        \Pimcore\Model\Element\Service::saveElementToSession($asset);
        $stored = (string) \Pimcore\Model\Tool\TmpStore::get($this->sessionKey($asset))?->getData();
        $this->assertStringContainsString('sessionaaa.txt', $stored);
        \Pimcore\Model\Tool\TmpStore::set($this->sessionKey($asset), str_replace('sessionaaa.txt', 'sessionbbb.txt', $stored), 'asset-session');

        $this->assertNull(\Pimcore\Model\Element\Service::getElementFromSession('asset', $asset->getId()));
    }

    public function testSessionElementSignedForAnotherKeyIsRejected(): void
    {
        $asset = $this->sessionAsset('sessionaaa.txt');
        \Pimcore\Model\Element\Service::saveElementToSession($asset);
        $stored = (string) \Pimcore\Model\Tool\TmpStore::get($this->sessionKey($asset))?->getData();
        $otherKey = \Pimcore\Model\Element\Service::getSessionKey('asset', $asset->getId(), '_other');
        $this->tmpStoreCleanup($otherKey);
        \Pimcore\Model\Tool\TmpStore::set($otherKey, $stored, 'asset-session_other');

        $this->assertNull(\Pimcore\Model\Element\Service::getElementFromSession('asset', $asset->getId(), '_other'));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function sessionElementTypeProvider(): array
    {
        return [
            'object' => ['object'],
            'document' => ['document'],
            'asset' => ['asset'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('sessionElementTypeProvider')]
    public function testSessionElementRoundTripsWhenSavedThroughService(string $type): void
    {
        $this->pushSession();
        $element = $this->createElement($type);

        \Pimcore\Model\Element\Service::saveElementToSession($element);
        $this->cleanups[] = static function () use ($type, $element): void {
            \Pimcore\Model\Element\Service::removeElementFromSession($type, $element->getId());
        };
        $loaded = \Pimcore\Model\Element\Service::getElementFromSession($type, $element->getId());

        $this->assertInstanceOf($element::class, $loaded);
        $this->assertSame([$element->getId(), $element->getKey()], [$loaded->getId(), $loaded->getKey()]);
    }

    private function errorLogDetail(string $parametersGet): \Symfony\Component\HttpFoundation\Response
    {
        $db = \Pimcore\Db::get();
        $db->delete('http_error_log', ['uri' => self::ERROR_LOG_URI]);
        $this->cleanups[] = static function (): void {
            \Pimcore\Db::get()->delete('http_error_log', ['uri' => self::ERROR_LOG_URI]);
        };
        $db->insert('http_error_log', ['uri' => self::ERROR_LOG_URI, 'code' => 404, 'parametersGet' => $parametersGet, 'date' => time(), 'count' => 1]);
        $this->authenticate($this->createAdmin());
        $this->resetCanary();

        return \Pimcore::getContainer()->get(\Pimcore\Bundle\AdminBundle\Controller\Admin\MiscController::class)->httpErrorLogDetailAction(
            new \Symfony\Component\HttpFoundation\Request(['uri' => self::ERROR_LOG_URI]),
            null,
        );
    }

    private function folderAction(): \Symfony\Component\HttpFoundation\JsonResponse
    {
        return \Pimcore::getContainer()->get(\Pimcore\Bundle\AdminBundle\Controller\Admin\DataObject\DataObjectController::class)->getFolderAction(
            new \Symfony\Component\HttpFoundation\Request(['id' => 1]),
            \Pimcore::getEventDispatcher(),
        );
    }

    private function childClassId(): string
    {
        $this->createElement('object');
        $classes = \Pimcore\Model\DataObject::getById(1)->getDao()->getClasses();
        $this->assertNotEmpty($classes);

        return $classes[0]->getId();
    }

    /**
     * @return array<string, mixed>
     */
    private function storedPrintOptions(int $documentId): array
    {
        $controller = \Pimcore::getContainer()->get(\Pimcore\Bundle\AdminBundle\Controller\Admin\Document\PrintpageController::class);

        return (new \ReflectionMethod($controller, 'getStoredProcessingOptions'))->invoke($controller, $documentId);
    }

    private function writeTempFile(string $file, string $contents): void
    {
        $created = [];
        for ($dir = dirname($file); !is_dir($dir); $dir = dirname($dir)) {
            array_unshift($created, $dir);
        }
        if ([] !== $created) {
            mkdir(dirname($file), 0775, true);
        }
        file_put_contents($file, $contents);
        $this->cleanups[] = static function () use ($file, $created): void {
            @unlink($file);
            foreach (array_reverse($created) as $dir) {
                @rmdir($dir);
            }
        };
    }

    private function dashboardWithFile(string $contents): \Pimcore\Helper\Dashboard
    {
        $user = $this->createAdmin();
        $this->authenticate($user);
        $this->writeTempFile(PIMCORE_CONFIGURATION_DIRECTORY . '/portal/dashboards_' . $user->getId() . '.psf', $contents);
        $this->resetCanary();

        return new \Pimcore\Helper\Dashboard($user);
    }

    private function createPage(): int
    {
        $this->prepareFolder();
        $page = new \Pimcore\Model\Document\Page();
        $page->setParentId(1);
        $page->setKey('pd-sec-remaining-page');
        $page->setPublished(false);
        $page->setUserOwner(1);
        $page->setUserModification(1);
        $page->save();
        $id = $page->getId();
        $this->cleanups[] = static function () use ($id): void {
            \Pimcore\Model\Document::getById($id, ['force' => true])?->delete();
        };

        return $id;
    }

    private function insertTargetingRule(string $conditions, string $actions): int
    {
        $db = \Pimcore\Db::get();
        $db->insert('targeting_rules', ['name' => 'pd-sec-remaining', 'conditions' => $conditions, 'actions' => $actions]);
        $id = (int) $db->lastInsertId();
        $this->cleanups[] = static function () use ($id): void {
            \Pimcore\Db::get()->delete('targeting_rules', ['id' => $id]);
        };

        return $id;
    }

    private function pushSession(): void
    {
        $request = new \Symfony\Component\HttpFoundation\Request();
        $request->setSession(new \Symfony\Component\HttpFoundation\Session\Session(new \Symfony\Component\HttpFoundation\Session\Storage\MockArraySessionStorage()));
        $stack = \Pimcore::getContainer()->get('request_stack');
        $stack->push($request);
        $this->cleanups[] = static function () use ($stack): void {
            $stack->pop();
        };
    }

    private function createElement(string $type): \Pimcore\Model\Element\ElementInterface
    {
        if ('document' === $type) {
            return \Pimcore\Model\Document::getById($this->createPage(), ['force' => true]);
        }

        if ('object' === $type) {
            $object = new \Pimcore\Model\DataObject\AccessoryPart();
            $object->setParentId(1);
            $object->setKey('pd-sec-remaining-' . bin2hex(random_bytes(4)));
            $object->setPublished(false);
            $object->save();
            $id = $object->getId();
            $this->cleanups[] = static function () use ($id): void {
                \Pimcore\Model\DataObject::getById($id, ['force' => true])?->delete();
            };

            return $object;
        }

        $this->prepareFolder();

        return \Pimcore\Model\Asset::create($this->folderId(), ['filename' => 'sessionaaa.txt', 'data' => 'pd-sec-session']);
    }

    private function sessionAsset(string $filename): \Pimcore\Model\Asset
    {
        $this->pushSession();
        $this->prepareFolder();
        $asset = \Pimcore\Model\Asset::create($this->folderId(), ['filename' => $filename, 'data' => 'pd-sec-session']);
        $this->cleanups[] = function () use ($asset): void {
            \Pimcore\Model\Element\Service::removeElementFromSession('asset', $asset->getId());
            \Pimcore\Model\Element\Service::removeElementFromSession('asset', $asset->getId(), '_other');
        };

        return $asset;
    }

    private function sessionKey(\Pimcore\Model\Asset $asset): string
    {
        return \Pimcore\Model\Element\Service::getSessionKey('asset', $asset->getId());
    }

    private function tmpStoreCleanup(string $id): void
    {
        $this->cleanups[] = static function () use ($id): void {
            \Pimcore\Model\Tool\TmpStore::delete($id);
        };
    }

    private function tableField(): \Pimcore\Model\DataObject\ClassDefinition\Data\Table
    {
        $field = new \Pimcore\Model\DataObject\ClassDefinition\Data\Table();
        $field->setName('tbl');

        return $field;
    }

    private function inputBlock(): \Pimcore\Model\DataObject\ClassDefinition\Data\Block
    {
        $input = new \Pimcore\Model\DataObject\ClassDefinition\Data\Input();
        $input->setName('inp');
        $block = new \Pimcore\Model\DataObject\ClassDefinition\Data\Block();
        $block->setName('blk');
        $block->setChildren([$input]);

        return $block;
    }

    private function markerItem(): \Pimcore\Model\Element\Data\MarkerHotspotItem
    {
        return new \Pimcore\Model\Element\Data\MarkerHotspotItem(['name' => 'label', 'type' => 'input', 'value' => 'v']);
    }

    private function createImageAsset(): \Pimcore\Model\Asset\Image
    {
        $image = \Pimcore\Model\Asset::create($this->folderId(), [
            'filename' => 'pixel.png',
            'data' => (string) base64_decode('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=='),
        ]);
        self::assertInstanceOf(\Pimcore\Model\Asset\Image::class, $image);

        return $image;
    }

    private function webDavRequest(string $method, string $path, ?string $destinationPath = null): int
    {
        $baseUri = '/asset/webdav/';
        $tree = new \Pimcore\Model\Asset\WebDAV\Tree(new \Pimcore\Model\Asset\WebDAV\Folder(\Pimcore\Model\Asset::getById(1)));
        $server = new \Sabre\DAV\Server($tree);
        $server->setBaseUri($baseUri);
        $headers = null === $destinationPath ? [] : ['Destination' => $baseUri . ltrim($destinationPath, '/'), 'Overwrite' => 'T'];
        $request = new \Sabre\HTTP\Request($method, $baseUri . ltrim($path, '/'), $headers);
        $request->setBaseUrl($baseUri);
        $response = new \Sabre\HTTP\Response();

        try {
            $server->invokeMethod($request, $response, false);
        } catch (\Sabre\DAV\Exception $e) {
            return $e->getHTTPCode();
        }

        return $response->getStatus();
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

    private function prepareFolder(): void
    {
        $this->deleteAssetByPath('/' . self::FOLDER);
        $this->createAssetFolder(parentId: 1, filename: self::FOLDER);
    }

    private function folderId(): int
    {
        return \Pimcore\Model\Asset::getByPath('/' . self::FOLDER)->getId();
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
