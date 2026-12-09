<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests;

#[\PHPUnit\Framework\Attributes\Group('CVE-2026-55220')]
#[\PHPUnit\Framework\Attributes\Group('CVE-2026-45162')]
final class UnserializeHardeningTest extends \PHPUnit\Framework\TestCase
{
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\AssetFolderFixture;
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\CarbonGadgetPayloads;
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\RejectedSerializedPayloads;
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\HostResidueGuard;

    private const FIXTURE_FOLDER = 'pd-sec-unserialize';

    /**
     * @var list<\Closure>
     */
    private array $cleanups = [];

    /**
     * @var array<string, mixed>
     */
    private array $originalSystemConfiguration = [];

    protected function setUp(): void
    {
        $this->resetCanary();
        $this->originalSystemConfiguration = \Pimcore\Config::getSystemConfiguration() ?? [];
    }

    protected function tearDown(): void
    {
        foreach (array_reverse($this->cleanups) as $cleanup) {
            $cleanup();
        }

        $this->cleanups = [];
        \Pimcore\Config::setSystemConfiguration($this->originalSystemConfiguration);
        $this->deleteAssetByPath('/' . self::FIXTURE_FOLDER);
        $this->resetCanary();
    }

    /**
     * @return array<string, array{array<int, string>|bool}>
     */
    public static function denyAllProvider(): array
    {
        return [
            'empty allowlist' => [[]],
            'boolean false' => [false],
        ];
    }

    /**
     * @param array<int, string>|bool $allowedClasses
     */
    public function testSiteDomainsLoadEmptyFromRejectedPayload(): void
    {
        $payload = $this->serialized(fn (): mixed => ['pd-sec.example', $this->canary()]);
        $this->resetCanary();
        $site = new \Pimcore\Model\Site();

        $site->setDomains($payload);

        $this->assertSame(0, $this->canaryExecutions());
        $this->assertSame([], $site->getDomains());
        $this->assertSame('', implode(',', $site->getDomains()));
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('denyAllProvider')]
    public function testSerializeDoesNotInstantiateClassOutsideAllowlist(array|bool $allowedClasses): void
    {
        $result = \Pimcore\Tool\Serialize::unserialize($this->serialized(fn (): mixed => $this->canary()), $allowedClasses);

        $this->assertInstanceOf(\__PHP_Incomplete_Class::class, $result);
        $this->assertSame(0, $this->canaryExecutions(), 'Magic methods of a foreign class ran during unserialize().');
    }

    public function testSerializeKeepsOnlyAllowlistedClasses(): void
    {
        $payload = $this->serialized(fn (): mixed => ['allowed' => $this->canary(), 'foreign' => new \stdClass()]);

        $result = \Pimcore\Tool\Serialize::unserialize($payload, [\Portadesign\PimcoreSecurityPatches\Tests\Support\DeserializationCanary::class]);

        $this->assertInstanceOf(\Portadesign\PimcoreSecurityPatches\Tests\Support\DeserializationCanary::class, $result['allowed']);
        $this->assertInstanceOf(\__PHP_Incomplete_Class::class, $result['foreign']);
    }

    public function testSerializeKeepsDefaultBehaviourWithoutAllowlist(): void
    {
        $result = \Pimcore\Tool\Serialize::unserialize(serialize(['a' => new \stdClass()]));

        $this->assertInstanceOf(\stdClass::class, $result['a']);
    }

    public function testSerializeReturnsEmptyInputUnchanged(): void
    {
        $this->assertNull(\Pimcore\Tool\Serialize::unserialize(null));
        $this->assertSame('', \Pimcore\Tool\Serialize::unserialize(''));
    }

    public function testHotspotimageKeepsLegitimateMarkerItems(): void
    {
        $field = $this->hotspotField();
        $item = new \Pimcore\Model\Element\Data\MarkerHotspotItem(['name' => 'label', 'type' => 'textfield', 'value' => 'v']);
        $payload = $this->serialized(fn (): mixed => ['hotspots' => [['name' => 'spot', 'data' => [$item]]], 'marker' => [['name' => 'pin', 'data' => [$item]]], 'crop' => ['cropWidth' => 10.5]]);

        $value = $field->getDataFromResource(['hs__image' => $this->createImageAsset()->getId(), 'hs__hotspots' => $payload]);

        $this->assertInstanceOf(\Pimcore\Model\DataObject\Data\Hotspotimage::class, $value);
        $restored = $value->getHotspots()[0]['data'][0];
        $this->assertInstanceOf(\Pimcore\Model\Element\Data\MarkerHotspotItem::class, $restored);
        $this->assertSame('v', $restored->getValue());
        $this->assertInstanceOf(\Pimcore\Model\Element\Data\MarkerHotspotItem::class, $value->getMarker()[0]['data'][0]);
        $this->assertSame(10.5, $value->getCrop()['cropWidth']);
    }

    public function testImageGalleryReloadKeepsHotspotItems(): void
    {
        $field = new \Pimcore\Model\DataObject\ClassDefinition\Data\ImageGallery();
        $field->setName('gal');
        $image = $this->createImageAsset();
        $other = $this->createImageAsset('other.png');
        $gallery = new \Pimcore\Model\DataObject\Data\ImageGallery([
            new \Pimcore\Model\DataObject\Data\Hotspotimage($image, [['name' => 'h', 'data' => [$this->markerItem()]]], [], []),
            new \Pimcore\Model\DataObject\Data\Hotspotimage($other, [['name' => 'o', 'data' => [$this->markerItem()]]], [], []),
        ]);

        $loaded = $field->getDataFromResource($field->getDataForResource($gallery));

        $this->assertInstanceOf(\Pimcore\Model\DataObject\Data\ImageGallery::class, $loaded);
        $this->assertSame([$image->getId(), $other->getId()], array_map(static fn (\Pimcore\Model\DataObject\Data\Hotspotimage $item): int => $item->getImage()->getId(), $loaded->getItems()));
        $this->assertSame(['h', 'o'], array_map(static fn (\Pimcore\Model\DataObject\Data\Hotspotimage $item): string => $item->getHotspots()[0]['name'], $loaded->getItems()));
        $this->assertInstanceOf(\Pimcore\Model\Element\Data\MarkerHotspotItem::class, $loaded->getItems()[1]->getHotspots()[0]['data'][0]);
    }

    public function testImageGalleryWithoutHotspotsLoadsImagesWithoutWarning(): void
    {
        $field = new \Pimcore\Model\DataObject\ClassDefinition\Data\ImageGallery();
        $field->setName('gal');
        $image = $this->createImageAsset();
        $warnings = [];
        set_error_handler(static function (int $level, string $message) use (&$warnings): bool {
            $warnings[] = $message;

            return true;
        });

        try {
            $loaded = $field->getDataFromResource(['gal__images' => ',' . $image->getId() . ',', 'gal__hotspots' => serialize([])]);
        } finally {
            restore_error_handler();
        }

        $this->assertSame([], $warnings);
        $this->assertSame([$image->getId()], array_map(static fn (\Pimcore\Model\DataObject\Data\Hotspotimage $item): int => $item->getImage()->getId(), $loaded->getItems()));
        $this->assertSame([[]], array_map(static fn (\Pimcore\Model\DataObject\Data\Hotspotimage $item): array => $item->getHotspots(), $loaded->getItems()));
    }

    public function testVideoReloadKeepsValues(): void
    {
        $field = new \Pimcore\Model\DataObject\ClassDefinition\Data\Video();
        $video = new \Pimcore\Model\DataObject\Data\Video();
        $video->setType('youtube');
        $video->setData('pd-sec-video');
        $video->setTitle('pd-sec-title');
        $video->setDescription('pd-sec-description');

        $loaded = $field->getDataFromResource($field->getDataForResource($video));

        $this->assertInstanceOf(\Pimcore\Model\DataObject\Data\Video::class, $loaded);
        $this->assertSame(['youtube', 'pd-sec-video', 'pd-sec-title', 'pd-sec-description'], [$loaded->getType(), $loaded->getData(), $loaded->getTitle(), $loaded->getDescription()]);
    }

    public function testBlockReloadKeepsDateInstantAndHotspotimage(): void
    {
        $image = $this->createImageAsset();
        $date = new \Pimcore\Model\DataObject\ClassDefinition\Data\Date();
        $date->setName('day');
        $hotspot = new \Pimcore\Model\DataObject\ClassDefinition\Data\Hotspotimage();
        $hotspot->setName('hs');
        $block = new \Pimcore\Model\DataObject\ClassDefinition\Data\Block();
        $block->setName('blk');
        $block->setChildren([$date, $hotspot]);
        $params = ['owner' => new \Pimcore\Model\DataObject\Concrete(), 'fieldname' => 'blk'];
        $hotspotImage = new \Pimcore\Model\DataObject\Data\Hotspotimage(
            $image,
            [['name' => 'h', 'data' => [$this->markerItem()]]],
            [['name' => 'm', 'data' => [$this->markerItem()]]],
            [],
        );

        $stored = $block->getDataForResource([[
            'day' => new \Pimcore\Model\DataObject\Data\BlockElement('day', 'date', \Carbon\Carbon::create(2024, 1, 3, 10, 20, 30, 'Europe/Prague')),
            'hs' => new \Pimcore\Model\DataObject\Data\BlockElement('hs', 'hotspotimage', $hotspotImage),
        ]], null, $params);
        $loaded = $block->getDataFromResource($stored, null, $params);

        $loadedDate = $loaded[0]['day']->getData();
        $this->assertInstanceOf(\Carbon\Carbon::class, $loadedDate);
        $this->assertSame(1704273630, $loadedDate->getTimestamp());
        $loadedHotspot = $loaded[0]['hs']->getData();
        $this->assertInstanceOf(\Pimcore\Model\Element\Data\MarkerHotspotItem::class, $loadedHotspot->getHotspots()[0]['data'][0]);
        $this->assertInstanceOf(\Pimcore\Model\Element\Data\MarkerHotspotItem::class, $loadedHotspot->getMarker()[0]['data'][0]);
    }

    public function testBlockKeepsCarbonDateWithLocaleInElementData(): void
    {
        $block = $this->inputBlock();
        $date = \Carbon\Carbon::create(2024, 5, 6, 7, 8, 9, 'UTC')->locale('cs_CZ');
        $data = serialize([['inp' => ['name' => 'inp', 'type' => 'input', 'data' => $date]]]);

        $result = $block->getDataFromResource($data, null, ['owner' => new \Pimcore\Model\DataObject\Concrete(), 'fieldname' => 'blk']);

        $loaded = $result[0]['inp']->getData();
        $this->assertInstanceOf(\Carbon\Carbon::class, $loaded);
        $this->assertSame('2024-05-06T07:08:09+00:00', $loaded->format('c'));
        $this->assertSame('UTC', $loaded->getTimezone()->getName());
        $this->assertSame('cs_CZ', $loaded->locale());
    }

    public function testSiteLocalizedErrorDocumentsKeepSerializedMap(): void
    {
        $site = new \Pimcore\Model\Site();

        $site->setLocalizedErrorDocuments(serialize(['en' => '/error', 'cs' => '/chyba']));

        $this->assertSame(['en' => '/error', 'cs' => '/chyba'], $site->getLocalizedErrorDocuments());
    }

    public function testSiteDomainsKeepSerializedDomainList(): void
    {
        $site = new \Pimcore\Model\Site();

        $site->setDomains(serialize(['a.example.com', '*.example.org']));

        $this->assertSame(['a.example.com', '*.example.org'], $site->getDomains());
    }

    public function testSiteWildcardLookupStillResolvesLegitimateWildcardDomain(): void
    {
        $siteId = $this->insertSiteRow(serialize(['*.pd-sec.example']));

        $site = new \Pimcore\Model\Site();
        $site->getDao()->getByDomain('shop.pd-sec.example');

        $this->assertSame($siteId, $site->getId());
    }

    public function testSiteWildcardLookupIgnoresDomainListWithForeignClass(): void
    {
        $this->insertSiteRow($this->serialized(fn (): mixed => ['*.pd-sec-wildcard.example', $this->canary()]));

        $this->expectException(\Pimcore\Model\Exception\NotFoundException::class);

        try {
            (new \Pimcore\Model\Site())->getDao()->getByDomain('shop.pd-sec-wildcard.example');
        } finally {
            $this->assertSame(0, $this->canaryExecutions(), 'Magic methods of a foreign class ran in Site\\Dao::getByDomain().');
        }
    }

    /**
     * @return array<string, array{\Closure(self): string, \Closure(self, string): mixed, mixed}>
     */
    public static function deniedSinkProvider(): array
    {
        $hotspot = static function (self $test, string $payload): mixed {
            $value = $test->hotspotField()->getDataFromResource(['hs__image' => $test->createImageAsset()->getId(), 'hs__hotspots' => $payload]);

            return [$value->getHotspots(), $value->getMarker(), $value->getCrop()];
        };

        return [
            'hotspotimage crop' => [
                static fn (self $test): string => $test->serialized(fn (): mixed => ['hotspots' => [], 'marker' => [], 'crop' => ['cropWidth' => 10, 'gadget' => $test->canary()]]),
                $hotspot,
                [[], [], null],
            ],
            'hotspotimage hotspot item' => [
                static fn (self $test): string => $test->serialized(fn (): mixed => ['hotspots' => [['name' => 'spot', 'data' => [$test->canary()]]], 'marker' => [], 'crop' => []]),
                $hotspot,
                [[], [], null],
            ],
            'image gallery hotspot column' => [
                static fn (self $test): string => $test->serialized(fn (): mixed => [
                    serialize(['hotspots' => [['name' => 'h', 'data' => [$test->markerItem()]]]]),
                    $test->canary(),
                ]),
                static function (self $test, string $payload): mixed {
                    $first = $test->createImageAsset('first.png')->getId();
                    $second = $test->createImageAsset('second.png')->getId();
                    $field = new \Pimcore\Model\DataObject\ClassDefinition\Data\ImageGallery();
                    $field->setName('gal');
                    $loaded = $field->getDataFromResource(['gal__images' => ',' . $first . ',' . $second . ',', 'gal__hotspots' => $payload]);

                    return array_map(static fn (\Pimcore\Model\DataObject\Data\Hotspotimage $item): array => $item->getHotspots(), $loaded->getItems());
                },
                [[], []],
            ],
            'video' => [
                static fn (self $test): string => $test->serialized(fn (): mixed => ['type' => 'youtube', 'data' => 'pd-sec-video', 'poster' => null, 'title' => 'pd-sec', 'description' => '', 'gadget' => $test->canary()]),
                static fn (self $test, string $payload): mixed => (new \Pimcore\Model\DataObject\ClassDefinition\Data\Video())->getDataFromResource($payload),
                null,
            ],
            'block element' => [
                static fn (self $test): string => $test->serialized(fn (): mixed => [['inp' => ['name' => 'inp', 'type' => 'input', 'data' => ['gadget' => $test->canary()]]]]),
                static fn (self $test, string $payload): mixed => $test->inputBlock()->getDataFromResource($payload, null, ['owner' => new \Pimcore\Model\DataObject\Concrete(), 'fieldname' => 'blk']),
                null,
            ],
            'site domains' => [
                static fn (self $test): string => $test->serialized(fn (): mixed => ['a.example.com', $test->canary()]),
                static function (self $test, string $payload): mixed {
                    $site = new \Pimcore\Model\Site();
                    $site->setDomains($payload);

                    return $site->getDomains() ?? [];
                },
                [],
            ],
            'site localized error documents' => [
                static fn (self $test): string => $test->serialized(fn (): mixed => ['en' => '/error', 'cs' => $test->canary()]),
                static function (self $test, string $payload): mixed {
                    $site = new \Pimcore\Model\Site();
                    $site->setLocalizedErrorDocuments($payload);

                    return $site->getLocalizedErrorDocuments();
                },
                [],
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
        $serialized = $payload($this);
        $this->resetCanary();

        unserialize($serialized, ['allowed_classes' => true]);
        gc_collect_cycles();

        $this->assertGreaterThan(0, $this->canaryExecutions(), 'The row is malformed: plain unserialize() never reached the canary.');
    }

    /**
     * @return array<string, array{string, mixed}>
     */
    public static function benignPayloadProvider(): array
    {
        return [
            'null' => ['N;', null],
            'false' => ['b:0;', false],
            'true' => ['b:1;', true],
            'signed integer' => ['i:+5;', 5],
            'negative zero' => ['i:-0;', 0],
            'zero padded integer' => ['i:007;', 7],
            'float with exponent' => ['d:1.5E+3;', 1500.0],
            'string' => ['s:3:"abc";', 'abc'],
            'zero padded string length' => ['s:01:"x";', 'x'],
            'string holding object text' => ['s:15:"O:4:"Evil":0:{}";', 'O:4:"Evil":0:{}'],
            'string holding escaped token text' => ['s:10:"S:1:"\61";";', 'S:1:"\61";'],
            'array' => ['a:1:{i:0;s:1:"x";}', ['x']],
            'zero padded array count' => ['a:01:{i:0;i:1;}', [1]],
            'signed array key' => ['a:1:{i:+0;i:1;}', [1]],
            'nested array' => [serialize(['a' => ['b' => [1, 2.5, true, null]]]), ['a' => ['b' => [1, 2.5, true, null]]]],
            'reference' => ['a:2:{i:0;i:1;i:1;R:2;}', [1, 1]],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('benignPayloadProvider')]
    public function testUnserializeAllowlistedDecodesPlainValuesLikeUnserialize(string $payload, mixed $expected): void
    {
        $this->assertSame($expected, \Pimcore\Tool\Serialize::unserializeAllowlisted($payload, []));
    }

    /**
     * @return array<string, array{mixed}>
     */
    public static function unchangedInputProvider(): array
    {
        return [
            'null' => [null],
            'empty string' => [''],
            'zero string' => ['0'],
            'array' => [['x']],
            'integer' => [5],
            'false' => [false],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('unchangedInputProvider')]
    public function testUnserializeAllowlistedReturnsEmptyOrNonStringInputUnchanged(mixed $input): void
    {
        $this->assertSame($input, \Pimcore\Tool\Serialize::unserializeAllowlisted($input, []));
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('rejectedPayloadSampleProvider')]
    public function testUnserializeAllowlistedRejectsPayloadNamingClassOutsideAllowlist(string $payload): void
    {
        $result = \Pimcore\Tool\Serialize::unserializeAllowlisted($payload, []);

        $this->assertNull($result);
        $this->assertSame(0, $this->canaryExecutions(), 'Magic methods of a foreign class ran during unserializeAllowlisted().');
    }

    /**
     * @return array<string, array{string}>
     */
    public static function malformedPayloadProvider(): array
    {
        return [
            'trailing data' => [serialize(['a' => 1]) . 'garbage'],
            'trailing object' => ['a:0:{}' . 'O:8:"stdClass":0:{}'],
            'truncated array' => ['a:2:{i:0;i:1;'],
            'truncated string' => ['s:10:"abc";'],
            'unknown token' => ['x:1;'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('malformedPayloadProvider')]
    public function testUnserializeAllowlistedRejectsMalformedPayload(string $payload): void
    {
        $this->assertNull(\Pimcore\Tool\Serialize::unserializeAllowlisted($payload, [\stdClass::class]));
    }

    public function testUnserializeAllowlistedKeepsAllowlistedClassAtAnyDepth(): void
    {
        $payload = serialize(['outer' => ['inner' => new \Pimcore\Model\Element\Data\MarkerHotspotItem(['name' => 'label', 'value' => 'v'])]]);

        $result = \Pimcore\Tool\Serialize::unserializeAllowlisted($payload, [\Pimcore\Model\Element\Data\MarkerHotspotItem::class]);

        $this->assertInstanceOf(\Pimcore\Model\Element\Data\MarkerHotspotItem::class, $result['outer']['inner']);
    }

    public function testUnserializeAllowlistedRejectsWholePayloadWhenOneClassIsForeign(): void
    {
        $payload = $this->serialized(fn (): mixed => ['ok' => new \Pimcore\Model\Element\Data\MarkerHotspotItem(['name' => 'label']), 'bad' => ['deep' => $this->canary()]]);

        $this->assertNull(\Pimcore\Tool\Serialize::unserializeAllowlisted($payload, [\Pimcore\Model\Element\Data\MarkerHotspotItem::class]));
        $this->assertSame(0, $this->canaryExecutions());
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('carbonGadgetPayloadProvider')]
    public function testUnserializeAllowlistedRejectsCarbonGadget(string $payload): void
    {
        try {
            $result = \Pimcore\Tool\Serialize::unserializeAllowlisted($payload, [\Carbon\Carbon::class, \Carbon\CarbonImmutable::class, \DateTime::class, \DateTimeImmutable::class]);
        } finally {
            $this->assertSame(0, $this->canaryExecutions(), 'A Carbon payload ran a foreign class.');
        }

        $this->assertNull($result);
    }

    /**
     * @param class-string<\DateTimeInterface> $expectedClass
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('msgpackDatePayloadProvider')]
    public function testUnserializeAllowlistedKeepsMsgpackDates(string $payload, string $expectedClass, string $expectedInstant, string $expectedZone): void
    {
        $result = \Pimcore\Tool\Serialize::unserializeAllowlisted($payload, [\Carbon\Carbon::class, \Carbon\CarbonImmutable::class, \DateTime::class, \DateTimeImmutable::class]);

        $this->assertInstanceOf($expectedClass, $result);
        $this->assertSame($expectedInstant, $result->format('c'));
        $this->assertSame($expectedZone, $result->getTimezone()->getName());
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('referenceIntoCarbonPayloadProvider')]
    #[\PHPUnit\Framework\Attributes\DataProvider('unwrittenDumpTimezonePayloadProvider')]
    public function testUnserializeAllowlistedRejectsWellFormedCarbonPayloadWithReferenceOrUnwrittenTimezone(string $payload): void
    {
        $allowed = [\Carbon\Carbon::class, \Carbon\CarbonImmutable::class];
        $this->assertNotFalse(unserialize($payload, ['allowed_classes' => $allowed]), 'The row is malformed: plain unserialize() refuses it.');

        $this->assertNull(\Pimcore\Tool\Serialize::unserializeAllowlisted($payload, $allowed));
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('referenceOutsideCarbonPayloadProvider')]
    public function testUnserializeAllowlistedKeepsCarbonBesideReferenceToOutsideValue(string $payload): void
    {
        $allowed = [\Carbon\Carbon::class, \Carbon\CarbonImmutable::class];
        $this->assertNotFalse(unserialize($payload, ['allowed_classes' => $allowed]));

        $result = \Pimcore\Tool\Serialize::unserializeAllowlisted($payload, $allowed);

        $this->assertIsArray($result);
        $this->assertSame('a', $result[0]);
        $this->assertInstanceOf(\Carbon\Carbon::class, $result[1]);
        $this->assertSame('2026-12-07T10:00:00+01:00', $result[1]->format('c'));
        $this->assertSame('Europe/Prague', $result[1]->getTimezone()->getName());
        $this->assertSame('a', $result[2]);
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('sharedObjectDatePayloadProvider')]
    public function testUnserializeAllowlistedKeepsDatesBesideSharedObjects(string $payload, int|string $dateKey): void
    {
        $allowed = [\Carbon\Carbon::class, \Carbon\CarbonImmutable::class, \DateTime::class, \DateTimeImmutable::class, \stdClass::class];
        $this->assertIsArray(unserialize($payload, ['allowed_classes' => $allowed]));

        $result = \Pimcore\Tool\Serialize::unserializeAllowlisted($payload, $allowed);

        $this->assertIsArray($result);
        $this->assertInstanceOf(\Carbon\Carbon::class, $result[$dateKey]);
        $this->assertSame('2026-12-07T10:00:00+01:00', $result[$dateKey]->format('c'));
        $this->assertSame('Europe/Prague', $result[$dateKey]->getTimezone()->getName());
    }

    /**
     * @return array<string, array{string}>
     */
    public static function containerClassPayloadProvider(): array
    {
        $canary = \Portadesign\PimcoreSecurityPatches\Tests\Support\DeserializationCanary::serialized(static fn (): object => new \Portadesign\PimcoreSecurityPatches\Tests\Support\DeserializationCanary());
        $body = 'x:i:0;a:1:{i:0;' . $canary . '};m:a:0:{}';
        $custom = 'C:11:"ArrayObject":' . strlen($body) . ':{' . $body . '}';

        return [
            'custom serialised ArrayObject wrapping the canary' => [$custom],
            'custom serialised ArrayObject nested in an array' => ['a:1:{i:0;' . $custom . '}'],
        ];
    }

    /**
     * @return array<string, array{array<string, array{string}>, array<int, string>}>
     */
    public static function gadgetPayloadSetProvider(): array
    {
        $carbon = [\Carbon\Carbon::class, \Carbon\CarbonImmutable::class];
        $block = [...$carbon, \Pimcore\Model\Element\Data\MarkerHotspotItem::class];
        $blockRows = [];
        foreach (self::blockIndirectCarbonGadgetPayloadProvider() as $key => [$payload]) {
            $blockRows[$key] = [self::carbonBlockData($payload)];
        }

        return [
            'custom serialised container' => [self::containerClassPayloadProvider(), [\ArrayObject::class]],
            'indirect carbon' => [self::indirectCarbonGadgetPayloadProvider(), $carbon],
            'block indirect carbon' => [$blockRows, $block],
        ];
    }

    /**
     * @param array<string, array{string}> $rows
     * @param array<int, string> $allowedClasses
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('gadgetPayloadSetProvider')]
    public function testGadgetPayloadsReachTheCanaryWithPlainUnserialize(array $rows, array $allowedClasses): void
    {
        foreach ($rows as $key => [$payload]) {
            $this->resetCanary();

            try {
                unserialize($payload, ['allowed_classes' => [...$allowedClasses, \Portadesign\PimcoreSecurityPatches\Tests\Support\DeserializationCanary::class]]);
            } catch (\Exception | \TypeError) {
            }

            $this->assertGreaterThan(0, $this->canaryExecutions(), 'The row is malformed: plain unserialize() never reached the canary: ' . $key);
        }
    }


    #[\PHPUnit\Framework\Attributes\DataProvider('containerClassPayloadProvider')]
    public function testUnserializeAllowlistedRejectsCustomSerialisedAllowlistedContainer(string $payload): void
    {
        try {
            $result = \Pimcore\Tool\Serialize::unserializeAllowlisted($payload, [\ArrayObject::class]);
        } finally {
            $this->assertSame(0, $this->canaryExecutions(), 'A custom serialised container ran a foreign class.');
        }

        $this->assertNull($result);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function refusedReferencePayloadProvider(): array
    {
        return [
            'lower-case reference to slot zero' => ['a:1:{i:0;r:0;}'],
            'upper-case reference to slot zero' => ['a:1:{i:0;R:0;}'],
            'lower-case reference past the end' => ['a:1:{i:0;r:9;}'],
            'upper-case reference past the end' => ['a:1:{i:0;R:9;}'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('refusedReferencePayloadProvider')]
    public function testUnserializeAllowlistedReturnsNullForReferencePhpRefuses(string $payload): void
    {
        $this->assertFalse(@unserialize($payload));

        $this->assertNull(\Pimcore\Tool\Serialize::unserializeAllowlisted($payload, [\stdClass::class]));
    }

    /**
     * @param class-string<\DateTimeInterface> $expectedClass
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('legitimateDatePayloadProvider')]
    public function testUnserializeAllowlistedKeepsLegitimateDates(string $payload, string $expectedClass, string $expectedLocalTime): void
    {
        $result = \Pimcore\Tool\Serialize::unserializeAllowlisted($payload, [\Carbon\Carbon::class, \Carbon\CarbonImmutable::class, \DateTime::class, \DateTimeImmutable::class]);

        $this->assertInstanceOf($expectedClass, $result);
        $this->assertSame($expectedLocalTime, $result->format('Y-m-d H:i:s'));
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('foreignObjectWithDumpPropertiesProvider')]
    public function testUnserializeAllowlistedRejectsDumpPropertiesOnNonCarbonObject(string $payload): void
    {
        try {
            $result = \Pimcore\Tool\Serialize::unserializeAllowlisted($payload, [\DateTime::class, \DateTimeImmutable::class]);
        } finally {
            $this->assertSame(0, $this->canaryExecutions(), 'A date object with dump properties ran a foreign class.');
        }

        $this->assertNull($result);
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('foreignObjectWithDumpPropertiesProvider')]
    public function testDatePropertyRejectsDumpPropertiesOnNonCarbonObject(string $payload): void
    {
        $property = new \Pimcore\Model\Property();
        $property->setType('date');

        try {
            $property->setDataFromResource($payload);
        } finally {
            $this->assertSame(0, $this->canaryExecutions(), 'A date object with dump properties ran a foreign class.');
        }

        $this->assertNull($property->getData());
    }

    /**
     * @return array<string, array{string}>
     */
    public static function localeProvider(): array
    {
        return ['czech' => ['cs_CZ'], 'serbian latin variant' => ['sr_RS@latin']];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('localeProvider')]
    public function testUnserializeAllowlistedKeepsCarbonLocale(string $locale): void
    {
        $payload = serialize(\Carbon\Carbon::parse('2024-05-06 07:08:09', 'UTC')->locale($locale));

        $result = \Pimcore\Tool\Serialize::unserializeAllowlisted($payload, [\Carbon\Carbon::class]);

        $this->assertInstanceOf(\Carbon\Carbon::class, $result);
        $this->assertSame($locale, $result->locale());
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('localeProvider')]
    public function testDatePropertyKeepsCarbonLocale(string $locale): void
    {
        $property = new \Pimcore\Model\Property();
        $property->setType('date');

        $property->setDataFromResource(serialize(\Carbon\Carbon::parse('2024-05-06 07:08:09', 'UTC')->locale($locale)));

        $this->assertInstanceOf(\Carbon\Carbon::class, $property->getData());
        $this->assertSame($locale, $property->getData()->locale());
    }

    public function testUnserializeAllowlistedKeepsSerialisedTimeZoneOfFallbackConstruction(): void
    {
        $payload = self::carbonPayload(\Carbon\Carbon::class, \Portadesign\PimcoreSecurityPatches\Tests\Support\SerializedTokens::string(serialize(new \DateTimeZone('Europe/Prague'))));

        $result = \Pimcore\Tool\Serialize::unserializeAllowlisted($payload, [\Carbon\Carbon::class]);

        $this->assertInstanceOf(\Carbon\Carbon::class, $result);
        $this->assertSame('Europe/Prague', $result->getTimezone()->getName());
    }

    public function testDatePropertyKeepsSerialisedTimeZoneOfFallbackConstruction(): void
    {
        $property = new \Pimcore\Model\Property();
        $property->setType('date');

        $property->setDataFromResource(self::carbonPayload(\Carbon\Carbon::class, \Portadesign\PimcoreSecurityPatches\Tests\Support\SerializedTokens::string(serialize(new \DateTimeZone('Europe/Prague')))));

        $this->assertInstanceOf(\Carbon\Carbon::class, $property->getData());
        $this->assertSame('Europe/Prague', $property->getData()->getTimezone()->getName());
    }

    /**
     * @return array<string, array{string}>
     */
    public static function walkerStressPayloadProvider(): array
    {
        return [
            'huge array count and negative custom length' => ['a:999999999999:{i:0;a:0:{}i:1;C:8:"stdClass":-25:{'],
            'small array count and negative custom length' => ['a:5:{i:0;a:0:{}i:1;C:8:"stdClass":-25:{'],
            'negative object property count' => ['O:8:"stdClass":-1:{}'],
            'negative array count' => ['a:-1:{}'],
            'negative string length' => ['s:-1:"";'],
            'array count far beyond the remaining bytes' => ['a:100000000:{i:0;i:1;}'],
            'object count far beyond the remaining bytes' => ['O:8:"stdClass":100000000:{s:1:"a";i:1;}'],
            'string length far beyond the remaining bytes' => ['s:4000000000:"abc";'],
            'deep nesting' => [str_repeat('a:1:{i:0;', 5000) . 'i:1;' . str_repeat('}', 5000)],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('walkerStressPayloadProvider')]
    public function testUnserializeAllowlistedSurvivesHostilePayloadInChildProcess(string $payload): void
    {
        $script = 'require $argv[1]; echo json_encode(\\Pimcore\\Tool\\Serialize::unserializeAllowlisted(base64_decode($argv[2]), []));';
        $autoload = (string) (\getenv('PIMCORE_PROJECT_ROOT') ?: PIMCORE_PROJECT_ROOT) . '/vendor/autoload.php';

        $process = proc_open(
            [PHP_BINARY, '-d', 'memory_limit=256M', '-d', 'display_errors=0', '-r', $script, $autoload, base64_encode($payload)],
            [1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
            $pipes,
        );
        $this->assertIsResource($process);
        stream_set_blocking($pipes[1], false);
        stream_set_blocking($pipes[2], false);
        $output = '';
        $running = true;
        $exitCode = null;
        $deadline = microtime(true) + 20;
        while (true) {
            $output .= (string) stream_get_contents($pipes[1]);
            stream_get_contents($pipes[2]);
            $status = proc_get_status($process);
            if (!$status['running']) {
                $running = false;
                $exitCode = $status['exitcode'];

                break;
            }
            if (microtime(true) >= $deadline) {
                break;
            }
            usleep(20000);
        }
        $output .= (string) stream_get_contents($pipes[1]);
        stream_get_contents($pipes[2]);
        if ($running) {
            proc_terminate($process, 9);
        }
        fclose($pipes[1]);
        fclose($pipes[2]);
        proc_close($process);

        $this->assertFalse($running, 'The walker did not finish within 20 seconds.');
        $this->assertSame(0, $exitCode, 'The walker crashed the process.');
        if (!str_starts_with($payload, 'a:1:{i:0;a:1:{')) {
            $this->assertSame('null', $output);
        }
    }

    public function testTmpStoreNeverYieldsIncompleteClassForLeadingBackslashEntry(): void
    {
        $this->configureTmpStoreAllowedClasses(['\\' . \Portadesign\PimcoreSecurityPatches\Tests\Support\DeserializationCanary::class]);
        $id = $this->tmpStoreId();
        \Pimcore\Model\Tool\TmpStore::set($id, ['wrapper' => $this->canary()]);

        $item = \Pimcore\Model\Tool\TmpStore::get($id);

        $this->assertNotNull($item);
        $data = $item->getData();
        $this->assertSame([], \Portadesign\PimcoreSecurityPatches\Tests\Support\IncompleteClassFinder::paths($data));
        $this->assertSame(['wrapper'], array_keys($data));
        $this->assertInstanceOf(\Portadesign\PimcoreSecurityPatches\Tests\Support\DeserializationCanary::class, $data['wrapper']);
    }

    public function testContainsDisallowedClassIgnoresObjectLikeTextInsideStrings(): void
    {
        $this->assertFalse(\Pimcore\Tool\Serialize::containsDisallowedClass(serialize(['note' => 'O:4:"Evil":0:{}', 'e' => 'E:8:"Evil:One";']), []));
    }

    public function testContainsDisallowedClassSeesObjectBehindTextThatLooksLikeStringEnd(): void
    {
        $payload = serialize(['note' => 'x";}O:4:"Evil":0:{}', 'real' => $this->canary()]);

        $this->assertTrue(\Pimcore\Tool\Serialize::containsDisallowedClass($payload, [\Portadesign\PimcoreSecurityPatches\Tests\Support\DeserializationCanary::class . 'X']));
        $this->assertFalse(\Pimcore\Tool\Serialize::containsDisallowedClass($payload, [\Portadesign\PimcoreSecurityPatches\Tests\Support\DeserializationCanary::class]));
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('rejectedSerializedPayloadProvider')]
    public function testContainsDisallowedClassFlagsEveryRejectedPayload(string $payload): void
    {
        $this->assertTrue(\Pimcore\Tool\Serialize::containsDisallowedClass($payload, []));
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
            'nested header' => ['a:1:{i:0;O:4:"Evil":0:{}}'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('objectLikeTextProvider')]
    public function testTmpStoreKeepsObjectLikeText(string $text): void
    {
        $id = $this->tmpStoreId();
        \Pimcore\Model\Tool\TmpStore::set($id, ['note' => $text]);

        $item = \Pimcore\Model\Tool\TmpStore::get($id);

        $this->assertInstanceOf(\Pimcore\Model\Tool\TmpStore::class, $item);
        $this->assertSame(['note' => $text], $item->getData());
    }

    /**
     * @return array<string, array{bool}>
     */
    public static function foreignTmpStorePayloadProvider(): array
    {
        return [
            'top level object' => [false],
            'nested in array' => [true],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('foreignTmpStorePayloadProvider')]
    public function testTmpStoreRejectsForeignClass(bool $nested): void
    {
        $data = $nested ? ['wrapper' => ['inner' => $this->canary()]] : $this->canary();
        $id = $this->tmpStoreId();
        \Pimcore\Model\Tool\TmpStore::set($id, $data);
        $this->resetCanary();

        $item = \Pimcore\Model\Tool\TmpStore::get($id);

        $this->assertNull($item);
        $this->assertSame(0, $this->canaryExecutions(), 'Magic methods of a foreign class ran in TmpStore\\Dao::getById().');
    }

    public function testTmpStoreReturnsPlainArray(): void
    {
        $id = $this->tmpStoreId();
        \Pimcore\Model\Tool\TmpStore::set($id, ['a' => 1, 'b' => ['c' => 'd']]);

        $item = \Pimcore\Model\Tool\TmpStore::get($id);

        $this->assertInstanceOf(\Pimcore\Model\Tool\TmpStore::class, $item);
        $this->assertSame(['a' => 1, 'b' => ['c' => 'd']], $item->getData());
    }

    public function testTmpStoreReturnsAllowlistedThumbnailConfig(): void
    {
        $id = $this->tmpStoreId();
        $config = new \Pimcore\Model\Asset\Image\Thumbnail\Config();
        $config->setName('pd-sec-thumbnail');
        \Pimcore\Model\Tool\TmpStore::set($id, $config);

        $item = \Pimcore\Model\Tool\TmpStore::get($id);

        $this->assertInstanceOf(\Pimcore\Model\Tool\TmpStore::class, $item);
        $this->assertInstanceOf(\Pimcore\Model\Asset\Image\Thumbnail\Config::class, $item->getData());
        $this->assertSame('pd-sec-thumbnail', $item->getData()->getName());
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('rejectedPayloadSampleProvider')]
    public function testTmpStoreRejectsPayloadNamingClassOutsideAllowlist(string $payload): void
    {
        $id = $this->storeSerializedPayload($payload);

        $item = \Pimcore\Model\Tool\TmpStore::get($id);

        $this->assertNull($item);
        $this->assertSame(0, $this->canaryExecutions(), 'Magic methods of a foreign class ran in TmpStore\\Dao::getById().');
    }

    public function testTmpStoreReturnsVideoThumbnailProcessor(): void
    {
        $config = new \Pimcore\Model\Asset\Video\Thumbnail\Config();
        $config->setName('pd-sec-video-thumbnail');
        $processor = new \Pimcore\Model\Asset\Video\Thumbnail\Processor();
        $processor->setProcessId('pd-sec-' . bin2hex(random_bytes(6)));
        $processor->setAssetId(1);
        $processor->setConfig($config);
        (new \ReflectionProperty($processor, 'queue'))->setValue($processor, [new \Pimcore\Video\Adapter\Ffmpeg()]);
        $id = 'video-job-' . $processor->getProcessId();
        $this->cleanups[] = static function () use ($id): void {
            \Pimcore\Model\Tool\TmpStore::delete($id);
        };

        $processor->save();
        $item = \Pimcore\Model\Tool\TmpStore::get($id);

        $this->assertInstanceOf(\Pimcore\Model\Tool\TmpStore::class, $item);
        $restored = $item->getData();
        $this->assertInstanceOf(\Pimcore\Model\Asset\Video\Thumbnail\Processor::class, $restored);
        $this->assertSame('pd-sec-video-thumbnail', $restored->getConfig()->getName());
        $this->assertInstanceOf(\Pimcore\Video\Adapter\Ffmpeg::class, (new \ReflectionProperty($restored, 'queue'))->getValue($restored)[0]);
    }

    /**
     * @return array<string, array{\Closure(string): string}>
     */
    public static function caseVariantProvider(): array
    {
        return [
            'upper-case class name' => [static fn (string $name): string => strtoupper($name)],
            'lower-case class name' => [static fn (string $name): string => strtolower($name)],
        ];
    }

    /**
     * @param \Closure(string): string $variant
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('caseVariantProvider')]
    public function testTmpStoreAcceptsCaseVariantOfAllowlistedClass(\Closure $variant): void
    {
        $config = new \Pimcore\Model\Asset\Image\Thumbnail\Config();
        $config->setName('pd-sec-thumbnail');
        $id = $this->storeSerializedPayload($this->withClassNameVariant(serialize($config), $variant));

        $item = \Pimcore\Model\Tool\TmpStore::get($id);

        $this->assertInstanceOf(\Pimcore\Model\Tool\TmpStore::class, $item);
        $this->assertInstanceOf(\Pimcore\Model\Asset\Image\Thumbnail\Config::class, $item->getData());
        $this->assertSame('pd-sec-thumbnail', $item->getData()->getName());
    }

    public function testTmpStoreRejectsReferenceIntoACarbonDumpObject(): void
    {
        $this->configureTmpStoreAllowedClasses([\Carbon\Carbon::class]);
        $id = $this->storeSerializedPayload(self::referenceIntoCarbonPayloadProvider()['reference to the dump time zone'][0]);

        $this->assertNull(\Pimcore\Model\Tool\TmpStore::get($id));
    }

    public function testTmpStoreAcceptsClassAddedThroughConfiguration(): void
    {
        $this->configureTmpStoreAllowedClasses([\Portadesign\PimcoreSecurityPatches\Tests\Support\DeserializationCanary::class]);
        $id = $this->tmpStoreId();
        \Pimcore\Model\Tool\TmpStore::set($id, $this->canary());

        $item = \Pimcore\Model\Tool\TmpStore::get($id);

        $this->assertInstanceOf(\Pimcore\Model\Tool\TmpStore::class, $item);
        $this->assertInstanceOf(\Portadesign\PimcoreSecurityPatches\Tests\Support\DeserializationCanary::class, $item->getData());
    }

    public function testTmpStoreKeepsBuiltInClassesWhenConfigurationAddsOthers(): void
    {
        $this->configureTmpStoreAllowedClasses([\Portadesign\PimcoreSecurityPatches\Tests\Support\DeserializationCanary::class]);
        $id = $this->tmpStoreId();
        \Pimcore\Model\Tool\TmpStore::set($id, new \Pimcore\Model\Asset\Image\Thumbnail\Config());

        $item = \Pimcore\Model\Tool\TmpStore::get($id);

        $this->assertInstanceOf(\Pimcore\Model\Tool\TmpStore::class, $item);
        $this->assertInstanceOf(\Pimcore\Model\Asset\Image\Thumbnail\Config::class, $item->getData());
    }

    public function testTmpStoreRejectsClassNotAddedThroughConfiguration(): void
    {
        $this->configureTmpStoreAllowedClasses([\Portadesign\PimcoreSecurityPatches\Tests\Support\DeserializationCanary::class]);
        $id = $this->tmpStoreId();
        \Pimcore\Model\Tool\TmpStore::set($id, new \stdClass());

        $this->assertNull(\Pimcore\Model\Tool\TmpStore::get($id));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function trailingDataPayloadProvider(): array
    {
        return [
            'object after an empty array' => ['a:0:{}O:8:"stdClass":0:{}'],
            'garbage after an integer' => ['i:1;garbage'],
            'second value after null' => ['N;N;'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('trailingDataPayloadProvider')]
    public function testUnserializeAllowlistedRejectsTrailingDataThatPlainUnserializeIgnores(string $payload): void
    {
        $this->assertNotFalse(@unserialize($payload, ['allowed_classes' => [\stdClass::class]]), 'The row is malformed: plain unserialize() refuses it.');

        $this->assertNull(\Pimcore\Tool\Serialize::unserializeAllowlisted($payload, [\stdClass::class]));
    }

    /**
     * @return array<string, array{int, bool}>
     */
    public static function nestingDepthProvider(): array
    {
        return [
            'at the limit' => [512, true],
            'one level beyond the limit' => [513, false],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('nestingDepthProvider')]
    public function testGetClassNamesCapsNestingDepth(int $levels, bool $readable): void
    {
        $payload = str_repeat('a:1:{i:0;', $levels) . 'i:1;' . str_repeat('}', $levels);
        $this->assertIsArray(unserialize($payload), 'The row is malformed: plain unserialize() refuses it.');

        $this->assertSame($readable ? [] : null, \Pimcore\Tool\Serialize::getClassNames($payload));
        $this->assertSame($readable, \Pimcore\Tool\Serialize::unserializeAllowlisted($payload, []) !== null);
    }

    public function testGetClassNamesListsEveryClassOnceAtAnyDepth(): void
    {
        $payload = serialize(['a' => new \stdClass(), 'b' => [new \ArrayObject(), new \stdClass(), \Portadesign\PimcoreSecurityPatches\Tests\Support\ForeignEnum::Gadget]]);

        $classes = \Pimcore\Tool\Serialize::getClassNames($payload);

        $this->assertSame(['stdClass', 'ArrayObject', \Portadesign\PimcoreSecurityPatches\Tests\Support\ForeignEnum::class], $classes);
    }

    public function testGetClassNamesIgnoresClassNamesInsideStrings(): void
    {
        $this->assertSame([], \Pimcore\Tool\Serialize::getClassNames(serialize(['note' => 'O:4:"Evil":0:{}', 'e' => 'E:8:"Evil:One";'])));
    }

    public function testUnserializeAllowlistedMatchesAllowlistCaseInsensitively(): void
    {
        $payload = $this->serialized(fn (): mixed => ['w' => $this->canary()]);

        $result = \Pimcore\Tool\Serialize::unserializeAllowlisted($payload, [strtoupper(\Portadesign\PimcoreSecurityPatches\Tests\Support\DeserializationCanary::class)]);

        $this->assertInstanceOf(\Portadesign\PimcoreSecurityPatches\Tests\Support\DeserializationCanary::class, $result['w']);
    }

    public function testUnserializeAllowlistedIgnoresLeadingBackslashOfAllowlistEntry(): void
    {
        $payload = $this->serialized(fn (): mixed => ['w' => $this->canary()]);

        $result = \Pimcore\Tool\Serialize::unserializeAllowlisted($payload, ['\\' . \Portadesign\PimcoreSecurityPatches\Tests\Support\DeserializationCanary::class]);

        $this->assertInstanceOf(\Portadesign\PimcoreSecurityPatches\Tests\Support\DeserializationCanary::class, $result['w']);
        $this->assertFalse(\Pimcore\Tool\Serialize::containsDisallowedClass($payload, ['\\' . \Portadesign\PimcoreSecurityPatches\Tests\Support\DeserializationCanary::class]));
    }

    public function testUnserializeAllowlistedKeepsSerializedFalse(): void
    {
        $this->assertFalse(\Pimcore\Tool\Serialize::unserializeAllowlisted('b:0;', []));
    }

    public function testUnserializeAllowlistedReturnsNullWhenUnserializeThrows(): void
    {
        $payload = 'O:11:"ArrayObject":1:{i:0;i:5;}';
        $this->assertFalse(\Pimcore\Tool\Serialize::containsDisallowedClass($payload, [\ArrayObject::class]));

        $this->assertNull(\Pimcore\Tool\Serialize::unserializeAllowlisted($payload, [\ArrayObject::class]));
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('nonScalarDumpPropertyProvider')]
    public function testUnserializeAllowlistedRejectsCarbonDumpPropertyThatIsNotScalar(string $payload): void
    {
        $allowed = [\Carbon\Carbon::class, \DateTime::class];
        $this->assertNotFalse(@unserialize($payload, ['allowed_classes' => $allowed]), 'The row is malformed: plain unserialize() refuses it.');

        $this->assertNull(\Pimcore\Tool\Serialize::unserializeAllowlisted($payload, $allowed));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function oddClassNamePayloadProvider(): array
    {
        return [
            'name with a space' => ['O:3:"a b":0:{}'],
            'name with a quote' => ['O:3:"a"b":0:{}'],
            'name with a null byte' => ["O:3:\"a\0b\":0:{}"],
            'empty name' => ['O:0:"":0:{}'],
            'enum without a case' => ['E:5:"Plain";'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('oddClassNamePayloadProvider')]
    public function testGetClassNamesRejectsClassNameWithOddCharacters(string $payload): void
    {
        $this->assertNull(\Pimcore\Tool\Serialize::getClassNames($payload));
    }

    public function testRejectedPayloadsAreLiveForPlainUnserialize(): void
    {
        foreach (self::rejectedSerializedPayloadProvider() as $label => [$payload]) {
            $this->resetCanary();

            try {
                $decoded = @unserialize($payload, ['allowed_classes' => true]);
                $live = false !== $decoded;
            } catch (\Throwable) {
                $live = false;
            }
            unset($decoded);
            gc_collect_cycles();

            $this->assertTrue($live || $this->canaryExecutions() > 0, 'The row is malformed: plain unserialize() refuses it: ' . $label);
        }
    }

    public function testSubtypesInstantiatesProjectSubclassOfBaseType(): void
    {
        $payload = serialize(['project' => new \Portadesign\PimcoreSecurityPatches\Tests\Support\P2ProjectMockup(1, ['k' => 'v'], [])]);

        $result = \Pimcore\Tool\Serialize::unserializeSubtypes($payload, [\Pimcore\Bundle\EcommerceFrameworkBundle\Model\DefaultMockup::class]);

        $this->assertInstanceOf(\Portadesign\PimcoreSecurityPatches\Tests\Support\P2ProjectMockup::class, $result['project']);
        $this->assertSame(['k' => 'v'], $result['project']->getParams());
    }

    public function testSubtypesRejectsWholePayloadWhenForeignClassSitsBesideProjectSubclass(): void
    {
        $payload = serialize([
            'project' => new \Portadesign\PimcoreSecurityPatches\Tests\Support\P2ProjectMockup(1, [], []),
            'foreign' => $this->canary(),
        ]);
        $this->resetCanary();

        $result = \Pimcore\Tool\Serialize::unserializeSubtypes($payload, [\Pimcore\Bundle\EcommerceFrameworkBundle\Model\DefaultMockup::class]);

        $this->assertNull($result);
        $this->assertSame(0, $this->canaryExecutions(), 'Magic methods of a foreign class ran in unserializeSubtypes().');
    }

    public function testSubtypesAcceptsExtraClassesBesideBaseTypes(): void
    {
        $payload = serialize([new \DateTime('2024-01-01 10:20:30', new \DateTimeZone('Europe/Prague'))]);

        $result = \Pimcore\Tool\Serialize::unserializeSubtypes($payload, [\Pimcore\Bundle\EcommerceFrameworkBundle\Model\DefaultMockup::class], ['\\' . \DateTime::class]);

        $this->assertInstanceOf(\DateTime::class, $result[0]);
        $this->assertSame('2024-01-01T10:20:30+01:00', $result[0]->format('c'));
        $this->assertSame('Europe/Prague', $result[0]->getTimezone()->getName());
    }

    public function testSubtypesRejectsClassThatIsNeitherExtraNorBaseSubtype(): void
    {
        $payload = serialize([new \DateTime('2024-01-01'), new \stdClass()]);

        $this->assertNull(\Pimcore\Tool\Serialize::unserializeSubtypes($payload, [\Pimcore\Bundle\EcommerceFrameworkBundle\Model\DefaultMockup::class], [\DateTime::class]));
    }

    public function testSubtypesRejectsEscapedStringToken(): void
    {
        $canary = \Portadesign\PimcoreSecurityPatches\Tests\Support\DeserializationCanary::serialized(static fn (): object => new \Portadesign\PimcoreSecurityPatches\Tests\Support\DeserializationCanary());
        $payload = 'a:1:{i:0;' . \Portadesign\PimcoreSecurityPatches\Tests\Support\SerializedTokens::escapedString($canary) . '}';

        $this->assertNull(\Pimcore\Tool\Serialize::unserializeSubtypes($payload, [\Pimcore\Bundle\EcommerceFrameworkBundle\Model\DefaultMockup::class]));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function unloadableSubtypeClassNameProvider(): array
    {
        $long = 'PdSecLong' . str_repeat('X', 300);

        return [
            'name starting with a digit' => ['9PdSecOdd\\Class'],
            'name longer than 255 bytes' => [$long],
            'name with a space' => ['PdSecOdd Class'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('unloadableSubtypeClassNameProvider')]
    public function testSubtypesNeverTriggersAutoloadForUnloadableClassNames(string $class): void
    {
        $requested = [];
        $recorder = static function (string $name) use (&$requested): void {
            $requested[] = $name;
        };
        $payload = 'a:1:{i:0;O:' . strlen($class) . ':"' . $class . '":0:{}}';

        spl_autoload_register($recorder, true, true);
        try {
            $result = \Pimcore\Tool\Serialize::unserializeSubtypes($payload, [\Pimcore\Bundle\EcommerceFrameworkBundle\Model\DefaultMockup::class]);
        } finally {
            spl_autoload_unregister($recorder);
        }

        $this->assertSame([], array_values(array_filter($requested, static fn (string $name): bool => str_contains($name, 'PdSec'))));
        $this->assertNull($result);
    }

    public function testSubtypesNeverTriggersAutoloadForPayloadThatDoesNotParse(): void
    {
        $requested = [];
        $recorder = static function (string $name) use (&$requested): void {
            $requested[] = $name;
        };
        $payload = 'a:2:{i:0;O:15:"PdSecLateProbe1":0:{}i:1;';

        spl_autoload_register($recorder, true, true);
        try {
            $result = \Pimcore\Tool\Serialize::unserializeSubtypes($payload, [\Pimcore\Bundle\EcommerceFrameworkBundle\Model\DefaultMockup::class]);
        } finally {
            spl_autoload_unregister($recorder);
        }

        $this->assertSame([], array_values(array_filter($requested, static fn (string $name): bool => str_contains($name, 'PdSecLateProbe'))));
        $this->assertNull($result);
    }

    private function hotspotField(): \Pimcore\Model\DataObject\ClassDefinition\Data\Hotspotimage
    {
        $field = new \Pimcore\Model\DataObject\ClassDefinition\Data\Hotspotimage();
        $field->setName('hs');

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

    private function fixtureFolder(): \Pimcore\Model\Asset\Folder
    {
        $existing = \Pimcore\Model\Asset::getByPath('/' . self::FIXTURE_FOLDER);
        if ($existing instanceof \Pimcore\Model\Asset\Folder) {
            return $existing;
        }

        return $this->createAssetFolder(parentId: 1, filename: self::FIXTURE_FOLDER);
    }

    private function createImageAsset(string $filename = 'pixel.png'): \Pimcore\Model\Asset\Image
    {
        $image = \Pimcore\Model\Asset::getByPath('/' . self::FIXTURE_FOLDER . '/' . $filename)
            ?? \Pimcore\Model\Asset::create($this->fixtureFolder()->getId(), [
                'filename' => $filename,
                'data' => (string) base64_decode('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=='),
            ]);
        self::assertInstanceOf(\Pimcore\Model\Asset\Image::class, $image);

        return $image;
    }

    private function markerItem(): \Pimcore\Model\Element\Data\MarkerHotspotItem
    {
        return new \Pimcore\Model\Element\Data\MarkerHotspotItem(['name' => 'label', 'type' => 'input', 'value' => 'v']);
    }

    private function tmpStoreId(): string
    {
        $id = 'pd-sec-' . bin2hex(random_bytes(6));
        $this->cleanups[] = static function () use ($id): void {
            \Pimcore\Model\Tool\TmpStore::delete($id);
        };

        return $id;
    }

    private function storeSerializedPayload(string $payload): string
    {
        $id = $this->tmpStoreId();
        \Pimcore\Db::get()->insert('tmp_store', [
            'id' => $id,
            'data' => $payload,
            'tag' => null,
            'date' => time(),
            'expiryDate' => time() + 300,
            'serialized' => 1,
        ]);

        return $id;
    }

    /**
     * @param \Closure(string): string $variant
     */
    private function withClassNameVariant(string $serialized, \Closure $variant): string
    {
        return (string) preg_replace_callback(
            '/^O:(\d+):"([^"]+)"/',
            static fn (array $match): string => 'O:' . $match[1] . ':"' . $variant($match[2]) . '"',
            $serialized,
        );
    }

    /**
     * @param list<string> $classes
     */
    private function configureTmpStoreAllowedClasses(array $classes): void
    {
        \Pimcore\Config::setSystemConfiguration(['unserialize_allowed_classes' => $classes], 'tmp_store');
    }

    private function insertSiteRow(string $serializedDomains): int
    {
        $db = \Pimcore\Db::get();
        $db->insert('sites', ['domains' => $serializedDomains]);
        $siteId = (int) $db->lastInsertId();
        $this->cleanups[] = static function () use ($siteId): void {
            \Pimcore\Db::get()->delete('sites', ['id' => $siteId]);
        };

        return $siteId;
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
