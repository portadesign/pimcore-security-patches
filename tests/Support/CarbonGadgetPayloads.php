<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests\Support;

trait CarbonGadgetPayloads
{
    /**
     * @return array<string, array{string}>
     */
    public static function carbonGadgetPayloadProvider(): array
    {
        return self::baseCarbonGadgetPayloadProvider() + self::indirectCarbonGadgetPayloadProvider();
    }

    /**
     * @return array<string, array{string}>
     */
    public static function baseCarbonGadgetPayloadProvider(): array
    {
        $canary = \Portadesign\PimcoreSecurityPatches\Tests\Support\DeserializationCanary::serialized(static fn (): object => new \Portadesign\PimcoreSecurityPatches\Tests\Support\DeserializationCanary());

        $build = static fn (string $class, string $timezoneToken, string $extra = '', string $date = 'garbage'): string => self::carbonPayload($class, $timezoneToken, $extra, $date);
        $tokens = \Portadesign\PimcoreSecurityPatches\Tests\Support\SerializedTokens::class;

        return [
            'carbon' => [$build(\Carbon\Carbon::class, $tokens::string($canary))],
            'carbon immutable' => [$build(\Carbon\CarbonImmutable::class, $tokens::string($canary))],
            'lower-case class name' => [$build('carbon\\carbon', $tokens::string($canary))],
            'upper-case class name' => [$build('CARBON\\CARBONIMMUTABLE', $tokens::string($canary))],
            'canary nested in array' => [$build(\Carbon\Carbon::class, $tokens::string('a:1:{i:0;' . $canary . '}'))],
            'canary hidden in escaped string token' => [$build(\Carbon\Carbon::class, $tokens::escapedString($canary))],
            'canary beside a date time zone in an array' => [$build(\Carbon\Carbon::class, $tokens::string('a:2:{i:0;O:12:"DateTimeZone":2:{s:13:"timezone_type";i:3;s:8:"timezone";s:3:"UTC";}i:1;' . $canary . '}'))],
            'time zone array instead of string' => [$build(\Carbon\Carbon::class, 'a:1:{i:0;s:3:"UTC";}', '', '2020-01-01 00:00:00')],
            'locale path traversal' => [$build(\Carbon\Carbon::class, $tokens::string('UTC'), $tokens::string('dumpLocale') . $tokens::string('../../x'), '2020-01-01 00:00:00')],
            'locale empty' => [$build(\Carbon\Carbon::class, $tokens::string('UTC'), $tokens::string('dumpLocale') . $tokens::string(''), '2020-01-01 00:00:00')],
            'locale nine letter language' => [$build(\Carbon\Carbon::class, $tokens::string('UTC'), $tokens::string('dumpLocale') . $tokens::string('abcdefghi'), '2020-01-01 00:00:00')],
            'time zone with trailing bytes' => [$build(\Carbon\Carbon::class, $tokens::string(serialize(new \DateTimeZone('UTC')) . $canary))],
            'time zone wrapped in array' => [$build(\Carbon\Carbon::class, $tokens::string(serialize([new \DateTimeZone('UTC')])))],
            'time zone with nested canary property' => [$build(\Carbon\Carbon::class, $tokens::string($tokens::withProperty(serialize(new \DateTimeZone('UTC')), 'gadget', $canary)))],
            'time zone lower-case object token' => [$build(\Carbon\Carbon::class, $tokens::string('o:12:"DateTimeZone":2:{s:13:"timezone_type";i:3;s:8:"timezone";s:3:"UTC";}'))],
            'time zone lower-case custom token' => [$build(\Carbon\Carbon::class, $tokens::string('c:12:"DateTimeZone":0:{}'))],
            'time zone name with appended object text' => [$build(\Carbon\Carbon::class, $tokens::string('Europe/Prague O:4:"Evil":0:{}'))],
            'locale array' => [$build(\Carbon\Carbon::class, $tokens::string('UTC'), $tokens::string('dumpLocale') . 'a:1:{i:0;s:1:"x";}', '2020-01-01 00:00:00')],
        ];
    }

    /**
     * @return array<string, array{string}>
     */
    public static function indirectCarbonGadgetPayloadProvider(): array
    {
        return self::wrapRows(self::indirectCarbonPayloads(firstSlot: 1, withObjectRows: false));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function blockIndirectCarbonGadgetPayloadProvider(): array
    {
        return self::wrapRows(self::indirectCarbonPayloads(firstSlot: 6, withObjectRows: true));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function carbonGadgetSampleProvider(): array
    {
        $rows = self::carbonGadgetPayloadProvider();

        return [
            'carbon' => $rows['carbon'],
            'indirect: reference to a sibling member, Carbon' => $rows['indirect: reference to a sibling member, Carbon'],
        ];
    }

    /**
     * @return array<string, array{string}>
     */
    public static function blockCarbonGadgetSampleProvider(): array
    {
        $rows = self::blockCarbonGadgetPayloadProvider();

        return [
            'carbon' => $rows['carbon'],
            'indirect: reference to a sibling member, Carbon' => $rows['indirect: reference to a sibling member, Carbon'],
        ];
    }

    /**
     * @return array<string, array{string}>
     */
    public static function blockCarbonGadgetPayloadProvider(): array
    {
        return self::baseCarbonGadgetPayloadProvider() + self::blockIndirectCarbonGadgetPayloadProvider();
    }

    public static function carbonBlockData(string $payload): string
    {
        return 'a:1:{i:0;a:1:{s:3:"inp";a:3:{s:4:"name";s:3:"inp";s:4:"type";s:5:"input";s:4:"data";' . $payload . '}}}';
    }

    /**
     * @param array<string, string> $payloads
     *
     * @return array<string, array{string}>
     */
    private static function wrapRows(array $payloads): array
    {
        $rows = [];
        foreach ($payloads as $name => $payload) {
            $rows[$name] = [$payload];
        }

        return $rows;
    }

    /**
     * @return array<string, string>
     */
    private static function indirectCarbonPayloads(int $firstSlot, bool $withObjectRows): array
    {
        $canary = \Portadesign\PimcoreSecurityPatches\Tests\Support\DeserializationCanary::serialized(static fn (): object => new \Portadesign\PimcoreSecurityPatches\Tests\Support\DeserializationCanary());
        $tokens = \Portadesign\PimcoreSecurityPatches\Tests\Support\SerializedTokens::class;
        $member = static fn (string $name, string $token): string => $tokens::string($name) . $token;
        $object = static fn (string $class, array $members): string => 'O:' . strlen($class) . ':"' . $class . '":' . count($members) . ':{' . implode('', $members) . '}';
        $pair = static fn (string $timezoneToken): string => 'a:2:{' . $tokens::string('date') . $tokens::string('2020-01-01 00:00:00') . $tokens::string('timezone') . $timezoneToken . '}';
        $head = [$member('date', $tokens::string('garbage')), $member('timezone', $tokens::string('UTC'))];
        $hidden = $tokens::string($canary);
        $reference = static fn (int $slot): string => 'R:' . $slot . ';';
        $sibling = $firstSlot + 3;

        $rows = [];
        foreach (['Carbon' => \Carbon\Carbon::class, 'CarbonImmutable' => \Carbon\CarbonImmutable::class] as $label => $class) {
            $rows['indirect: reference to a sibling member, ' . $label] = $object($class, [...$head, $member('fallback', $pair($hidden)), $member('dumpDateProperties', $reference($sibling))]);
            $rows['indirect: reference to an element of the enclosing array, ' . $label] = 'a:2:{i:0;' . $pair($hidden) . 'i:1;' . $object($class, [...$head, $member('dumpDateProperties', $reference($firstSlot + 1))]) . '}';
            $rows['indirect: member twice, empty array then reference, ' . $label] = $object($class, [...$head, $member('fallback', $pair($hidden)), $member('dumpDateProperties', 'a:0:{}'), $member('dumpDateProperties', $reference($sibling))]);
            $rows['indirect: time zone key twice in the array, ' . $label] = $object($class, [...$head, $member('dumpDateProperties', 'a:3:{' . $tokens::string('date') . $tokens::string('2020-01-01 00:00:00') . $tokens::string('timezone') . $tokens::string('UTC') . $tokens::string('timezone') . $hidden . '}')]);
            $rows['indirect: time zone as reference to a string elsewhere, ' . $label] = $object($class, [...$head, $member('holder', $hidden), $member('dumpDateProperties', $pair($reference($sibling)))]);
            $rows['indirect: locale as reference to an array, ' . $label] = $object($class, [...$head, $member('fallback', $pair($hidden)), $member('dumpDateProperties', $reference($sibling)), $member('dumpLocale', $reference($sibling))]);

            if ($withObjectRows) {
                $marker = \Pimcore\Model\Element\Data\MarkerHotspotItem::class;
                $rows['indirect: dump properties as ArrayAccess object, ' . $label] = $object($class, [...$head, $member('dumpDateProperties', $object($marker, [$member('date', $tokens::string('2020-01-01 00:00:00')), $member('timezone', $hidden)]))]);
            }
        }

        return $rows;
    }

    /**
     * @return array<string, array{string}>
     */
    public static function nonScalarDumpPropertyProvider(): array
    {
        $tokens = \Portadesign\PimcoreSecurityPatches\Tests\Support\SerializedTokens::class;
        $zone = $tokens::string(serialize(new \DateTimeZone('UTC')));
        $build = static fn (string $extraMember): string => 'O:13:"Carbon\\Carbon":3:{'
            . $tokens::string('date') . $tokens::string('garbage')
            . $tokens::string('timezone') . $tokens::string('UTC')
            . $tokens::string('dumpDateProperties') . 'a:3:{' . $tokens::string('date') . $tokens::string('2020-01-01 00:00:00') . $tokens::string('timezone') . $zone . $tokens::string('extra') . $extraMember . '}'
            . '}';

        return [
            'dump property holding an array' => [$build('a:0:{}')],
            'dump property holding an allowlisted object' => [$build('O:8:"DateTime":3:{s:4:"date";s:19:"2020-01-01 00:00:00";s:13:"timezone_type";i:3;s:8:"timezone";s:3:"UTC";}')],
        ];
    }

    /**
     * @return array<string, array{string}>
     */
    public static function foreignObjectWithDumpPropertiesProvider(): array
    {
        $canary = \Portadesign\PimcoreSecurityPatches\Tests\Support\DeserializationCanary::serialized(static fn (): object => new \Portadesign\PimcoreSecurityPatches\Tests\Support\DeserializationCanary());
        $tokens = \Portadesign\PimcoreSecurityPatches\Tests\Support\SerializedTokens::class;
        $dump = 'a:2:{s:4:"date";s:19:"2020-01-01 00:00:00";s:8:"timezone";' . $tokens::string($canary) . '}';
        $utc = new \DateTimeZone('UTC');

        return [
            'date time with canary time zone' => [$tokens::withProperty(serialize(new \DateTime('2020-01-01 00:00:00', $utc)), 'dumpDateProperties', $dump)],
            'date time immutable with canary time zone' => [$tokens::withProperty(serialize(new \DateTimeImmutable('2020-01-01 00:00:00', $utc)), 'dumpDateProperties', $dump)],
            'date time with locale path traversal' => [$tokens::withProperty(serialize(new \DateTime('2020-01-01 00:00:00', $utc)), 'dumpLocale', $tokens::string('../../x'))],
        ];
    }

    /**
     * @return array<string, array{string, class-string<\DateTimeInterface>, string}>
     */
    public static function legitimateDatePayloadProvider(): array
    {
        $tokens = \Portadesign\PimcoreSecurityPatches\Tests\Support\SerializedTokens::class;
        $pragueZone = serialize(new \DateTimeZone('Europe/Prague'));
        $czech = serialize(\Carbon\Carbon::parse('2024-05-06 07:08:09', 'UTC')->locale('cs_CZ'));
        if (!str_contains($czech, 'dumpLocale')) {
            throw new \LogicException('Carbon no longer dumps the locale: ' . $czech);
        }

        return [
            'carbon' => [serialize(\Carbon\Carbon::parse('2024-05-06 07:08:09', 'UTC')), \Carbon\Carbon::class, '2024-05-06 07:08:09'],
            'carbon immutable' => [serialize(\Carbon\CarbonImmutable::parse('2024-05-06 07:08:09', 'UTC')), \Carbon\CarbonImmutable::class, '2024-05-06 07:08:09'],
            'carbon with czech locale' => [$czech, \Carbon\Carbon::class, '2024-05-06 07:08:09'],
            'date time' => [serialize(new \DateTime('2024-05-06 07:08:09', new \DateTimeZone('UTC'))), \DateTime::class, '2024-05-06 07:08:09'],
            'date time immutable' => [serialize(new \DateTimeImmutable('2024-05-06 07:08:09', new \DateTimeZone('UTC'))), \DateTimeImmutable::class, '2024-05-06 07:08:09'],
            'fallback with serialised time zone' => [self::carbonPayload(\Carbon\Carbon::class, $tokens::string($pragueZone)), \Carbon\Carbon::class, '2020-01-01 00:00:00'],
            'locale with variant' => [serialize(\Carbon\Carbon::parse('2024-05-06 07:08:09', 'UTC')->locale('sr_RS@latin')), \Carbon\Carbon::class, '2024-05-06 07:08:09'],
            'fallback with locale' => [self::carbonPayload(\Carbon\Carbon::class, $tokens::string($pragueZone), $tokens::string('dumpLocale') . $tokens::string('cs_CZ')), \Carbon\Carbon::class, '2020-01-01 00:00:00'],
        ];
    }

    /**
     * @return array<string, array{string, class-string<\DateTimeInterface>, string, string}>
     */
    public static function msgpackDatePayloadProvider(): array
    {
        return [
            'carbon in a named zone' => [self::msgpackCarbon(\Carbon\Carbon::class, 3, 'Europe/Prague'), \Carbon\Carbon::class, '2026-12-07T10:00:00+01:00', 'Europe/Prague'],
            'carbon immutable in a named zone' => [self::msgpackCarbon(\Carbon\CarbonImmutable::class, 3, 'Europe/Prague'), \Carbon\CarbonImmutable::class, '2026-12-07T10:00:00+01:00', 'Europe/Prague'],
            'carbon in UTC' => [self::msgpackCarbon(\Carbon\Carbon::class, 3, 'UTC'), \Carbon\Carbon::class, '2026-12-07T10:00:00+00:00', 'UTC'],
            'carbon with an offset zone' => [self::msgpackCarbon(\Carbon\Carbon::class, 1, '+05:30'), \Carbon\Carbon::class, '2026-12-07T10:00:00+05:30', '+05:30'],
            'carbon with an abbreviation zone' => [self::msgpackCarbon(\Carbon\Carbon::class, 2, 'EST'), \Carbon\Carbon::class, '2026-12-07T10:00:00-05:00', 'EST'],
            'carbon with a locale' => [self::msgpackCarbon(\Carbon\Carbon::class, 3, 'Europe/Prague', 'cs_CZ'), \Carbon\Carbon::class, '2026-12-07T10:00:00+01:00', 'Europe/Prague'],
            'carbon with the i18n locale' => [self::msgpackCarbon(\Carbon\Carbon::class, 3, 'Europe/Prague', 'i18n'), \Carbon\Carbon::class, '2026-12-07T10:00:00+01:00', 'Europe/Prague'],
            'carbon with an offset zone with seconds' => [self::msgpackCarbon(\Carbon\Carbon::class, 1, '+01:00:30'), \Carbon\Carbon::class, '2026-12-07T10:00:00+01:00', '+01:00:30'],
        ];
    }

    /**
     * @return array<string, array{string, int|string}>
     */
    public static function sharedObjectDatePayloadProvider(): array
    {
        $prague = \Carbon\Carbon::create(2026, 12, 7, 10, 0, 0, 'Europe/Prague');
        $localized = \Carbon\Carbon::create(2026, 12, 7, 10, 0, 0, 'Europe/Prague')->locale('cs_CZ');
        $shared = new \stdClass();
        $msgpack = self::msgpackCarbon(\Carbon\Carbon::class, 3, 'Europe/Prague');
        $msgpackLocalized = self::msgpackCarbon(\Carbon\Carbon::class, 3, 'Europe/Prague', 'cs_CZ');

        return [
            'same carbon twice' => [serialize([$prague, $prague]), 0],
            'localized carbon beside a shared object' => [serialize(['d' => $localized, 'x' => [$shared, $shared]]), 'd'],
            'localized carbon twice' => [serialize([$localized, $localized]), 0],
            'carbon twice beside a date time' => [serialize([$prague, $prague, new \DateTime('2026-01-01')]), 0],
            'msgpack carbon twice' => ['a:2:{i:0;' . $msgpack . 'i:1;r:2;}', 0],
            'msgpack carbon beside a shared object' => ['a:2:{s:1:"d";' . $msgpackLocalized . 's:1:"x";a:2:{i:0;O:8:"stdClass":0:{}i:1;r:11;}}', 'd'],
        ];
    }

    /**
     * @return array<string, array{string}>
     */
    public static function referenceIntoCarbonPayloadProvider(): array
    {
        $tokens = \Portadesign\PimcoreSecurityPatches\Tests\Support\SerializedTokens::class;
        $carbon = self::msgpackCarbon(\Carbon\Carbon::class, 3, 'Europe/Prague', 'cs_CZ');
        $outer = 'i:0;' . $tokens::string('a');

        return [
            'reference to the dump time zone' => ['a:2:{i:0;' . $carbon . 'i:1;R:8;}'],
            'reference to the last value inside' => ['a:2:{i:0;' . $carbon . 'i:1;R:9;}'],
            'reference to the first value inside' => ['a:2:{i:0;' . $carbon . 'i:1;R:3;}'],
            'reference before the carbon, then to its first value' => ['a:4:{' . $outer . 'i:1;R:2;i:2;' . $carbon . 'i:3;R:4;}'],
            'reference inside the carbon to a value outside' => ['a:2:{' . $outer . 'i:1;' . self::msgpackCarbon(\Carbon\Carbon::class, 3, 'Europe/Prague', 'cs_CZ', $tokens::string('x') . 'R:2;') . '}'],
        ];
    }

    /**
     * @return array<string, array{string}>
     */
    public static function referenceOutsideCarbonPayloadProvider(): array
    {
        $tokens = \Portadesign\PimcoreSecurityPatches\Tests\Support\SerializedTokens::class;
        $carbon = self::msgpackCarbon(\Carbon\Carbon::class, 3, 'Europe/Prague', 'cs_CZ');
        $outer = 'i:0;' . $tokens::string('a');

        return [
            'reference to a value before the carbon' => ['a:3:{' . $outer . 'i:1;' . $carbon . 'i:2;R:2;}'],
        ];
    }

    /**
     * @return array<string, array{string}>
     */
    public static function unwrittenDumpTimezonePayloadProvider(): array
    {
        $tokens = \Portadesign\PimcoreSecurityPatches\Tests\Support\SerializedTokens::class;
        $rows = [];
        foreach (['Carbon' => \Carbon\Carbon::class, 'CarbonImmutable' => \Carbon\CarbonImmutable::class] as $label => $class) {
            $rows['dump time zone as a plain name, ' . $label] = [self::carbonPayload($class, $tokens::string('Europe/Prague'), '', '2020-01-01 00:00:00')];
            $rows['dump time zone as null, ' . $label] = [self::carbonPayload($class, 'N;', '', '2020-01-01 00:00:00')];
        }

        return $rows;
    }

    private static function msgpackCarbon(string $class, int $zoneType, string $zoneName, ?string $locale = null, string $extraMember = ''): string
    {
        $tokens = \Portadesign\PimcoreSecurityPatches\Tests\Support\SerializedTokens::class;
        $zone = 'O:21:"' . \Carbon\CarbonTimeZone::class . '":2:{' . $tokens::string('timezone_type') . 'i:' . $zoneType . ';' . $tokens::string('timezone') . $tokens::string($zoneName) . '}';
        $date = '2026-12-07 10:00:00.000000';
        $members = $tokens::string('date') . $tokens::string($date)
            . $tokens::string('timezone_type') . 'i:' . $zoneType . ';'
            . $tokens::string('timezone') . $tokens::string($zoneName)
            . $tokens::string('dumpDateProperties') . 'a:2:{' . $tokens::string('date') . $tokens::string($date) . $tokens::string('timezone') . $tokens::string($zone) . '}'
            . (null === $locale ? '' : $tokens::string('dumpLocale') . $tokens::string($locale))
            . $extraMember;

        return 'O:' . strlen($class) . ':"' . $class . '":' . (4 + (null === $locale ? 0 : 1) + ('' === $extraMember ? 0 : 1)) . ':{' . $members . '}';
    }

    private static function carbonPayload(string $class, string $timezoneToken, string $extraProperty = '', string $outerDate = 'garbage'): string
    {
        $properties = 3 + ('' === $extraProperty ? 0 : 1);

        return 'O:' . strlen($class) . ':"' . $class . '":' . $properties . ':{'
            . 's:4:"date";' . \Portadesign\PimcoreSecurityPatches\Tests\Support\SerializedTokens::string($outerDate)
            . 's:8:"timezone";s:3:"UTC";'
            . 's:18:"dumpDateProperties";a:2:{s:4:"date";s:19:"2020-01-01 00:00:00";s:8:"timezone";' . $timezoneToken . '}'
            . $extraProperty
            . '}';
    }
}
