<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests\Unit\Carbon;

final class IntervalFromStringLinearTest extends CarbonTreeTestCase
{
    private const PATCH = 'nesbot-carbon-CVE-2026-140253-interval-from-string-linear.patch';

    /**
     * @return array<string, array{0: string, 1: string, 2: int}>
     */
    public static function growthRows(): array
    {
        return [
            'fromString' => ['fromString', '1s ', 5000],
            'parseFromLocale' => ['parseFromLocale', '1s ', 5000],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('growthRows')]
    public function testGrowthIsLinear(string $kind, string $unit, int $n): void
    {
        $row = self::row(kind: $kind, unit: $unit, n: $n);

        $pristine = self::growthRatio(tree: self::pristineTree(), row: $row);
        $patched = self::growthRatio(tree: self::patchedTree(self::PATCH), row: $row);

        self::assertGreaterThan(self::RATIO_LIMIT, $pristine, 'pristine ratio must exceed the limit, else the metric proves nothing');
        self::assertLessThan(self::RATIO_LIMIT, $patched, 'patched ratio ' . round(num: $patched, precision: 2) . ' (pristine ' . round(num: $pristine, precision: 2) . ')');
    }

    public function testOutputMatchesPristine(): void
    {
        $corpus = self::corpus();

        $pristine = self::runChild(tree: self::pristineTree(), mode: 'corpus', payload: $corpus);
        $patched = self::runChild(tree: self::patchedTree(self::PATCH), mode: 'corpus', payload: $corpus);

        self::assertSame($pristine, $patched);
        self::assertSame(['ok' => [0, 0, 0, 1, 30, 0, 0.0, 0, 'PT1H30M']], $patched['valid-1h 30m']);
        self::assertSame(['error' => [\Carbon\Exceptions\InvalidIntervalException::class, 'Invalid part 1x in definition ' . str_repeat('1s ', 10) . '1x']], $patched['invalid-after-valid']);
        self::assertSame(['error' => [\Carbon\Exceptions\InvalidIntervalException::class, 'Invalid part 1 foo in definition 1 foo']], $patched['locale-en-invalid']);
        self::assertSame(['ok' => [0, 0, 17, 0, 0, 0, 0.0, 0, 'P17D']], $patched['valid-2 weeks 3 days']);
    }

    /**
     * @return array<string, array<string, mixed>>
     */
    private static function corpus(): array
    {
        $definitions = [
            'valid-1h 30m' => '1h 30m',
            'valid-1H 30M' => '1H 30M',
            'valid-2 weeks 3 days' => '2 weeks 3 days',
            'valid-fractions' => '1.5d 2.5h 0.5w',
            'valid-empty' => '',
            'valid-blank' => '  ',
            'valid-zero' => '0',
            'valid-negative' => '-1h',
            'valid-micro' => "1 \u{b5}s",
            'invalid-unit' => '1x',
            'invalid-after-valid' => str_repeat('1s ', 10) . '1x',
            'invalid-first' => '1x 1s',
            'invalid-exponent' => '1e3s',
            'invalid-no-unit' => '10',
            'invalid-mojibake' => "1 \u{c2}\u{b5}S",
            'trap-nul' => "\0",
            'trap-truncated' => "\xc4",
        ];

        $corpus = [];
        foreach ($definitions as $label => $definition) {
            $corpus[$label] = ['kind' => 'fromString', 'args' => [$definition]];
        }
        $corpus['null'] = ['kind' => 'fromString', 'args' => [null]];
        $corpus['locale-cs'] = ['kind' => 'parseFromLocale', 'args' => ['1 hodina 30 minut', 'cs']];
        $corpus['locale-de'] = ['kind' => 'parseFromLocale', 'args' => ['2 Wochen 3 Tage', 'de']];
        $corpus['locale-en-invalid'] = ['kind' => 'parseFromLocale', 'args' => ['1 foo', 'en']];
        $corpus['locale-en-many'] = ['kind' => 'parseFromLocale', 'args' => [str_repeat('1s ', 10), 'en']];

        return $corpus;
    }
}
