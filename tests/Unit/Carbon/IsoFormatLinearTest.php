<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests\Unit\Carbon;

final class IsoFormatLinearTest extends CarbonTreeTestCase
{
    private const PATCH = 'nesbot-carbon-CVE-2026-141398-name-regexp-cache.patch';

    private const DATES = ['2020-01-01 12:34:56', '2026-02-03 04:05:06.789'];

    private const LOCALES = ['en', 'cs', 'de', 'fr', 'th', 'lo', 'dz', 'ps', 'ja', 'ru', 'pl', 'uk', 'el', 'lt'];

    /**
     * @return array<string, array{0: string, 1: string, 2: int, 3: string, 4: string, 5: string}>
     */
    public static function growthRows(): array
    {
        return [
            'isoFormat ru MMMM' => ['isoFormat', 'MMMM ', 5000, '', '', 'ru'],
            'isoFormat uk dddd' => ['isoFormat', 'dddd ', 1000, '', '', 'uk'],
            'isoFormat ru MMMM dddd' => ['isoFormat', 'MMMM dddd ', 4000, '', '', 'ru'],
            'isoFormat be MMMM dddd' => ['isoFormat', 'MMMM dddd ', 4000, '', '', 'be'],
            'isoFormat ka MMMM dddd' => ['isoFormat', 'MMMM dddd ', 4000, '', '', 'ka'],
            'translatedFormat ru F l' => ['translatedFormat', 'F l ', 4000, '', '', 'ru'],
            'translatedFormat ru F' => ['translatedFormat', 'F ', 5000, '', '', 'ru'],
            'translatedFormat uk l' => ['translatedFormat', 'l ', 2000, '', '', 'uk'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('growthRows')]
    public function testGrowthIsLinear(string $kind, string $unit, int $n, string $prefix, string $suffix, string $locale): void
    {
        $row = self::row(kind: $kind, unit: $unit, n: $n, prefix: $prefix, suffix: $suffix, locale: $locale);

        $pristine = self::growthRatio(tree: self::pristineTree(), row: $row);
        $patched = self::growthRatio(tree: self::patchedTree(self::PATCH), row: $row);

        self::assertGreaterThan(self::RATIO_LIMIT, $pristine, 'pristine ratio must exceed the limit, else the metric proves nothing');
        self::assertLessThan(self::RATIO_LIMIT, $patched, 'patched ratio ' . round(num: $patched, precision: 2) . ' (pristine ' . round(num: $pristine, precision: 2) . ')');
    }

    public function testOutputMatchesPristine(): void
    {
        $corpus = self::isoCorpus() + self::translatedCorpus() + self::escapedMultibyteCorpus() + self::invalidUtf8Corpus();

        $pristine = self::runChild(tree: self::pristineTree(), mode: 'corpus', payload: $corpus);
        $patched = self::runChild(tree: self::patchedTree(self::PATCH), mode: 'corpus', payload: $corpus);

        self::assertSame($pristine, $patched);
        self::assertSame(['ok' => '1st January 2020'], $patched['isoFormat|2020-01-01 12:34:56|en|' . bin2hex('Do MMMM YYYY')]);
        self::assertSame(['ok' => 'Wednesday, January 1, 2020 12:34 PM'], $patched['isoFormat|2020-01-01 12:34:56|en|' . bin2hex('LLLL')]);
        self::assertSame(['ok' => '1 января 2020'], $patched['isoFormat|2020-01-01 12:34:56|ru|month-' . bin2hex('D MMMM YYYY')]);
        self::assertSame(['ok' => 'январь'], $patched['isoFormat|2020-01-01 12:34:56|ru|month-' . bin2hex('MMMM')]);
        self::assertSame(['ok' => '15в августа'], $patched['translatedFormat|2020-08-15 12:34:56|ru|' . bin2hex('j\\в F')]);
        self::assertSame(['ok' => '15 kolovoza'], $patched['translatedFormat|2020-08-15 12:34:56|hr|' . bin2hex('j F')]);
        self::assertSame(['ok' => 'Wednesday 1. January 2020 12:34'], $patched['translatedFormat|2020-01-01 12:34:56|en|' . bin2hex('l j. F Y H:i')]);
    }

    public function testNamesWithoutFormatStayStandalone(): void
    {
        $names = ['monthName', 'shortMonthName', 'dayName', 'shortDayName', 'minDayName'];
        $corpus = self::dateCorpus(
            kind: 'get',
            dates: ['2020-01-01 12:34:56'],
            locales: ['ru', 'uk', 'be', 'ka', 'pl', 'hr', 'el', 'lt', 'ca', 'hy', 'en'],
            calls: array_map(static fn (string $name): array => [$name, [$name]], $names),
        );

        $pristine = self::runChild(tree: self::pristineTree(), mode: 'corpus', payload: $corpus);
        $patched = self::runChild(tree: self::patchedTree(self::PATCH), mode: 'corpus', payload: $corpus);

        self::assertSame($pristine, $patched);
        self::assertSame(['ok' => 'январь'], $patched['get|2020-01-01 12:34:56|ru|monthName']);
        self::assertSame(['ok' => 'среда'], $patched['get|2020-01-01 12:34:56|ru|dayName']);
    }

    /**
     * @return array<string, array<string, mixed>>
     */
    private static function isoCorpus(): array
    {
        $formats = [
            'LLLL', 'LLL', 'LL', 'L', 'llll', 'lll', 'll', 'l', 'LT', 'LTS', 'LTSLT', 'LLLLL',
            'Do MMMM YYYY', 'dddd, MMMM Do YYYY, h:mm:ss a', 'Q Qo w wo W Wo gggg GGGG E e', 'x X', 'zz ZZ Z',
            'SSSSSSSSS', 'OY OM OD',
            '[Today is] dddd', '[[x]]', '\[YYYY\]', 'YYYY\\', '[YYYY', ']YYYY',
            'č ß 😀', '\č', "\0", '', '0',
        ];
        $calls = array_map(static fn (string $format): array => [bin2hex($format), [$format]], $formats);
        foreach (['D MMMM YYYY', 'MMMM', 'Do MMMM', '[в] dddd', '[минулої] dddd', 'dddd'] as $format) {
            $calls[] = ['month-' . bin2hex($format), [$format]];
        }
        $calls[] = ['orig-empty', ['LLLL', '']];
        $calls[] = ['orig-zero', ['LLLL', '0']];
        $calls[] = ['orig-empty-tokens', ['Do MMMM YYYY', '']];
        $calls[] = ['orig-zero-tokens', ['Do MMMM YYYY', '0']];
        $calls[] = ['empty-orig-empty', ['', '']];
        $calls[] = ['zero-orig-zero', ['0', '0']];

        return self::dateCorpus(kind: 'isoFormat', dates: self::DATES, locales: self::LOCALES, calls: $calls);
    }

    /**
     * @return array<string, array<string, mixed>>
     */
    private static function translatedCorpus(): array
    {
        $formats = [
            'l j. F Y H:i', 'j F Y', 'F', 'D, d M Y', 'jS F Y', 'N w z t L o y', 'A a g G h H i s u v', 'e T P O U',
            '\l\e \j', '\é', 'q', '', '0', "\0",
        ];
        $calls = array_map(static fn (string $format): array => [bin2hex($format), [$format]], $formats);

        return self::dateCorpus(kind: 'translatedFormat', dates: self::DATES, locales: self::LOCALES, calls: $calls);
    }

    /**
     * @return array<string, array<string, mixed>>
     */
    private static function escapedMultibyteCorpus(): array
    {
        $formats = ['j\\в F', 'j\\č F', 'j\\é F', 'j\\я\\в F', '\\в\\в F', 'F \\в', 'F\\ é', 'F \\', '\\', 'j\\в M'];
        $calls = array_map(static fn (string $format): array => [bin2hex($format), [$format]], $formats);
        $calls[] = [bin2hex('j F'), ['j F']];

        return self::dateCorpus(
            kind: 'translatedFormat',
            dates: ['2020-08-15 12:34:56', '2020-01-01 12:34:56'],
            locales: ['ru', 'hr', 'be', 'ka', 'uk', 'pl', 'en'],
            calls: $calls,
        );
    }

    /**
     * @return array<string, array<string, mixed>>
     */
    private static function invalidUtf8Corpus(): array
    {
        $formats = [
            'ru' => ["j\\\xD0\xB2\x80 F", "j\\\xD0 F", "j\\\xED\xA0\x80 F", "\xff F", "F \xff"],
            'uk' => ["[в] l \xff", "\xff l", "\xff [в] l"],
        ];
        $corpus = [];
        foreach ($formats as $locale => $localeFormats) {
            foreach ($localeFormats as $format) {
                $corpus['invalid-utf8|' . $locale . '|' . bin2hex($format)] = [
                    'kind' => 'translatedFormat',
                    'date' => '2020-08-15 12:34:56',
                    'locale' => $locale,
                    'args' => [$format],
                ];
            }
        }

        return $corpus;
    }
}
