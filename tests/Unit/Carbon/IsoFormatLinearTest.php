<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests\Unit\Carbon;

final class IsoFormatLinearTest extends CarbonTreeTestCase
{
    private const PATCH = 'nesbot-carbon-CVE-2026-141398-iso-format-linear.patch';

    private const DATES = ['2020-01-01 12:34:56', '2026-02-03 04:05:06.789'];

    private const LOCALES = ['en', 'cs', 'de', 'fr', 'th', 'lo', 'dz', 'ps', 'ja', 'ru', 'pl', 'uk', 'el', 'lt'];

    /**
     * @return array<string, array{0: string, 1: string, 2: int, 3: string, 4: string, 5?: string}>
     */
    public static function growthRows(): array
    {
        return [
            'isoFormat x' => ['isoFormat', 'x', 2000, '', ''],
            'isoFormat LLLL' => ['isoFormat', 'LLLL ', 250, '', ''],
            'isoFormat bracket' => ['isoFormat', 'a', 4000, '[', ']'],
            'translatedFormat multibyte' => ['translatedFormat', 'é', 4000, '', ''],
            'translatedFormat Y' => ['translatedFormat', 'Y ', 1000, '', ''],
            'isoFormat ru MMMM' => ['isoFormat', 'MMMM ', 1250, '', '', 'ru'],
            'isoFormat pl MMM' => ['isoFormat', 'MMM ', 2500, '', '', 'pl'],
            'isoFormat uk dddd' => ['isoFormat', 'dddd ', 1000, '', '', 'uk'],
            'isoFormat ru MMMM dddd' => ['isoFormat', 'MMMM dddd ', 2000, '', '', 'ru'],
            'isoFormat be MMMM dddd' => ['isoFormat', 'MMMM dddd ', 2000, '', '', 'be'],
            'isoFormat ka MMMM dddd' => ['isoFormat', 'MMMM dddd ', 2000, '', '', 'ka'],
            'translatedFormat ru F l' => ['translatedFormat', 'F l ', 2000, '', '', 'ru'],
            'translatedFormat ru F' => ['translatedFormat', 'F ', 1200, '', '', 'ru'],
            'translatedFormat uk l' => ['translatedFormat', 'l ', 2000, '', '', 'uk'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('growthRows')]
    public function testGrowthIsLinear(string $kind, string $unit, int $n, string $prefix, string $suffix, string $locale = 'en'): void
    {
        $row = self::row(kind: $kind, unit: $unit, n: $n, prefix: $prefix, suffix: $suffix, locale: $locale);

        $pristine = self::growthRatio(tree: self::pristineTree(), row: $row);
        $patched = self::growthRatio(tree: self::patchedTree(self::PATCH), row: $row);

        self::assertGreaterThan(self::RATIO_LIMIT, $pristine, 'pristine ratio must exceed the limit, else the metric proves nothing');
        self::assertLessThan(self::RATIO_LIMIT, $patched, 'patched ratio ' . round(num: $patched, precision: 2) . ' (pristine ' . round(num: $pristine, precision: 2) . ')');
    }

    public function testOutputMatchesPristine(): void
    {
        $corpus = self::isoCorpus() + self::translatedCorpus() + self::escapedMultibyteCorpus();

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

    public function testInvalidUtf8DeviationIsDocumented(): void
    {
        $cases = [
            'iso-ff' => ['isoFormat', 'en', "\xff YYYY", '? 2020', "\xff 2020", "\xff 2020"],
            'iso-truncated' => ['isoFormat', 'en', "\xc4", '?', "\xc4", "\xc4"],
            'translated-ff' => ['translatedFormat', 'en', "\xff Y", '? 2020', "\xff 2020", "\xff 2020"],
            'translated-truncated' => ['translatedFormat', 'en', "\xc4", '?', "\xc4", "\xc4"],
            'ru-stray-continuation' => ['translatedFormat', 'ru', "j\\\xD0\xB2\x80 F", '15в? август', "15в\x80 август", "15в\x80 август"],
            'ru-e0-80' => ['translatedFormat', 'ru', "j\\\xE0\x80 F", '15?? август', "15\xE0\x80 август", "15\xE0\x80 август"],
            'ru-c0-80' => ['translatedFormat', 'ru', "j\\\xC0\x80 F", '15?? август', "15\xC0\x80 август", "15\xC0\x80 август"],
            'ru-f8-80' => ['translatedFormat', 'ru', "j\\\xF8\x80\x80\x80\x80 F", '15????? август', "15\xF8\x80\x80\x80\x80 август", "15\xF8\x80\x80\x80\x80 август"],
            'ru-three-continuations' => ['translatedFormat', 'ru', "j\\\xD0\xB2\x80\x80\x80 F", '15в??? август', "15в\x80\x80\x80 август", "15в\x80\x80\x80 август"],
            'ru-lone-lead' => ['translatedFormat', 'ru', "j\\\xD0 F", '15? августа', "15\xD0 август", "15\xD0 августа"],
            'ru-e2-82' => ['translatedFormat', 'ru', "j\\\xE2\x82 F", '15? августа', "15\xE2\x82 август", "15\xE2\x82 августа"],
            'ru-surrogate' => ['translatedFormat', 'ru', "j\\\xED\xA0\x80 F", '15??? август', "15\xED\xA0\x80 августа", "15\xED\xA0\x80 август"],
            'ru-above-max' => ['translatedFormat', 'ru', "j\\\xF4\x90\x80\x80 F", '15???? август', "15\xF4\x90\x80\x80 августа", "15\xF4\x90\x80\x80 август"],
            'uk-trailing-ff' => ['translatedFormat', 'uk', "[в] l \xff", 'в суботу ?', "в субота \xff", "в субота \xff"],
            'uk-leading-ff' => ['translatedFormat', 'uk', "\xff l", '? субота', "\xff субота", "\xff субота"],
            'uk-ff-weekday' => ['translatedFormat', 'uk', "\xff [в] l", '? в суботу', "\xff в субота", "\xff в субота"],
        ];
        $corpus = [];
        $pristineExpected = [];
        $patchedExpected = [];
        foreach ($cases as $id => [$kind, $locale, $format, $pristineOutput, $pristineOutputBeforePhp83, $patchedOutput]) {
            $corpus[$id] = ['kind' => $kind, 'date' => '2020-08-15 12:34:56', 'locale' => $locale, 'args' => [$format]];
            $pristineExpected[$id] = ['ok' => PHP_VERSION_ID < 80300 ? $pristineOutputBeforePhp83 : $pristineOutput];
            $patchedExpected[$id] = ['ok' => $patchedOutput];
        }

        $pristine = self::runChild(tree: self::pristineTree(), mode: 'corpus', payload: $corpus);
        $patched = self::runChild(tree: self::patchedTree(self::PATCH), mode: 'corpus', payload: $corpus);

        self::assertSame($pristineExpected, $pristine);
        self::assertSame($patchedExpected, $patched);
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
}
