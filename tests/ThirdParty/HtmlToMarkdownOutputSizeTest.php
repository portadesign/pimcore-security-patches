<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests\ThirdParty;

final class HtmlToMarkdownOutputSizeTest extends \PHPUnit\Framework\TestCase
{
    protected function setUp(): void
    {
        if (!class_exists(\League\HTMLToMarkdown\HtmlConverter::class)) {
            self::markTestSkipped('league/html-to-markdown is not installed.');
        }
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function headingProvider(): array
    {
        return [
            'directly nested' => ['<h1>', '</h1>'],
            'through a div' => ['<h1><div>', '</div></h1>'],
            'through a list item' => ['<h2><ul><li>', '</li></ul></h2>'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\Group('GHSA-92qr-wh4p-255f')]
    #[\PHPUnit\Framework\Attributes\DataProvider('headingProvider')]
    public function testNestedHeadingsDoNotDoubleTheOutputPerLevel(string $open, string $close): void
    {
        $markdown = self::convert(html: str_repeat($open, 16) . 'x' . str_repeat($close, 16));

        self::assertLessThan(5000, \strlen($markdown));
    }

    #[\PHPUnit\Framework\Attributes\Group('GHSA-92qr-wh4p-255f')]
    public function testUnderlineIsCappedAtEightyCharacters(): void
    {
        self::assertSame(str_repeat('é', 80) . "\n" . str_repeat('=', 80), self::convert(html: '<h1>' . str_repeat('é', 80) . '</h1>'));
        self::assertSame(str_repeat('é', 81) . "\n" . str_repeat('=', 80), self::convert(html: '<h1>' . str_repeat('é', 81) . '</h1>'));
    }

    /**
     * @return array<string, array{string, string, int}>
     */
    public static function nestingProvider(): array
    {
        return [
            'blockquotes' => ['<blockquote>', '</blockquote>', 200],
            'bullet items' => ['<ul><li>a', '</li></ul>', 100],
            'ordered items' => ['<ol><li>a', '</li></ol>', 100],
            'both' => ['<blockquote>a<ul><li>a', '</li></ul></blockquote>', 60],
        ];
    }

    #[\PHPUnit\Framework\Attributes\Group('GHSA-w6j5-gmf8-8crp')]
    #[\PHPUnit\Framework\Attributes\DataProvider('nestingProvider')]
    public function testPrefixOfEachLineIsBoundedInDeepNesting(string $open, string $close, int $levels): void
    {
        $lines = 1000;
        $markdown = self::convert(html: str_repeat($open, $levels) . '<pre>a' . str_repeat("\n", $lines) . 'b</pre>' . str_repeat($close, $levels));

        self::assertLessThan(170 * $lines, \strlen($markdown));
        self::assertStringContainsString('b', $markdown);
    }

    #[\PHPUnit\Framework\Attributes\Group('GHSA-w6j5-gmf8-8crp')]
    public function testContentsPastTheNestingLimitAreKept(): void
    {
        $markdown = self::convert(html: str_repeat('<blockquote>', 33) . 'deep' . str_repeat('</blockquote>', 33));

        self::assertSame(str_repeat('> ', 32) . 'deep', $markdown);
    }

    #[\PHPUnit\Framework\Attributes\Group('GHSA-w6j5-gmf8-8crp')]
    public function testControlRealisticNestingIsUnchanged(): void
    {
        self::assertSame("> a\n> \n> > b", self::convert(html: '<blockquote><p>a</p><blockquote>b</blockquote></blockquote>'));
    }

    #[\PHPUnit\Framework\Attributes\Group('GHSA-f66c-wrc3-j96w')]
    public function testNestedCodeDoesNotMultiplyTheOutput(): void
    {
        $html = str_repeat('a<code>', 240) . 'b' . str_repeat('</code>', 240);

        self::assertLessThanOrEqual(\strlen($html), \strlen(self::convert(html: $html)));
    }

    private static function convert(string $html): string
    {
        return (new \League\HTMLToMarkdown\HtmlConverter())->convert($html);
    }
}
