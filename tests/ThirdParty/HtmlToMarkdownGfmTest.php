<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests\ThirdParty;

#[\PHPUnit\Framework\Attributes\Group('GHSA-26v6-c5gq-m3jr')]
final class HtmlToMarkdownGfmTest extends \PHPUnit\Framework\TestCase
{
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\HtmlToMarkdownRendering;

    private const IMG = '&lt;img src=x onerror=alert(1)&gt;';

    /**
     * @return array<string, array{string, array<string, mixed>}>
     */
    public static function tableProvider(): array
    {
        $code = '<code>' . self::IMG . '|</code>';
        $delimiter = 'a<br>:-<br>' . $code;

        return [
            'delimiter in a list item' => ['<ul><li>' . $delimiter . '</li></ul>', []],
            'delimiter in a paragraph' => ['<p>' . $delimiter . '</p>', []],
            'delimiter after a paragraph in a div' => ['<div><p>x</p>' . $delimiter . '</div>', []],
            'delimiter in a second level heading' => ['<h2>a<br>:-:<br>' . $code . '</h2>', []],
            'delimiter split by stripped elements' => ['<ul><li>a<br><u> <u>:-</u></u><br>' . $code . '</li></ul>', ['strip_tags' => true]],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('tableProvider')]
    public function testCodeDoesNotBecomeATableCell(string $html, array $options): void
    {
        self::assertRendersInert(html: $html, options: $options, gfm: true);
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function textOnlyTagProvider(): array
    {
        $svg = '<svg onload=alert(1)></svg>';

        return [
            'style with an image' => ['<style id="b"><img src=x onerror=alert(1)></style>', 'style'],
            'title with an svg' => ['<title>' . $svg . '</title>', 'title'],
            'textarea with an svg' => ['<textarea>' . $svg . '</textarea>', 'textarea'],
            'xmp with an svg' => ['<xmp>' . $svg . '</xmp>', 'xmp'],
            'style with a link' => ['<style>[x](javascript:alert(1))</style> b', 'style'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('textOnlyTagProvider')]
    public function testTextOnlyTagInAParagraphIsRemovedWithItsContents(string $tag, string $name): void
    {
        $markdown = self::convert(html: '<p>a ' . $tag . '</p>');

        self::assertMarkdownRendersInert(markdown: $markdown, gfm: true);
        self::assertStringNotContainsString('<' . $name, $markdown);
        self::assertStringNotContainsString('alert', $markdown);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function parsableStyleProvider(): array
    {
        return [
            'backslash escaping the closing tag' => ['<p>a <style>\</style> c</p>'],
            'delimiter row' => ["<p>a <style id=\"b\">\n-|-\n</style></p>"],
            'backticks inside a link' => ['<a href="u"><code>&lt;b&gt;</code><style>``</style></a>'],
            'end of a definition' => ['<p>a <style>\[b\]]: c</style></p>'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('parsableStyleProvider')]
    public function testStyleWhichMarkdownCouldParseIsRemoved(string $html): void
    {
        self::assertStringNotContainsString('<style', self::convert(html: $html));
    }

    public function testReferenceDefinitionInAStyleDoesNotResolve(): void
    {
        self::assertRendersInert(html: "<p>a <style>\n\n[x]: javascript:alert(1)\n\n</style></p><p>b <style>[x]</style></p>", options: [], gfm: true);
    }

    public function testRuleTextAtTheStartDoesNotOpenFrontMatter(): void
    {
        $markdown = self::convert(html: "<div>---</div><pre><code>a\n---\n" . self::IMG . '</code></pre>', options: ['strip_tags' => true]);

        self::assertStringStartsWith('***', $markdown);
    }
}
