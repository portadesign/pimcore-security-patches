<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests\ThirdParty;

#[\PHPUnit\Framework\Attributes\Group('GHSA-26v6-c5gq-m3jr')]
final class HtmlToMarkdownCustomEnvironmentTest extends \PHPUnit\Framework\TestCase
{
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\HtmlToMarkdownRendering;

    private const IMG = '&lt;img src=x onerror=alert(1)&gt;';

    /**
     * @return array<string, array{list<class-string<\League\HTMLToMarkdown\Converter\ConverterInterface>>, string, bool}>
     */
    public static function environmentProvider(): array
    {
        $img = self::IMG;
        $headerOnly = [\League\HTMLToMarkdown\Converter\HeaderConverter::class];
        $listAndCode = [\League\HTMLToMarkdown\Converter\CodeConverter::class, \League\HTMLToMarkdown\Converter\ListItemConverter::class];
        $document = '<h3>a</h3><p>' . $img . ' [x](javascript:alert(1))</p><p><code>' . $img . '</code></p><pre>' . $img . '</pre><!--<img src=x onerror=alert(1)>-->';
        $list = '<ul><li><code>' . $img . '</code></li></ul>';

        return [
            'header converter only' => [$headerOnly, $document, false],
            'header converter only, strip_tags' => [$headerOnly, $document, true],
            'list item without a list converter' => [$listAndCode, $list, false],
        ];
    }

    /**
     * @param list<class-string<\League\HTMLToMarkdown\Converter\ConverterInterface>> $converters
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('environmentProvider')]
    public function testEnvironmentWithoutBundledConvertersEscapesWhatItDoesNotConvert(array $converters, string $html, bool $stripTags): void
    {
        $environment = new \League\HTMLToMarkdown\Environment(['suppress_errors' => true, 'strip_tags' => $stripTags]);
        foreach ($converters as $converter) {
            $environment->addConverter(new $converter());
        }

        self::assertMarkdownRendersInert(markdown: (new \League\HTMLToMarkdown\HtmlConverter($environment))->convert($html));
    }
}
