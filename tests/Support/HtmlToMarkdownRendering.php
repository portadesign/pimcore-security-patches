<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests\Support;

trait HtmlToMarkdownRendering
{
    protected function setUp(): void
    {
        if (!class_exists(\League\HTMLToMarkdown\HtmlConverter::class)) {
            self::markTestSkipped('league/html-to-markdown is not installed.');
        }

        if (!class_exists(\League\CommonMark\CommonMarkConverter::class)) {
            self::markTestSkipped('league/commonmark is not installed.');
        }
    }

    /**
     * @param array<string, mixed> $options
     */
    private static function assertRendersInert(string $html, array $options, bool $gfm = false): void
    {
        self::assertMarkdownRendersInert(markdown: self::convert(html: $html, options: $options), gfm: $gfm);
    }

    private static function assertMarkdownRendersInert(string $markdown, bool $gfm = false): void
    {
        $live = self::countNodes(
            document: self::render(markdown: $markdown, gfm: $gfm),
            expression: '//script | //*[@*[starts-with(name(), "on")]] | //*[starts-with(@href, "javascript:") or starts-with(@src, "javascript:")]',
        );

        self::assertSame(0, $live, 'live HTML in the rendered Markdown: ' . json_encode($markdown, JSON_INVALID_UTF8_SUBSTITUTE));
    }

    private static function countNodes(\DOMDocument $document, string $expression): int
    {
        $nodes = (new \DOMXPath($document))->query($expression);
        if ($nodes === false) {
            self::fail('invalid XPath expression: ' . $expression);
        }

        return $nodes->length;
    }

    /**
     * @param array<string, mixed> $options
     */
    private static function convert(string $html, array $options = []): string
    {
        return (new \League\HTMLToMarkdown\HtmlConverter($options))->convert($html);
    }

    private static function renderHtml(string $markdown, bool $gfm = false): string
    {
        if (!$gfm) {
            return (string) (new \League\CommonMark\CommonMarkConverter())->convert($markdown);
        }

        $environment = new \League\CommonMark\Environment\Environment([]);
        $environment->addExtension(new \League\CommonMark\Extension\CommonMark\CommonMarkCoreExtension());
        $environment->addExtension(new \League\CommonMark\Extension\GithubFlavoredMarkdownExtension());
        $environment->addExtension(new \League\CommonMark\Extension\Footnote\FootnoteExtension());

        return (string) (new \League\CommonMark\MarkdownConverter($environment))->convert($markdown);
    }

    private static function render(string $markdown, bool $gfm = false): \DOMDocument
    {
        $document = new \DOMDocument();
        $previous = libxml_use_internal_errors(true);
        $document->loadHTML('<?xml encoding="UTF-8"><body>' . self::renderHtml(markdown: $markdown, gfm: $gfm) . '</body>');
        libxml_clear_errors();
        libxml_use_internal_errors($previous);

        return $document;
    }
}
