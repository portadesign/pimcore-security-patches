<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests\ThirdParty;

final class HtmlToMarkdownInjectionTest extends \PHPUnit\Framework\TestCase
{
    private const SCRIPT = '&lt;script&gt;alert(1)&lt;/script&gt;';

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
     * @return array<string, array{string, array<string, mixed>}>
     */
    public static function preservedTagAttributeProvider(): array
    {
        return [
            'span' => ['<span title="&quot; onmouseover=&quot;alert(1)">x</span>', []],
            'div' => ['<div title="&quot; onmouseover=&quot;alert(1)">x</div>', []],
            'a without href, strip_tags' => ['<a title="&quot; onmouseover=&quot;alert(1)">x</a>', ['strip_tags' => true]],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\Group('GHSA-vc6h-86x6-wcjg')]
    #[\PHPUnit\Framework\Attributes\DataProvider('preservedTagAttributeProvider')]
    public function testPreservedTagAttributesStayInsideTheirQuotes(string $html, array $options): void
    {
        self::assertRendersInert(html: $html, options: $options);
    }

    /**
     * @return array<string, array{string, array<string, mixed>}>
     */
    public static function codeContentProvider(): array
    {
        $script = self::SCRIPT;

        return [
            'fence line inside pre' => ['<pre>a&#10;```&#10;' . $script . '</pre>', ['strip_tags' => true, 'remove_nodes' => 'script']],
            'backtick inside inline code' => ['<code>a&#96; ' . $script . ' &#96;b</code>', []],
            'pre after inline content' => ['<span>x</span><pre>' . $script . '</pre>', []],
            'backtick-wrapped pre' => ['<pre>&#96;a&#96; ' . $script . ' &#96;b&#96;</pre>', []],
            'backtick in surrounding text' => ['<p>&#96; <code>' . $script . '</code></p>', []],
            'backtick in a preceding span' => ['<p><span>&#96;</span><code>' . $script . '</code></p>', []],
            'inline code inside a div' => ['<div><code>' . $script . '</code></div>', []],
            'inline code inside a kept table' => ['<table><tr><td><code>' . $script . '</code></td></tr></table>', []],
            'inline code after a preserved comment' => ['<p>x</p><!-- c --><code>' . $script . '</code>', ['preserve_comments' => true]],
            'pre after text in an ordered item' => ['<ol><li>a<pre>' . $script . '</pre></li></ol>', []],
            'pre after text in item 100' => ['<ol start="100"><li>a<pre>' . $script . '</pre></li></ol>', []],
            'pre after text in a bullet item' => ['<ul><li>text<pre>' . $script . '</pre></li></ul>', []],
            'fence in the language class' => ['<pre><code class="language-x&#10;```&#10;' . $script . '">y</code></pre>', []],
            'br before code starting with a list marker' => ['<ul><li>a<br><code>- ' . $script . '</code></li></ul>', []],
            'backslash in a div before code' => ['<div>\\<code>' . $script . '</code></div>', ['strip_tags' => true]],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\Group('GHSA-8m5h-gv5q-jmp5')]
    #[\PHPUnit\Framework\Attributes\DataProvider('codeContentProvider')]
    public function testCodeContentStaysInsideItsCode(string $html, array $options): void
    {
        self::assertRendersInert(html: $html, options: $options);
    }

    #[\PHPUnit\Framework\Attributes\Group('GHSA-8m5h-gv5q-jmp5')]
    public function testEscapedPreTagsInsideCodeAreKept(): void
    {
        $markdown = self::convert(html: '<pre><code>a &lt;/pre&gt; &lt;code class="x"&gt; b</code></pre>', options: []);

        self::assertSame("```\na </pre> <code class=\"x\"> b\n```", $markdown);
    }

    #[\PHPUnit\Framework\Attributes\Group('GHSA-8m5h-gv5q-jmp5')]
    public function testFenceInANestedItemWiderThanItsIndentationStaysInsideTheItem(): void
    {
        $document = self::render(markdown: self::convert(html: '<ul><li><p>x</p><ol start="100"><li>a<pre>p</pre></li></ol></li></ul>', options: []));

        self::assertSame(1, self::countNodes(document: $document, expression: '//ol[@start="100"]/li//pre'));
        self::assertSame(0, self::countNodes(document: $document, expression: '//pre[contains(., "```")]'));
    }

    /**
     * @return array<string, array{string, array<string, mixed>}>
     */
    public static function linkAttributeProvider(): array
    {
        $script = self::SCRIPT;

        return [
            'link title' => ['<a href="https://example.com" title="t&quot;) ' . $script . ' (&quot;">x</a>', ['strip_tags' => true, 'remove_nodes' => 'script']],
            'image alt' => ['<img src="u" alt="a](v) ' . $script . ' [">', []],
            'image title' => ['<img src="u" alt="a" title="t&quot;) ' . $script . ' (&quot;">', []],
            'link href' => ['<a href="u)' . $script . '">x</a>', []],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\Group('GHSA-r2cp-59h5-vgjj')]
    #[\PHPUnit\Framework\Attributes\DataProvider('linkAttributeProvider')]
    public function testLinkAndImageAttributesStayInsideTheirSyntax(string $html, array $options): void
    {
        self::assertRendersInert(html: $html, options: $options);
    }

    #[\PHPUnit\Framework\Attributes\Group('GHSA-r2cp-59h5-vgjj')]
    public function testImageAltCannotInjectALink(): void
    {
        $document = self::render(markdown: self::convert(html: '<img src="u" alt="a](https://evil.example) [b">', options: []));

        self::assertSame(0, self::countNodes(document: $document, expression: '//*[@href or @src][contains(@href, "evil") or contains(@src, "evil")]'));
        self::assertSame(1, self::countNodes(document: $document, expression: '//img[@src="u"]'));
    }

    /**
     * @return array<string, array{string, array<string, mixed>}>
     */
    public static function rootCommentProvider(): array
    {
        $comment = '<!-- &#45;&#45;&gt;' . self::SCRIPT . ' -->';
        $instruction = '<?x &gt;' . self::SCRIPT . ' ?>';

        return [
            'comment before a paragraph' => [$comment . '<p>x</p>', []],
            'comment before a paragraph, preserve_comments' => [$comment . '<p>x</p>', ['preserve_comments' => true]],
            'comment before a paragraph, strip_tags' => [$comment . '<p>x</p>', ['strip_tags' => true]],
            'comment before <html>' => [$comment . '<html><body><p>x</p></body></html>', []],
            'comment before the doctype' => [$comment . '<!DOCTYPE html><p>x</p>', []],
            'second of two comments' => ['<!-- a -->' . $comment . '<p>x</p>', []],
            'comment after </html>' => ['<html><body><p>x</p></body></html>' . $comment, []],
            'comment before an empty body' => [$comment . '<html><body></body></html>', []],
            'processing instruction before a paragraph, strip_tags' => [$instruction . '<p>x</p>', ['strip_tags' => true]],
            'processing instruction after </html>, strip_tags' => ['<html><body><p>x</p></body></html>' . $instruction, ['strip_tags' => true]],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\Group('PD-2026-016')]
    #[\PHPUnit\Framework\Attributes\DataProvider('rootCommentProvider')]
    public function testNodesOutsideTheRootElementAreNotDecodedIntoMarkup(string $html, array $options): void
    {
        self::assertRendersInert(html: $html, options: $options);
    }

    #[\PHPUnit\Framework\Attributes\Group('PD-2026-016')]
    public function testCommentsOutsideTheRootElementArePreservedInOrderInsideTheBody(): void
    {
        $markdown = self::convert(html: '<!-- a --><!-- b --><html><body><p>x</p></body></html><!-- c -->', options: ['preserve_comments' => true]);

        self::assertSame('<!-- a --><!-- b --><!-- c -->x', $markdown);
    }

    /**
     * @param array<string, mixed> $options
     */
    private static function assertRendersInert(string $html, array $options): void
    {
        $markdown = self::convert(html: $html, options: $options);
        $live = self::countNodes(document: self::render(markdown: $markdown), expression: '//script | //*[@*[starts-with(name(), "on")]]');

        self::assertSame(0, $live, 'live HTML in the rendered Markdown: ' . json_encode($markdown));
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
    private static function convert(string $html, array $options): string
    {
        return (new \League\HTMLToMarkdown\HtmlConverter($options))->convert($html);
    }

    private static function render(string $markdown): \DOMDocument
    {
        $html = (string) (new \League\CommonMark\CommonMarkConverter())->convert($markdown);
        $document = new \DOMDocument();
        $previous = libxml_use_internal_errors(true);
        $document->loadHTML('<?xml encoding="UTF-8"><body>' . $html . '</body>');
        libxml_clear_errors();
        libxml_use_internal_errors($previous);

        return $document;
    }
}
