<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests\ThirdParty;

final class HtmlToMarkdownInjectionTest extends \PHPUnit\Framework\TestCase
{
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\HtmlToMarkdownRendering;

    private const SCRIPT = '&lt;script&gt;alert(1)&lt;/script&gt;';

    private const IMG = '&lt;img src=x onerror=alert(1)&gt;';

    private const JS = 'javascript:alert(1)';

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

        self::assertSame("<!-- a -->\n\n<!-- b -->\n\n<!-- c -->\n\nx", $markdown);
    }

    /**
     * @return array<string, array{string, array<string, mixed>}>
     */
    public static function listItemProvider(): array
    {
        $script = self::SCRIPT;
        $pre = '<pre>' . $script . "\n\na</pre>";

        return [
            'nested ordered list starting at 2' => ['<ul><li>Text<ol start="2"><li>' . $pre . '</li></ol></li></ul>', ['strip_tags' => true, 'remove_nodes' => 'script']],
            'nested ordered list with an empty first item' => ['<ul><li>Text<ol><li></li><li>' . $pre . '</li></ol></li></ul>', []],
            'item after a div in the list' => ['<ul><div>Text</div><li>a</li><li><code>' . $script . '</code></li></ul>', []],
            'item after text in the list' => ['<ul><li>a</li>b<li>' . $pre . '</li></ul>', []],
            'item after text and a long empty run' => ['<ul><li>a</li>b' . str_repeat('<!---->', 101) . '<li>' . $pre . '</li></ul>', []],
            'pre in a top-level ordered item' => ['<ol><li>' . $pre . '</li></ol>', []],
            'item after one starting with a rule' => ['<ul><li><hr><div><p>b</p></div></li><li><code>' . $script . '</code></li></ul>', []],
            'item after one starting with empty nested lists' => ['<ul><li><ul><li><ul><li></li></ul></li></ul><div><p>b</p></div></li><li><code>' . $script . '</code></li></ul>', []],
            'pre in the fourth list level' => ['<ul><li>a<ul><li>b<ul><li>c<ul><li>' . $pre . '</li></ul></li></ul></li></ul></li></ul>', []],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\Group('GHSA-qwh3-w46j-mj7q')]
    #[\PHPUnit\Framework\Attributes\DataProvider('listItemProvider')]
    public function testCodeInListItemsStaysInsideItsCode(string $html, array $options): void
    {
        self::assertRendersInert(html: $html, options: $options);
    }

    /**
     * @return array<string, array{string, array<string, mixed>}>
     */
    public static function tildeProvider(): array
    {
        $pre = "<pre>~~~\n" . self::SCRIPT . '</pre>';

        return [
            'after a block' => ['<p>a</p>~~~' . $pre, []],
            'in a stripped span' => ['<p>a</p><span>~~~</span>' . $pre, ['strip_tags' => true]],
            'after a break in a list item' => ['<ul><li>a<br>~~~' . $pre . '</li></ul>', []],
            'after a break in a blockquote' => ['<blockquote>a<br>~~~' . $pre . '</blockquote>', []],
            'split by an element' => ['<p>a</p>~<b></b>~~' . $pre, []],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\Group('GHSA-rp97-j6m3-6p48')]
    #[\PHPUnit\Framework\Attributes\DataProvider('tildeProvider')]
    public function testTildesInTextDoNotOpenACodeBlock(string $html, array $options): void
    {
        self::assertRendersInert(html: $html, options: $options);
    }

    #[\PHPUnit\Framework\Attributes\Group('GHSA-rp97-j6m3-6p48')]
    public function testControlShortTildeRunsInTextAreKept(): void
    {
        self::assertSame('~~a~~ takes ~5 minutes', self::convert(html: '<p>~~a~~ takes ~5 minutes</p>', options: []));
    }

    /**
     * @return array<string, array{string, array<string, mixed>}>
     */
    public static function unconvertedPartProvider(): array
    {
        $script = self::SCRIPT;
        $raw = '<script>alert(1)</script>';

        return [
            'tag after </html>' => ['<p>a</p></html>' . $raw, ['strip_tags' => true, 'remove_nodes' => 'script']],
            'escaped text after </html>' => ['<p>a</p></html><p>' . $script . '</p>', []],
            'second root element' => ['<html><body><p>a</p></body></html><html><body><p>' . $script . '</p></body></html>', []],
            'processing instruction, strip_tags' => ['<p><?x <img src=x onerror=alert(1) a=\'><a href="http://a/\'">http://a/\'</a></p>', ['strip_tags' => true]],
            'processing instruction' => ['<p><?x &gt;' . $script . '></p>', []],
            'doctype identifier' => ['<!DOCTYPE html SYSTEM "&gt;' . $script . '"><p>a</p>', []],
            'comment without a body' => ['<!-- --&gt;' . $script . ' --><title>a</title>', []],
            'stripped style' => ['<style><img src=x onerror=alert(1)></style>', ['strip_tags' => true]],
            'code in a second body' => ['<p>a</p></body><div><p>b</p><body><pre>' . $script . '</pre></div>', []],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\Group('GHSA-92fw-w3jq-f32r')]
    #[\PHPUnit\Framework\Attributes\DataProvider('unconvertedPartProvider')]
    public function testEveryPartOfTheDocumentIsConvertedOrEscaped(string $html, array $options): void
    {
        self::assertRendersInert(html: $html, options: $options);
    }

    #[\PHPUnit\Framework\Attributes\Group('GHSA-92fw-w3jq-f32r')]
    public function testContentAfterTheRootElementIsConvertedInOrder(): void
    {
        self::assertSame("a\n\nb **c**", self::convert(html: '<html><body><p>a</p></body></html><p>b <b>c</b></p>', options: []));
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function bracketProvider(): array
    {
        $js = self::JS;

        return [
            'link syntax in a div, strip_tags' => ['<div>[click me](' . $js . ')</div>', ['strip_tags' => true], '\[click me\](' . $js . ')'],
            'link syntax in a div after a block' => ['<div><p>Hello</p>[click me](' . $js . ')</div>', [], "<div>Hello\n\n&#91;click me&#93;(" . $js . ')</div>'],
            'link text closed by a kept div' => ['<a href="u"><div>x](' . $js . ')</div></a>', [], '[<div>x&#93;(' . $js . ')</div>](u)'],
            'link text closed by a stripped div' => ['<a href="u"><div>x](' . $js . ')</div></a>', ['strip_tags' => true], '[x&#93;(' . $js . ')](u)'],
            'reference definition in a div, strip_tags' => ['<div>[x]: ' . $js . '</div><div>[x]</div>', ['strip_tags' => true], '\[x\]: ' . $js . "\n\n" . '\[x\]'],
            'link syntax in a div inside bold' => ['<b><div>[x](' . $js . ')</div></b>', [], '**<div>&#91;x&#93;(' . $js . ')</div>**'],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\Group('GHSA-84g5-6q6p-2cch')]
    #[\PHPUnit\Framework\Attributes\DataProvider('bracketProvider')]
    public function testBracketsInDivTextDoNotBecomeALink(string $html, array $options, string $expected): void
    {
        $markdown = self::convert(html: $html, options: $options);

        self::assertMarkdownRendersInert(markdown: $markdown);
        self::assertSame($expected, $markdown);
    }

    #[\PHPUnit\Framework\Attributes\Group('GHSA-84g5-6q6p-2cch')]
    public function testReferenceDefinitionSplitAcrossKeptDivsDoesNotResolve(): void
    {
        self::assertRendersInert(html: '<div><p>a</p>[x]: ' . self::JS . '</div><div><p>b</p>[x]</div>', options: []);
    }

    #[\PHPUnit\Framework\Attributes\Group('GHSA-84g5-6q6p-2cch')]
    public function testReusedConverterFollowsStripTagsOnEveryCall(): void
    {
        $converter = new \League\HTMLToMarkdown\HtmlConverter();
        $html = '<div>[x](' . self::JS . ')</div>';
        $markdown = [];
        foreach ([false, true, false] as $stripTags) {
            $converter->getConfig()->setOption('strip_tags', $stripTags);
            $markdown[] = $converter->convert($html);
        }

        $kept = '<div>&#91;x&#93;(' . self::JS . ')</div>';

        self::assertSame([$kept, '\[x\](' . self::JS . ')', $kept], $markdown);
    }

    /**
     * @return array<string, array{string, array<string, mixed>}>
     */
    public static function escapedContentProvider(): array
    {
        $img = self::IMG;
        $js = self::JS;

        return [
            'carriage return before a fence in a bullet item' => ["<ul><li>x<pre>```&#13;a\n" . $img . "\n```</pre></li></ul>", []],
            'carriage return inside a fence in an ordered item' => ["<ol><li><pre>```\na&#13;" . $img . "\n```</pre></li></ol>", []],
            'carriage return from a style in a list item' => ["<ul><li><style>\r</style></li><li><code>" . $img . '</code></li></ul>', []],
            'kept tag with an underscore' => ['<p>a <x_y title="[y](a \'">foo </x_y><code>\')' . $img . '</code></p>', []],
            'kept tag with a dot attribute' => ['<p>x <span .a="[y](a \'"><code>\')' . $img . '</code></span></p>', []],
            'namespaced br' => ['<div><x:br><p>a</p></x:br><code>' . $img . '</code></div>', []],
            'namespaced img' => ['<div><x:img src="u"><p>a</p></x:img><code>' . $img . '</code></div>', []],
            'fence opened inside a kept script' => ["<p>a <script>a\n```\n</script></p><pre>" . $img . '</pre>', []],
            'entity colon in a link href' => ['<a href="javascript&amp;colon;alert(1)" title="t">x</a>', []],
            'entity in an image src' => ['<img src="&amp;#106;avascript:alert(1)" alt="x">', []],
            'link split by comments in a list item' => ['<ul><li>a<br><!--- -->[x<br><!--- -->](' . $js . ')</li></ul>', []],
            'link closed by a comment inside a link' => ['<p><a href="u">a<!--](' . $js . ')--></a></p>', ['preserve_comments' => true]],
            'comment after a backslash in a div, strip_tags' => ['<div>\\<!-- <img src=x onerror=alert(1)> --></div>', ['preserve_comments' => true, 'strip_tags' => true]],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\Group('GHSA-26v6-c5gq-m3jr')]
    #[\PHPUnit\Framework\Attributes\DataProvider('escapedContentProvider')]
    public function testEscapedCodeCommentsAndLinksDoNotBecomeLive(string $html, array $options): void
    {
        self::assertRendersInert(html: $html, options: $options);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function neutralisedMarkdownProvider(): array
    {
        $js = self::JS;

        return [
            'entity in a link href' => ['<a href="&amp;#106;avascript:alert(1)">x</a>', [], '[x](&amp;#106;avascript:alert(1))'],
            'link closed by a style inside a link' => ['<a href="u">x<style>](' . $js . ')</style></a>', [], '[x](u)'],
            'link closed by a script inside a link' => ['<a href="u"><b>x<script>](' . $js . ')</script></b></a>', [], '[**x**](u)'],
            'markup in a kept comment' => ['<p>a<!-- <img src=x onerror=alert(1)> --></p>', ['preserve_comments' => true], 'a<!-- &lt;img src=x onerror=alert(1)> -->'],
            'link syntax in a kept comment' => ['<p>a<!-- [b](' . $js . ') --></p>', ['preserve_comments' => true], 'a<!-- &#91;b&#93;(' . $js . ') -->'],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\Group('GHSA-26v6-c5gq-m3jr')]
    #[\PHPUnit\Framework\Attributes\DataProvider('neutralisedMarkdownProvider')]
    public function testHiddenLinksAndCommentsAreNeutralisedInTheMarkdown(string $html, array $options, string $expected): void
    {
        $markdown = self::convert(html: $html, options: $options);

        self::assertMarkdownRendersInert(markdown: $markdown);
        self::assertSame($expected, $markdown);
    }

    #[\PHPUnit\Framework\Attributes\Group('GHSA-26v6-c5gq-m3jr')]
    public function testInvalidUtf8InCodeKeepsTheCodeSpanClosed(): void
    {
        $markdown = self::convert(html: '<code>' . self::IMG . " a&\xA9b</code> c");

        self::assertMarkdownRendersInert(markdown: $markdown);
        self::assertSame(1, self::countNodes(document: self::render(markdown: $markdown), expression: '//code[contains(., "©")]'));
    }

    #[\PHPUnit\Framework\Attributes\Group('GHSA-26v6-c5gq-m3jr')]
    public function testIso2022CharsetDoesNotAssembleALink(): void
    {
        $markdown = self::convert(html: "<meta charset=\"iso-2022-jp\"><p><\x1B(B\x1B(Ba href=" . self::JS . '>x</a></p>');

        self::assertStringNotContainsString('](', $markdown);
    }

    #[\PHPUnit\Framework\Attributes\Group('GHSA-26v6-c5gq-m3jr')]
    public function testShiftJisCharsetDoesNotReleaseATagFromAnAttribute(): void
    {
        $markdown = self::convert(html: "<meta charset=\"x-sjis\"><p>a \xB0\xA1 <u title='\xA2<svg onload=alert(1)>'>c</u> <\xFFsvg onload=alert(1)></p>");

        self::assertStringNotContainsString('<svg', (string) preg_replace('~=\s*("[^"]*"|\'[^\']*\')~', '=""', $markdown));
    }

    #[\PHPUnit\Framework\Attributes\Group('GHSA-26v6-c5gq-m3jr')]
    public function testUtf7CharsetDoesNotDecodeTextIntoMarkup(): void
    {
        $markdown = self::convert(html: '<meta charset="utf-7"><p>+ADw-script+AD4-alert(1)+ADw-/script+AD4-</p>');

        self::assertStringNotContainsString('<script', $markdown);
        self::assertStringContainsString('+ADw-script+AD4-alert(1)+ADw-/script+AD4-', $markdown);
    }
}
