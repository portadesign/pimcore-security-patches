<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests\ThirdParty;

final class HtmlToMarkdownEscapingTest extends \PHPUnit\Framework\TestCase
{
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\HtmlToMarkdownRendering;

    /**
     * @return array<string, array{string, string}>
     */
    public static function otherParserProvider(): array
    {
        return [
            'code right after a URL' => ['<p>https://a.b/<code>&lt;b&gt;</code></p>', 'https://a.b/<code>&#60;b&#62;</code>'],
            'code across a strikethrough' => ['<p>~~a <code>b~~</code> <code>~</code></p>', '~~a <code>b&#126;&#126;</code> <code>&#126;</code>'],
            'code with markup inside bold' => ['<p><b><code>a*&lt;b&gt;</code></b></p>', '**<code>a&#42;&#60;b&#62;</code>**'],
            'code after a space-only code' => ['<p><code> </code> <code>&lt;b&gt;</code></p>', '<code> </code> `<b>`'],
            'link text starting with a caret' => ['<p><a href="u">^a</a></p>', '[&#94;a](u)'],
            'image alt starting with a caret' => ['<img src="a" alt="^b">', '![&#94;b](a)'],
            'pipes in a link href' => ['<a href="|javascript:alert(1)|">x</a>', '[x](%7Cjavascript:alert(1)%7C)'],
            'pipe in the language of a pre' => ['<pre><code class="language-a|b">x</code></pre>', "```\nx\n```"],
        ];
    }

    #[\PHPUnit\Framework\Attributes\Group('GHSA-26v6-c5gq-m3jr')]
    #[\PHPUnit\Framework\Attributes\DataProvider('otherParserProvider')]
    public function testOutputStaysInertForOtherParsers(string $html, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function longBacktickRunProvider(): array
    {
        return [
            'inline code' => ['<code>` ' . str_repeat('`', 32) . '&lt;b&gt;</code>'],
            'pre' => ['<pre>' . str_repeat('`', 255) . "\n&lt;b&gt;</pre>"],
        ];
    }

    #[\PHPUnit\Framework\Attributes\Group('GHSA-26v6-c5gq-m3jr')]
    #[\PHPUnit\Framework\Attributes\DataProvider('longBacktickRunProvider')]
    public function testCodeWithMoreBackticksThanParsersSupportIsWrittenAsHtml(string $html): void
    {
        $markdown = self::convert(html: $html);

        self::assertStringStartsWith(str_starts_with($html, '<pre>') ? '<pre>' : '<code>', $markdown);
        self::assertStringContainsString('&#60;b&#62;', $markdown);
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function rawHtmlTextProvider(): array
    {
        return [
            'brackets, asterisks and a backslash' => ['<div>Order [A-1] *new* c \ d</div>', '<div>Order &#91;A-1&#93; &#42;new&#42; c &#92; d</div>'],
            'number sign' => ['<div># 12</div>', '<div>&#35; 12</div>'],
            'signature separator' => ['<div>Thanks<br>--<br>Alex</div>', "<div>Thanks  \n&#45;-  \nAlex</div>"],
        ];
    }

    #[\PHPUnit\Framework\Attributes\Group('GHSA-84g5-6q6p-2cch')]
    #[\PHPUnit\Framework\Attributes\DataProvider('rawHtmlTextProvider')]
    public function testTextInAKeptDivIsWrittenAsEntities(string $html, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html));
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function rawHtmlLinkProvider(): array
    {
        $url = '<a href="https://example.com/a">https://example.com/a</a>';
        $mail = '<a href="mailto:info@example.com">info@example.com</a>';
        $urlLink = '[https://example.com/a](https://example.com/a)';
        $mailLink = '[info@example.com](mailto:info@example.com)';

        return [
            'URL and mail in a div' => ['<div>' . $url . ' ' . $mail . '</div>', '<div>' . $urlLink . ' ' . $mailLink . '</div>'],
            'URL in a table cell' => ['<table><tr><td>' . $url . '</td></tr></table>', '<table><tr><td>' . $urlLink . '</td></tr></table>'],
            'URL right after a div' => ['<div>a</div>' . $url, "<div>a</div>\n\n" . $urlLink],
        ];
    }

    #[\PHPUnit\Framework\Attributes\Group('GHSA-q66f-692c-7294')]
    #[\PHPUnit\Framework\Attributes\DataProvider('rawHtmlLinkProvider')]
    public function testLinkInRawHtmlIsWrittenInFull(string $html, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html));
    }

    #[\PHPUnit\Framework\Attributes\Group('GHSA-26v6-c5gq-m3jr')]
    public function testStyleHidingItsContentInACommentIsLeftOut(): void
    {
        $markdown = self::convert(html: '<style><!-- p{color:red} --></style><p>x</p>');

        self::assertStringNotContainsString('<style', $markdown);
        self::assertStringNotContainsString('color:red', $markdown);
        self::assertStringEndsWith('x', $markdown);
    }

    #[\PHPUnit\Framework\Attributes\Group('GHSA-26v6-c5gq-m3jr')]
    public function testUtf8TextUnderALatin1CharsetIsNotGarbled(): void
    {
        self::assertStringContainsString('Příliš', self::convert(html: '<meta charset="iso-8859-1"><p>Příliš</p>'));
    }

    #[\PHPUnit\Framework\Attributes\Group('GHSA-26v6-c5gq-m3jr')]
    public function testListMarkerTextInAnItemIsEscapedOnce(): void
    {
        self::assertSame("- a  \n    \\* d", self::convert(html: '<ul><li>a<br>* d</li></ul>'));
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function portConditionProvider(): array
    {
        $comments = ['preserve_comments' => true];
        $fence = str_repeat('`', 256);
        $entities = str_repeat('&#96;', 256);

        return [
            'comment closed by its first characters' => ['<p><!--><img src=x onerror=alert(1)>--></p>', $comments, ''],
            'comment with a line break in a heading' => ["<h3>t<!-- a\n<img src=x onerror=alert(1)> --></h3>", $comments, '### t<!-- a &lt;img src=x onerror=alert(1)> -->'],
            'comment with two dashes' => ['<p>a<!-- -- b --></p>', $comments, 'a'],
            'comment ending in a dash' => ['<p>a<!-- b --->c</p>', $comments, 'ac'],
            'definition in code inside a link' => ['<a href="u"><code>]: b</code></a>', [], '[<code>&#93;&#58; b</code>](u)'],
            'fence-like code with a line separator' => ["<p><code>a\u{2028}`x``</code></p>", [], "<code>a\u{2028}&#96;x&#96;&#96;</code>"],
            'brackets in an attribute of a kept tag' => ['<span title="[a](b)">x</span>', [], '<span title="&#91;a&#93;(b)">x</span>'],
            'tag name Markdown does not know' => ['<p>a <x.y>b</x.y></p>', [], 'a b'],
            'fenced pre with a pipe in its fence line' => ["<pre>```a|b\n-|-\n&lt;c&gt;\n```</pre>", [], '<pre><code>&#96;&#96;&#96;a&#124;b&#10;&#45;&#124;&#45;&#10;&#60;c&#62;&#10;&#96;&#96;&#96;&#10;</code></pre>'],
            'fence of its own over the maximum length' => ['<pre>' . $fence . "\nx\n" . $fence . '</pre>', [], '<pre><code>' . $entities . '&#10;x&#10;' . $entities . '&#10;</code></pre>'],
            'byte order mark and no-break space before an image URL' => ['<img src="&#xFEFF;&#xA0;http://a|b">', [], '![](%EF%BB%BF%C2%A0http://a%7Cb)'],
            'dashes at the end of unstyled bold' => ['<div><b><h2>x|</h2></b><br><code>&lt;c&gt;|</code></div>', ['bold_style' => '', 'strip_tags' => true], "x\\|\n---\n\n  \n`<c>|`"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\Group('GHSA-26v6-c5gq-m3jr')]
    #[\PHPUnit\Framework\Attributes\DataProvider('portConditionProvider')]
    public function testHostileInputIsRewritten(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
    }

    #[\PHPUnit\Framework\Attributes\Group('GHSA-q66f-692c-7294')]
    public function testUrlWithAQuotedValueIsNotAnAutolink(): void
    {
        $url = "https://example.com/?a='b'onfocus=1";

        self::assertSame('[' . $url . '](' . $url . ')', self::convert(html: '<a href="' . $url . '">' . $url . '</a>'));
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function unchangedProvider(): array
    {
        $url = '<a href="https://example.com/a">https://example.com/a</a>';
        $mail = '<a href="mailto:info@example.com">info@example.com</a>';

        return [
            'autolinks in a paragraph' => ['<p>Web: ' . $url . ' or ' . $mail . '</p>', 'Web: <https://example.com/a> or <info@example.com>'],
            'autolink after a blank line in a div' => ['<div><p>Head</p><p>Web: ' . $url . '</p></div>', "<div>Head\n\nWeb: <https://example.com/a>\n\n</div>"],
            'kept table' => ['<table><tr><td>[A] *b* | c</td></tr></table>', '<table><tr><td>\[A\] \*b\* \| c</td></tr></table>'],
            'signature separator in a paragraph' => ['<p>Thanks<br>--<br>Alex</p>', "Thanks  \n\\--  \nAlex"],
            'ampersand entity name in a href' => ['<a href="https://example.com/?a=1&amp;copy=2">x</a>', '[x](https://example.com/?a=1&copy=2)'],
            'Latin-1 byte' => ["<p>caf\xE9</p>", 'café'],
            'dash after a break in a list item' => ['<ul><li>a<br>- b</li></ul>', "- a  \n    \\- b"],
        ];
    }

    #[\PHPUnit\Framework\Attributes\Group('GHSA-26v6-c5gq-m3jr')]
    #[\PHPUnit\Framework\Attributes\DataProvider('unchangedProvider')]
    public function testControlOrdinaryOutputIsUnchanged(string $html, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html));
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function anotherBlockProvider(): array
    {
        return [
            'CSS in a style' => ['<style>@media (max-width:600px){a[href]{color:red} td>p{margin:0}}</style><p>x</p>', "<style>@media (max-width:600px){a[href]{color:red} td>p{margin:0}}</style>\n</head><body>x"],
            'dash after a break in a heading' => ['<h3>a<br>- b</h3>', '### a<br>- b'],
            'dash at the start of a list item' => ['<ul><li>- b</li></ul>', '- \- b'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\Group('GHSA-pgg8-xfc5-wqqr')]
    #[\PHPUnit\Framework\Attributes\DataProvider('anotherBlockProvider')]
    public function testOrdinaryTextDoesNotRunIntoOrStartAnotherBlock(string $html, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html));
    }
}
