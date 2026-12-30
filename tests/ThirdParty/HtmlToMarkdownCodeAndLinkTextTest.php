<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests\ThirdParty;

#[\PHPUnit\Framework\Attributes\Group('GHSA-pgg8-xfc5-wqqr')]
final class HtmlToMarkdownCodeAndLinkTextTest extends \PHPUnit\Framework\TestCase
{
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\HtmlToMarkdownRendering;

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function codeAndTextStayInsideTheirLinkProvider(): array
    {
        return [
            'code with a destination' => ['<p><a href="u"><code>[a](b)</code></a></p>', [], '[<code>&#91;a&#93;&#40;b&#41;</code>](u)'],
            'image in the text, split' => ['<a href="u"><u>!</u>[a]</a>', ['strip_tags' => true], '[!&#91;a&#93;](u)'],
            'stray bracket after an image with a tilde' => ['<p><img src="u" alt="~">]</p>', [], '![~](u)&#93;'],
            'bracket after a tag without a destination with a bracket in it' => ['<a>[</a>]', [], '<a>\[</a>&#93;'],
            'brackets before a tag in emphasis' => ['<a href="u" title="t_"><em>[]<x-y></x-y></em></a>', [], '[*&#91;&#93;<x-y></x-y>*](u "t&#95;")'],
            'brackets before an item' => ['<a href="u" title="t_">[]<li>*</li></a>', [], '[&#91;&#93;2. \*](u "t&#95;")'],
            'bracket in an item after an image with a tilde' => ['<img src="c~" alt=""><li>]</li>', [], "![](c~)\n\n2. &#93;"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('codeAndTextStayInsideTheirLinkProvider')]
    public function testCodeAndTextStayInsideTheirLink(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function lineWithALinkIsNotTakenForALinkDefinitionProvider(): array
    {
        return [
            'code after a link after a line break' => ['<p>x<br><a href="u">a</a> <code>b[0]: c</code></p>', [], "x  \n[a](u) <code>b&#91;0&#93;&#58; c</code>"],
            'code after a link after a line break and a space' => ['<p>x<br> <a href="u">a</a> <code>b[0]: c</code></p>', [], "x  \n [a](u) <code>b&#91;0&#93;&#58; c</code>"],
            'colon after a bracket after an item with a link' => ['<ins>[<li><a href="tel:1"></a></li></ins>]:', [], "<ins>\\[\n\n2. [](tel:1)\n\n</ins>\\]&#58;"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('lineWithALinkIsNotTakenForALinkDefinitionProvider')]
    public function testLineWithALinkIsNotTakenForALinkDefinition(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function textOfALinkStaysInOneParagraphProvider(): array
    {
        return [
            'line break in a heading' => ['<h3><a href="u">a<br>b</a></h3>', [], '### [a<br>b](u)'],
            'block after a blank line' => ['<a href="u"><h3>x</h3><ul>a</ul><q></q></a>', [], "[### x  \na\n<q></q>](u)"],
            'continuation line of an equals sign' => ['<a href="u">a<br>=</a>', [], "[a  \n\\=](u)"],
            'continuation line with a colon' => ['<a href="u">a<br>:b</a>', [], '[a<br>:b](u)'],
            'continuation line of a dash' => ['<a href="u">a<br>-</a>', [], "[a  \n\\-](u)"],
            'nested link on a continuation line' => ['<a href="https://a.b"><b>]<ol></ol><a href="tel:1"></a></b></a>', [], '[**&#93;<br>[](tel:1)**](https://a.b)'],
            'dash after an empty quote' => [':<a href="https://a.b"><blockquote></blockquote>-</a>', [], ':[><br>-](https://a.b)'],
            'colon after a colon' => ['z<a href="u">:<br>:</a>', [], 'z[:<br>:](u)'],
            'rule before an equals sign' => ['<a href="u"><hr>=</a>', [], '[---<br>=](u)'],
            'spaces after a blank line' => ['<a href="u">a<br><br>  b</a>', [], "[a  \nb](u)"],
            'line break in an h1 in a quote' => ['<blockquote><h1><a href="u">a<br>b</a></h1></blockquote>', [], '> # [a<br>b](u)'],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('textOfALinkStaysInOneParagraphProvider')]
    public function testTextOfALinkStaysInOneParagraph(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function codeAfterATagKeptAsHtmlIsKeptAsHtmlProvider(): array
    {
        return [
            'after a label in emphasis without a style' => ['<p><b><label>b</label></b> <code>c</code></p>', ['bold_style' => ''], '<wbr><label>b</label> <code>c</code>'],
            'in a pre with code and text inside of a div' => ['<div>a<pre><code class="language-php">b</code>c</pre></div>', [], "<div>a\n\n<pre>bc</pre>\n\n</div>"],
            'after a head with a class' => ['<html><head class="a"><title>a</title></head><body><p><code>b</code></p></body></html>', [], "<wbr><head class=\"a\"><title>a</title>\n</head><body><code>b</code>"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('codeAfterATagKeptAsHtmlIsKeptAsHtmlProvider')]
    public function testCodeAfterATagKeptAsHtmlIsKeptAsHtml(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function codeBlockCanBeReadByEveryParserProvider(): array
    {
        return [
            'space before the language' => ["<pre>``` php\n```\n</pre>", [], "```php\n```"],
            'class which only ends in a language' => ['<div><pre><code class="xlanguage-c">a</code></pre></div>', [], "<div>\n\n<pre>a</pre>\n\n</div>"],
            'class with more after the language' => ['<div><pre><code class="language-c*d">a</code></pre></div>', [], "<div>\n\n<pre>a</pre>\n\n</div>"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('codeBlockCanBeReadByEveryParserProvider')]
    public function testCodeBlockCanBeReadByEveryParser(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function autolinkIsNotTakenForATagProvider(): array
    {
        return [
            'attribute' => ['<a href="a1:b=c">a1:b=c</a>', [], '[a1:b=c](a1:b=c)'],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('autolinkIsNotTakenForATagProvider')]
    public function testAutolinkIsNotTakenForATag(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function whatNeedsNoProtectionStaysMarkdownProvider(): array
    {
        return [
            'pre in a body in a list' => ['<body></body><ul><body><pre>a</pre></body></ul>', [], "<wbr><body>\n\n```\na\n```\n\n</body>"],
            'bracket in a style before a colon' => ['<p><style>[</style>]:</p>', [], "<style>[</style>\n\\]:"],
            'head in an html tag without code' => ['<html lang="en"><head><title>a</title></head><body>b</body></html>', [], "<html lang=\"en\"><head><title>a</title>\n</head><body>b"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('whatNeedsNoProtectionStaysMarkdownProvider')]
    public function testWhatNeedsNoProtectionStaysMarkdown(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function codeWhichMightBeMisreadIsKeptAsHtmlProvider(): array
    {
        return [
            'tilde only in the alternative text after a URL scheme' => ['<p>http:/~/<img src="https://a.b/c" alt="~"><code>d</code></p>', [], 'http:/~/![~](https://a.b/c)<code>d</code>'],
            'tilde only in the URL of an image' => ['<p>~.<img src="https://a.b/c~" alt="d"><code>e</code></p>', [], '~.![d](https://a.b/c~)<code>e</code>'],
            'backtick in a style before the end of its list' => ['<ul><li></li><style>`</style></ul><code>_</code>', ['preserve_comments' => true], "- \n\n<code>&#95;</code>"],
            'empty item in a heading after bold text' => ['<h3><b>*</b><ul><li></li></ul></h3><code>*</code>', [], "### **\\***- \n\n\n\n<code>&#42;</code>"],
            'code in a list after an item with an svg' => ['<ul><li>b<svg>a</svg></li><code>x</code></ul>', [], "- b<svg>a</svg>\n<code>x</code>"],
            'pre before a table in a div' => ['<div><pre>b</pre><table><tr><td>a</td></tr></table></div>', [], "<div>\n\n<pre>b</pre>\n\n<table><tr><td>a</td></tr></table>\n\n</div>"],
            'code after an svg and an empty item' => ['<ul><li><svg>a</svg><ul><li></li><li><pre>x</pre>a</li><li><code>x</code></li></ul></li></ul>', [], "- <wbr><svg>a</svg>\n    - \n    - <pre>x</pre>\n        \n        a\n    - <code>x</code>"],
            'underscore in a style' => ['<p><style>_</style></p><code>_</code>', [], "<style>_</style>\n\n<code>&#95;</code>"],
            'pre in an inline tag in a custom element' => ['<x-y><q><pre>a</pre></q></x-y><code>b</code>', [], "<x-y><q>\n\n<pre>a</pre>\n\n</q></x-y>\n\n<code>b</code>"],
            'pre before a comment in a div' => ['<div><pre>a</pre><!--b--></div>', ['preserve_comments' => true], "<div>\n\n<pre>a</pre>\n\n<!--b-->\n\n</div>"],
            'code in a second head' => ['<head></head><head><code>a</code></head>', [], "</head><head>\n</head><body><code>a</code>"],
            'line break and a div in a link' => ['<a href="u"><br><div>a</div><code>*</code></a>', [], '[<div>a</div><code>&#42;</code>](u)'],
            'code after a div in an html tag' => ['<html lang="en"><body><br><div>a</div><code>b</code></body></html>', [], "<wbr><html lang=\"en\"><body>  \n<div>a</div>\n\n<code>b</code>"],
            'custom element in a paragraph after code' => ['<code>a</code><p><x-y>b</x-y> c</p>', [], "`a`\n\n<wbr><x-y>b</x-y> c"],
            'fence longer than parsers support' => ['<pre>' . str_repeat('`', 255) . "x\n&lt;b&gt;</pre>", [], '<pre><code>' . str_repeat('&#96;', 255) . 'x&#10;&#60;b&#62;&#10;</code></pre>'],
            'inside of an audio' => ['<p>a <audio><code>&lt;b&gt;</code></audio></p>', [], 'a <audio><code>&#60;b&#62;</code></audio>'],
            'inside of a canvas' => ['<p>a <canvas><code>&lt;b&gt;</code></canvas></p>', [], 'a <canvas><code>&#60;b&#62;</code></canvas>'],
            'inside of an hgroup' => ['<p>a <hgroup><code>&lt;b&gt;</code></hgroup></p>', [], 'a <hgroup><code>&#60;b&#62;</code></hgroup>'],
            'inside of a noscript' => ['<p>a <noscript><code>&lt;b&gt;</code></noscript></p>', [], 'a <noscript><code>&#60;b&#62;</code></noscript>'],
            'inside of an object' => ['<p>a <object><code>&lt;b&gt;</code></object></p>', [], 'a <object><code>&#60;b&#62;</code></object>'],
            'after the start of a URL without a scheme' => ['www._ <code>_</code>', [], 'www.\_ <code>&#95;</code>'],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('codeWhichMightBeMisreadIsKeptAsHtmlProvider')]
    public function testCodeWhichMightBeMisreadIsKeptAsHtml(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function documentWithoutCodeProvider(): array
    {
        return [
            'div blocks' => ['<div>a</div><div>b</div>', [], "<div>a</div>\n\n<div>b</div>"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('documentWithoutCodeProvider')]
    public function testDocumentWithoutCode(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function listItemsAreIndentedByFourColumnsProvider(): array
    {
        return [
            'list with plus signs at the start of an item' => ['<ul><li><ul><li>a</li><li>b</li></ul></li></ul>', ['list_item_style' => '+'], "+   + a\n    + b"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('listItemsAreIndentedByFourColumnsProvider')]
    public function testListItemsAreIndentedByFourColumns(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function ruleIsThreeDashesOnALineOfItsOwnProvider(): array
    {
        return [
            'after a line break' => ['<b>a</b><br><hr>b', [], "**a**  \n\n---\n\nb"],
            'after bold text in an item' => ['<ul><li><b>a</b><hr>b</li></ul>', [], "- **a**\n    \n    ---\n    \n    b"],
            'between items' => ['<ul><li>a</li><hr><li>b</li></ul>', [], "- a\n\n---\n\n- b"],
            'between lists' => ['<ul><li>a</li></ul><hr><ul><li>b</li></ul>', [], "- a\n\n---\n\n- b"],
            'in a div' => ['<div>a<hr>b</div>', [], "<div>a---\n\nb</div>"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('ruleIsThreeDashesOnALineOfItsOwnProvider')]
    public function testRuleIsThreeDashesOnALineOfItsOwn(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function textAtTheStartOfAnItemOrQuoteDoesNotStartAnotherBlockProvider(): array
    {
        return [
            'number at the start of an item' => ['<ul><li>1. a</li></ul>', [], '- 1\. a'],
            'dash at the start of an item' => ['<ul><li>- a</li></ul>', [], '- \- a'],
            'year at the start of an item' => ['<ul><li>1986. a</li></ul>', [], '- 1986\. a'],
            'rule at the start of an item' => ['<ul><li>---</li></ul>', [], '- \---'],
            'number at the start of a quote' => ['<blockquote>1. a</blockquote>', [], '> 1\. a'],
            'number after a table in an item' => ['<ul><li><table><tr><td>k</td></tr></table>1. x</li></ul>', [], "- <table><tr><td>k</td></tr></table>\n    \n    1\\. x"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('textAtTheStartOfAnItemOrQuoteDoesNotStartAnotherBlockProvider')]
    public function testTextAtTheStartOfAnItemOrQuoteDoesNotStartAnotherBlock(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function blockAfterAnotherParagraphInAListProvider(): array
    {
        return [
            'list from 999 after a paragraph after an item' => ['<ol><li>a</li><p>p</p><ol start="999"><li>b</li></ol></ol>', [], "1. a\n\np\n\n999. b"],
            'paragraph after code' => ['<code>a</code><p>b</p>', [], "`a`\n\nb"],
            'heading after code' => ['<code>a</code><h3>b</h3>', [], "`a`\n\n### b"],
            'list from 0 after text' => ['a<ol start="0"><li>b</li></ol>', [], "a\n\n0. b"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('blockAfterAnotherParagraphInAListProvider')]
    public function testBlockAfterAnotherParagraphInAList(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function conditionGivesTheOutputOfUpstreamProvider(): array
    {
        return [
            'Element::unwrapDescendants()' => ['<i><h3><i>b', [], '*### *b** '],
            'Element::getLevelsInside()' => ['<b><li><br><br>a', [], '**1. a** '],
            'ParagraphConverter::convert()' => ['<p> -', [], ' \-'],
            'LinkConverter::convert()' => ['<a href="http://example.com/?a&amp;lt;b">http://example.com/?a&amp;lt;b', [], '[http://example.com/?a&amp;lt;b](http://example.com/?a&amp;lt;b)'],
            'LinkConverter::getPlainText()' => ['<a href="https://example.com/%2Afoo%2A">https://example.com/<em>foo', [], '[https://example.com/*foo*](https://example.com/%2Afoo%2A)'],
            'EmphasisConverter::convert()' => ['<b><br><br>', [], "  \n  "],
            'EmphasisConverter::convert() 2' => ['a<i>*', ['strip_tags' => true], 'a*\**'],
            'EmphasisConverter::convert() 3' => ['<b><hr>', [], '**---** '],
            'EmphasisConverter::withoutKeptBreaks()' => ['<b><br><br>', ['hard_break' => true], ''],
            'HardBreakConverter::convertInsideHeading()' => ['<h5><br><hr>', [], "#####   \n---"],
            'HardBreakConverter::convertInsideHeading() 2' => ['<h5><h2></h2><br>`', [], "##### \n  \n&#96;"],
            'HardBreakConverter::isEmpty()' => ['<h2><br><a>', [], "  \n<a></a>\n----------"],
            'HardBreakConverter::isEmpty() 2' => ['<h5><br><hr>', ['strip_tags' => true], "#####   \n---"],
            'HardBreakConverter::isEmpty() 3' => ['<h1><br><i>1', [], "  \n*1*\n======"],
            'HardBreakConverter::getEndOfPrecedingOutput()' => ['<h3><ol></ol><b><br></b>&gt;', [], "### \n  \n&gt;"],
            'HardBreakConverter::getEndOfPrecedingOutput() 2' => ['<b><br><u><br>', [], " **<u>  \n</u>**"],
            'HardBreakConverter::getNextOutput()' => ['<h2><br><!--x-->Bar', [], "  \nBar\n------"],
            'HardBreakConverter::getNextOutput() 2' => ['<b><h2>h</h2><br><table>', [], "**h\n-\n\n  \n<table></table>** "],
            'HardBreakConverter::getNextOutput() 3' => ['<h3><br><pre>', [], ''],
            'ListItemConverter::convert()' => ['<li><div></div><ul><li>', [], "1. <div></div>\n    \n    -"],
            'CodeConverter::convert()' => ['<table><code>~', ['strip_tags' => true], '`~`'],
            'CommentConverter::convert()' => ['a<!--b|c-->', ['preserve_comments' => true], 'a<!--b|c-->'],
            'TextConverter::convert()' => ['<td> #', [], '<td> #</td>'],
            'TextConverter::convert() 2' => ['<ul> <!-- a --><li>', [], '- '],
            'TextConverter::convert() 3' => ['<li><br>-<b>', [], '1. &#45;'],
            'TextConverter::needsWordSeparator()' => ["<p>\nx", [], 'x'],
            'TextConverter::mightStartLine() 2' => ['x<td>-', [], "x\n\n<td>&#45;</td>"],
            'TextConverter::mightStartHeading()' => ["/<del>\n#", [], '/<del> \#</del>'],
            'TextConverter::mightStartHeading() 2' => [']<!--a--> #', [], '\] #'],
            'TextConverter::startsItemOrQuote()' => ['<li>a<br>1.', [], "1. a  \n    1."],
            'TextConverter::isIndentationInList()' => ['<ul><b>a</b> <i>', [], '**a** '],
            'TextConverter::isOwnLineAfterBreak()' => ['<br>=<hr>', [], "  \n\\=\n\n---"],
            'HtmlConverter::convert()' => ['<code><td>', [], '`<td></td>`'],
            'HtmlConverter::convertChildren() 3' => ['<div><h2>-', [], "<div>-\n-\n\n</div>"],
            'HtmlConverter::convertChildren() 4' => ['<pre><code>&lt;td</code><b>', [], "```\n<td<b></b>\n```"],
            'HtmlConverter::convertChildren() 5' => ['<i><pre>+', ['italic_style' => ''], '<pre>&#43;</pre>'],
            'HtmlConverter::convertChildren() 7' => ['<style><br>', [], ''],
            'HtmlConverter::convertChildren() 8' => ['<h1><hr>{', [], "---\n\n{\n======"],
            'HtmlConverter::convertChildren() 9' => ['<h1><u><h2>#', [], "<u>\\#\n--\n\n</u>\n=============="],
            'HtmlConverter::convertChildren() 11' => ['<ins><ol>', [], "<ins>\n\n\n</ins>"],
            'HtmlConverter::needsSeparator()' => ['<pre>\<code>`', [], "```\n\\`\n```"],
            'HtmlConverter::isWhereMarkdownMightNotBeParsed()' => ['<td><pre>', ['strip_tags' => true], "```\n```"],
            'HtmlConverter::isKeptAsHtml()' => ['<a><ul><code>d', [], "<a><code>d</code>\n</a>"],
            'HtmlConverter::startsOnOwnLine()' => ['<article><textarea><pre>~</article><table><code>&gt;', ['strip_tags' => true], "<pre>&#126;</pre>\n<code>&#62;</code>"],
            'HtmlConverter::startsOnOwnLine() 2' => ['_<details><ul><li><br>- b', [], "\\_<details>- &#45; b\n\n</details>"],
            'HtmlConverter::getLeadingBlankLine()' => ['<br><li>', [], "  \n\n1. "],
            'HtmlConverter::getLeadingBlankLine() 2' => ['<ul><li><a><pre></a><ul>x', [], "- <a></a>\n    \n    x"],
            'HtmlConverter::isTableRows()' => ['<table>k</table><p>a', ['strip_tags' => true], "k\n\na"],
            'HtmlConverter::endsOnBlankLine()' => ['<i><div></div><hr><code>a', [], "*<div></div>---\n\n<code>a</code>*"],
            'RawHtml::putsContentsInline()' => ['<td><ol>', [], "<td>\n\n\n</td>"],
            'RawHtml::putsContentsInline() 2' => ['<li>/<p>c', [], '1. /c'],
            'LineStart::endsInDashes()' => ['<dl><b>-', ['bold_style' => ''], '<dl>-</dl>'],
            'LineStart::endsInDashes() 2' => ['<i><li>', ['italic_style' => ''], '1. '],
            'EmphasisNeighbors::allowDelimiters()' => ['a<b>!', ['bold_style' => ''], 'a!'],
            'EmphasisNeighbors::allowDelimiters() 2' => ['c_d<b> &lt;', [], 'c\_d **&lt;**'],
            'EmphasisNeighbors::allowDelimiters() 3' => ['a<b>b', ['bold_style' => '__'], 'a<b>b</b>'],
            'EmphasisNeighbors::getCharacterBefore()' => ['x<my_tag><my_tag><my_tag><my_tag><my_tag><my_tag><my_tag><my_tag><my_tag><my_tag><b>.', [], 'x**.**'],
            'EmphasisNeighbors::getCharacterBefore() 2' => ['a<x-y><i>[', [], 'a<x-y>*\[*</x-y>'],
            'EmphasisNeighbors::getCharacterAfter()' => ['<h1><i>*</h1>l', [], "*\\**\n====\n\nl"],
            'EmphasisNeighbors::getFirstCharacter()' => ['<i>*</i><pre></pre>c', ['remove_nodes' => 'pre'], '<i>\*</i>c'],
            'EmphasisNeighbors::getFirstCharacter() 2' => ['<b>:</b><!-- keep -->text', ['preserve_comments' => ['keep']], "**:**<!-- keep -->\n\ntext"],
            'EmphasisNeighbors::getFirstCharacter() 3' => ['<i>*</i><code>&gt;</code>b', [], '*\**`>`b'],
            'EmphasisNeighbors::getFirstCharacter() 4' => ['<i>*</i><img>a', [], '*\**![]()a'],
            'EmphasisNeighbors::getFirstCharacter() 5' => ['<i>!</i><b><img>1', [], '*!***![]()1**'],
            'EmphasisNeighbors::getFirstCharacter() 6' => ['<i>&gt;</i><b>b', ['bold_style' => '__'], '*&gt;*__b__'],
            'EmphasisNeighbors::isEmptyCode()' => ['<b>:</b><code><i></code>text', [], '**:**`<i></i>`text'],
            'EmphasisNeighbors::getDelimiterOf()' => ['foo<a><em>(', [], 'foo<a>*(*</a>'],
            'EmphasisNeighbors::getDelimiterOf() 2' => ['<b>:</b><em>text', ['italic_style' => '_'], '**:**_text_'],
            'EmphasisNeighbors::getDelimiterOf() 3' => ['a<b><i>*', ['bold_style' => '__'], 'a<b>*\**</b>'],
            'EmphasisNeighbors::getDelimiterOf() 4' => ['<i>*</i><b>b', ['bold_style' => ''], '<i>\*</i>b'],
            'EmphasisNeighbors::getDelimiterOf() 5' => ['<b>:</b><x-y>b', [], '**:**<x-y>b</x-y>'],
            'NoBreakSpaces::rtrim()' => ['é                                                                                     ', [], 'é'],
            'NoBreakSpaces::rtrim() 2' => ['a                                                                                       ', [], 'a'],
            'PrecedingMarkdown::getEndOfWord()' => ['://<br><code>c', [], "://  \n`c`"],
            'PrecedingMarkdown::getEndOfWord() 2' => ['://<a href="u"><ul></ul><code>c', [], '://[<code>c</code>](u)'],
            'PrecedingMarkdown::getEndOfWord() 3' => ['://<a>x <code>&gt;', [], '://<a>x `>`</a>'],
            'LinkConverter::keepInOneParagraph()' => ['<a href="u"><br>', [], '[  ](u)'],
            'LinkConverter::keepInOneParagraph() 2' => ['<h1><a href="u">&gt;<ol><br>a', ['header_style' => 'atx'], '# [&gt;<br>a](u)'],
            'CommentConverter::convert() 2' => ['a<!-- wp:a {"b":[1]} -->', ['preserve_comments' => true], 'a<!-- wp:a {"b":[1]} -->'],
            'TextConverter::withoutNestedLinks()' => ['<a href="u"><b>[]</b>Report', [], '[<b>\[\]</b>Report](u)'],
            'HtmlConverter::convertChildren() 12' => ['a<label><code>&lt;', [], 'a<label>`<`</label>'],
            'HtmlConverter::convertChildren() 13' => ['<div><b><h1><pre>/', [], "<div>**<pre>&#47;</pre>\n================** </div>"],
            'HtmlConverter::convertChildren() 14' => ['<tt><pre>', [], '<tt></tt>'],
            'HtmlConverter::convertChildren() 15' => ['<del><hr></del><hr>', [], "<del>---\n\n</del>---"],
            'HtmlConverter::convertChildren() 16' => ['<ol><li><div></div>u</li><p>p', [], "1. <div></div>\n    \n    u\np"],
            'HtmlConverter::convertChildren() 17' => ['<ul><li><style><li></li><hr>', [], "- \n---"],
            'HtmlConverter::convertChildren() 18' => ['<li></li><ul><x-foo></x-foo><li><pre>&lt;<li><pre>', [], "1. \n\n<wbr><x-foo></x-foo>\n\n-   ```\n    <\n    ```\n-   ```\n    ```"],
            'HtmlConverter::convertChildren() 19' => ['<ol>b<li><ol><li><x-foo></li></li><code><li>', [], "b\n\n2. 1. <x-foo></x-foo>\n<code>&#60;li&#62;&#60;&#47;li&#62;</code>"],
            'HtmlConverter::convertChildren() 20' => ['<ol><li><li><details>k<hr></li><li><pre>', [], "1. \n2. <details>k---\n    \n    </details>\n3. "],
            'HtmlConverter::mightBeTrimmed()' => ['<style></style><pre>', [], "<style></style>\n</head><body>\n\n```\n```"],
            'HtmlConverter::addDelimiters()' => ['<h1><pre><code>[</pre>]:', [], "<pre>&#91;</pre>\n\\]:\n===================="],
            'HtmlConverter::addDelimiters() 2' => ['<li></li><pre></pre><code>a', [], "1. \n\n```\n```\n\n`a`"],
            'HtmlConverter::addDelimiters() 3' => ['<ol><li><li><style>k</ol><code>-', [], "1. \n2. <style>k</style>\n\n`-`"],
            'HtmlConverter::addDelimiters() 4' => ['a<code>~', [], 'a`~`'],
            'HtmlConverter::addDelimiters() 5' => ['<b><code>_</b><code>_', [], '**`_`**`_`'],
            'HtmlConverter::isFollowedOnLine()' => ["<p><svg></svg>\n<pre>", [], "<svg></svg>\n\n```\n```"],
            'HtmlConverter::isDirectlyInsideBlock()' => ['<samp><p>y</p><!--a-->', ['preserve_comments' => true], "<samp>y\n\n<!--a--></samp>"],
            'HtmlConverter::mightStartLine()' => ['<i><button><a href="mailto:a@b.cz">a@b.cz', ['bold_style' => ''], '*<button><a@b.cz></button>*'],
            'HtmlConverter::startsLine()' => ['/<em><a href="u"></a>]:', [], '/*[](u)\]:*'],
            'PrecedingMarkdown::isFirstOnLine()' => ['<x-foo>+<section>', [], '<x-foo>+<section></section></x-foo>'],
            'HardBreakConverter::convertInsideHeading() break kept before a break' => ['<h3><br><br><div', [], "###   \n  \n<div></div>"],
            'HardBreakConverter::convertInsideHeading() break after an empty heading' => ['<blockquote><h1><h3></h3><br><br>#', [], "> # \n> <br><br>\\#"],
            'HardBreakConverter::isEmpty() removed element' => ['<h3><br><style', ['remove_nodes' => 'style'], ''],
            'HardBreakConverter::isEmpty() kept element' => ['<h2><br><o', [], "  \n<o></o>\n----------"],
            'HardBreakConverter::isEmpty() empty emphasis' => ['<h2>a<br><i><p', [], "a  \n---"],
            'HardBreakConverter::isEmpty() stripped element with content' => ['<h3><br><style><', ['strip_tags' => true], '### <br>&lt;'],
            'HardBreakConverter::isEmpty() last element within the limit' => ['<h1><br><br>' . str_repeat('<b>', 99), [], ''],
            'HardBreakConverter::isEmpty() first element over the limit' => ['<h1><br><br>' . str_repeat('<b>', 100), [], "  \n======"],
            'HardBreakConverter::getEndOfPrecedingOutput() link' => ['<b><h2></h2><a><br', ['strip_tags' => true], "**<a>  \n</a>**"],
            'HardBreakConverter::getEndOfPrecedingOutput() last sibling within the limit' => ['<h3>' . str_repeat('<!---->', 100) . '<br>a', [], '### <br>a'],
            'HardBreakConverter::getEndOfPrecedingOutput() first sibling over the limit' => ['<h3>' . str_repeat('<!---->', 101) . '<br>a', [], "###   \na"],
            'HardBreakConverter::getNextOutput() break after a kept element' => ['<i><s><br></i><br', [], "*<s>  \n</s>*  "],
            'TextConverter::withoutNestedLinks() bracket inside of the text' => ['<a>[<a>!<b>a[', [], '<a>\\[</a><a>!**a\\[**</a>'],
            'HtmlConverter::convertChildren() break after a kept block in a heading' => ['<h1><textarea></textarea><br><s.', [], "<textarea></textarea>\n\n" . str_repeat('=', 26)],
            'HtmlConverter::convertChildren() bracket in code outside of a link' => ['<pre>!<code>[', [], "```\n![\n```"],
            'HtmlConverter::needsSeparator() tag after unread paragraphs' => [str_repeat('<p>', 102) . '<t>', [], ' <t></t>'],
            'HtmlConverter::isInsideKeptTag() body' => ['></body><ul><body><h2></h2><div', [], "&gt;\n\n<body>\n<div></div>\n\n</body>"],
            'EmphasisNeighbors::getCharacterBefore() last sibling within the limit' => ['a' . str_repeat('<!---->', 90) . '<b>&gt;</b>', [], 'a<b>&gt;</b>'],
            'EmphasisNeighbors::getCharacterBefore() first sibling over the limit' => ['a' . str_repeat('<!---->', 91) . '<b>&gt;</b>', [], 'a**&gt;**'],
            'EmphasisNeighbors::getCharacterBefore() removed text' => ['b<script><b</script><b>`', [], 'b<b>&#96;</b>'],
            'EmphasisNeighbors::getCharacterAfter() last level within the limit' => ['<em>&gt;</em>' . str_repeat('<b>', 89) . 'w', [], '<em>&gt;</em>**w**'],
            'EmphasisNeighbors::getCharacterAfter() first level over the limit' => ['<em>&gt;</em>' . str_repeat('<b>', 90) . 'w', [], '*&gt;***w**'],
            'EmphasisNeighbors::getFirstCharacter() last sibling within the limit' => ['<b>&gt;</b>' . str_repeat('<!---->', 89) . 'a', [], '<b>&gt;</b>a'],
            'EmphasisNeighbors::getFirstCharacter() first sibling over the limit' => ['<b>&gt;</b>' . str_repeat('<!---->', 90) . 'a', [], '**&gt;**a'],
            'EmphasisNeighbors::getDelimiterOf() strong' => ['<strong><em>></strong>a', ['bold_style' => '__'], '<strong>*&gt;*</strong>a'],
            'PrecedingMarkdown::getEndOfInlineContent() last sibling within the limit' => ['&gt;' . str_repeat('<span></span>', 100) . "\n&lt;", ['strip_tags' => true], '&gt; &lt;'],
            'PrecedingMarkdown::getEndOfInlineContent() first sibling over the limit' => ['&gt;' . str_repeat('<span></span>', 101) . "\n&lt;", ['strip_tags' => true], '&gt;&lt;'],
            'PrecedingMarkdown::isInFirstRow()' => ['<table>><code>|<n>`&lt;img src=x onerror=a&gt;', ['strip_tags' => true], '&gt;<code>&#124;&#60;n&#62;&#96;&#60;img src&#61;x onerror&#61;a&#62;&#60;&#47;n&#62;</code>'],
            'HtmlConverter::convertChildren() $isList' => ['<li><g></li><li></li><h2><code><a f="`&lt;img src=x onerror=a&gt;">', [], "1. <g></g>\n\n2. \n\n<code>&#60;a f&#61;&#34;&#96;&#60;img src&#61;x onerror&#61;a&#62;&#34;&#62;&#60;&#47;a&#62;</code>\n" . str_repeat('-', 80)],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('conditionGivesTheOutputOfUpstreamProvider')]
    public function testConditionGivesTheOutputOfUpstream(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function controlCodeIsKeptApartFromEarlierDelimitersProvider(): array
    {
        return [
            'underscore before a URL' => ['<p>_c http://a.b/ <code>_</code></p>', [], '\_c http://a.b/ `_`'],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('controlCodeIsKeptApartFromEarlierDelimitersProvider')]
    public function testControlCodeIsKeptApartFromEarlierDelimiters(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function controlCodeIsKeptApartFromEarlierDelimitersNextToAKeptScriptProvider(): array
    {
        return [
            'backtick in a script without an empty item' => ['<ol><li>a</li><li><script>`</script></li><li><code>b</code></li></ol>', [], "1. a\n2. <script>`</script>\n3. `b`"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('controlCodeIsKeptApartFromEarlierDelimitersNextToAKeptScriptProvider')]
    public function testControlCodeIsKeptApartFromEarlierDelimitersNextToAKeptScript(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertSame(1, self::countNodes(document: self::render(markdown: $expected), expression: '//script'));
        self::assertSame(0, self::countNodes(document: self::render(markdown: $expected), expression: '//*[@*[starts-with(name(), "on")]] | //*[starts-with(@href, "javascript:") or starts-with(@src, "javascript:")]'));
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function controlCodeAndTextStayInsideTheirLinkProvider(): array
    {
        return [
            'code with a bracket in a link without a destination' => ['<p>x <a name="u"><code>a]</code></a></p>', [], 'x <a name="u">`a]`</a>'],
            'unpaired bracket outside of a link' => ['<p>a] <a name="u">b]</a></p>', [], 'a\] <a name="u">b\]</a>'],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('controlCodeAndTextStayInsideTheirLinkProvider')]
    public function testControlCodeAndTextStayInsideTheirLink(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function controlLineWithALinkIsNotTakenForALinkDefinitionProvider(): array
    {
        return [
            'colon after more comments than are looked at' => ['<p><a href="u">a</a> [0]' . str_repeat('<!---->', 150) . ': b</p>', [], '[a](u) \[0\]: b'],
            'pre before a colon' => ['[<ins><pre> </pre></ins>:', ['strip_tags' => true], '\[<pre> </pre>:'],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('controlLineWithALinkIsNotTakenForALinkDefinitionProvider')]
    public function testControlLineWithALinkIsNotTakenForALinkDefinition(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function controlTextOfALinkStaysInOneParagraphProvider(): array
    {
        return [
            'heading in a link without a destination' => ['<a name="u"><h2>a</h2></a>', [], "<a name=\"u\">a\n-\n\n</a>"],
            'line break in an underlined heading' => ['<h2><a href="u">a<br>b</a></h2>', [], "[a  \nb](u)\n----------"],
            'continuation line with a pipe' => ['<a href="u">a<br>|b</a>', [], "[a  \n\\|b](u)"],
            'continuation line with a quote marker' => ['<a href="u">a<br>&gt;b</a>', [], "[a  \n&gt;b](u)"],
            'closing tag on a continuation line' => ['<a href="a b"><del><br></del></a>', [], "[<del>  \n</del>](a%20b)"],
            'empty list in a tag without a destination' => ['<a><u><ol></ol></u></a>', [], "<a><u>\n</u></a>"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('controlTextOfALinkStaysInOneParagraphProvider')]
    public function testControlTextOfALinkStaysInOneParagraph(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function controlTextOfALinkStaysInOneParagraphNextToAKeptScriptProvider(): array
    {
        return [
            'script on one line' => ['<a href="u">a<script>b</script></a>', [], '[a<script>b</script>](u)'],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('controlTextOfALinkStaysInOneParagraphNextToAKeptScriptProvider')]
    public function testControlTextOfALinkStaysInOneParagraphNextToAKeptScript(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertSame(1, self::countNodes(document: self::render(markdown: $expected), expression: '//script'));
        self::assertSame(0, self::countNodes(document: self::render(markdown: $expected), expression: '//*[@*[starts-with(name(), "on")]] | //*[starts-with(@href, "javascript:") or starts-with(@src, "javascript:")]'));
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function controlCodeAfterATagInsideOfALineStaysMarkdownProvider(): array
    {
        return [
            'after a label in emphasis' => ['<p><b><label>b</label></b> <code>c</code></p>', [], '**<label>b</label>** `c`'],
            'after a label in a link' => ['<p><a href="u"><label>b</label></a> <code>c</code></p>', [], '[<label>b</label>](u) `c`'],
            'after a label in a heading' => ['<h3><label>b</label> <code>c</code></h3>', [], '### <label>b</label> `c`'],
            'after a span' => ['<p><span>a</span> <code>b</code></p>', [], '<span>a</span> `b`'],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('controlCodeAfterATagInsideOfALineStaysMarkdownProvider')]
    public function testControlCodeAfterATagInsideOfALineStaysMarkdown(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function controlCodeAfterATagKeptAsHtmlIsKeptAsHtmlProvider(): array
    {
        return [
            'after a div and a line break' => ['<div>a</div><br><code>b</code>', [], "<div>a</div>  \n<code>b</code>"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('controlCodeAfterATagKeptAsHtmlIsKeptAsHtmlProvider')]
    public function testControlCodeAfterATagKeptAsHtmlIsKeptAsHtml(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function controlCodeBlockCanBeReadByEveryParserProvider(): array
    {
        return [
            'name with a dash' => ['<pre><code class="language-objective-c">a</code></pre>', [], "```objective-c\na\n```"],
            'two backticks on a line' => ["<pre>a\n``\nb</pre>", [], "```\na\n``\nb\n```"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('controlCodeBlockCanBeReadByEveryParserProvider')]
    public function testControlCodeBlockCanBeReadByEveryParser(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function controlWhatNeedsNoProtectionStaysMarkdownProvider(): array
    {
        return [
            'code with a destination outside of a link' => ['<code>](b)</code>', [], '`](b)`'],
            'unpaired bracket after an image with a tilde' => ['<p><img src="u" alt="~">] (b)</p>', [], '![~](u)\] (b)'],
            'item after a paragraph after an empty item' => ['<ul><li></li></ul><p>~a</p><ul><li>b</li><li><code>~</code></li></ul>', [], "- \n\n~a\n\n- b\n- `~`"],
            'code after a style which is left out' => ['<br><style>`</style><code>b</code>', ['preserve_comments' => true], "  \n`b`"],
            'pre after an item with a label in a quote' => ['<blockquote><li><label>a</label></li><pre>b</pre></blockquote>', [], "> 1. <label>a</label>\n> \n> ```\n> b\n> ```"],
            'underscore in bold text' => ['<p><b>_</b><code>_</code></p>', [], '**\_**`_`'],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('controlWhatNeedsNoProtectionStaysMarkdownProvider')]
    public function testControlWhatNeedsNoProtectionStaysMarkdown(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function controlCodeWhichMightBeMisreadIsKeptAsHtmlProvider(): array
    {
        return [
            'pre in a link without a destination' => ['<a name="u"><pre>a</pre></a>', [], '<a name="u"><pre>a</pre></a>'],
            'custom element after an empty head' => ['<html><head></head><body><x-y>a</x-y><code>b</code></body></html>', [], '</head><body><x-y>a</x-y><code>b</code>'],
            'underscore after a URL without a scheme and a dot' => ['<p>www.a.<code>_</code></p>', [], 'www.a.<code>&#95;</code>'],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('controlCodeWhichMightBeMisreadIsKeptAsHtmlProvider')]
    public function testControlCodeWhichMightBeMisreadIsKeptAsHtml(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function controlHeadingStyleIsKeptProvider(): array
    {
        return [
            'h1 with ATX headings' => ['<h1>a</h1>', ['header_style' => 'atx'], '# a'],
            'h1 in a quote' => ['<blockquote><h1>a</h1></blockquote>', [], '> # a'],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('controlHeadingStyleIsKeptProvider')]
    public function testControlHeadingStyleIsKept(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function controlEmphasisInNestedQuotesProvider(): array
    {
        return [
            '32 quotes around a list in bold text' => ['<blockquote><blockquote><blockquote><blockquote><blockquote><blockquote><blockquote><blockquote><blockquote><blockquote><blockquote><blockquote><blockquote><blockquote><blockquote><blockquote><blockquote><blockquote><blockquote><blockquote><blockquote><blockquote><blockquote><blockquote><blockquote><blockquote><blockquote><blockquote><blockquote><blockquote><blockquote><blockquote><b><ul><li>a<br>b</li></ul></b>', [], "> > > > > > > > > > > > > > > > > > > > > > > > > > > > > > > > **- a  \n> > > > > > > > > > > > > > > > > > > > > > > > > > > > > > > > b**"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('controlEmphasisInNestedQuotesProvider')]
    public function testControlEmphasisInNestedQuotes(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function controlTextAtTheStartOfAnItemOrQuoteDoesNotStartAnotherBlockProvider(): array
    {
        return [
            'quote sign at the start of an item' => ['<ul><li>&gt; a</li></ul>', [], '- &gt; a'],
            'underscores at the start of an item' => ['<ul><li>___</li></ul>', [], '- \_\_\_'],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('controlTextAtTheStartOfAnItemOrQuoteDoesNotStartAnotherBlockProvider')]
    public function testControlTextAtTheStartOfAnItemOrQuoteDoesNotStartAnotherBlock(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function codeBlockAfterARuleInAListItemProvider(): array
    {
        return [
            'pre with a tag after a rule in an item' => ['<ul><li><hr><pre>&lt;div&gt;&lt;img src=x onerror=a&gt;&lt;/div&gt;</pre></li><li><div>k</div></li></ul>', [], "- ---\n    \n    ```\n    <div><img src=x onerror=a></div>\n    ```\n- <div>k</div>"],
            'pre with a tag after a rule in an item of a list before a rule' => ['<ul><li><hr><pre>&lt;div&gt;&lt;img src=x onerror=a&gt;&lt;/div&gt;</pre></li><li><div>k</div></li></ul><ul><li><br></li></ul><hr>', [], "- ---\n    \n    ```\n    <div><img src=x onerror=a></div>\n    ```\n- <div>k</div>\n\n- \n\n---"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('codeBlockAfterARuleInAListItemProvider')]
    public function testCodeBlockAfterARuleInAListItemIsStillCode(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function codeBlockInAListItemProvider(): array
    {
        return [
            'pre after an item with a div' => ["<ul><li>t <div>k</div> u</li><li><pre>a\n\n&lt;img src=x onerror=a&gt;</pre></li></ul>", [], "- t <div>k</div> u\n-   ```\n    a\n    \n    <img src=x onerror=a>\n    ```"],
            'pre after an item with a table' => ["<ul><li>t <table><tr><td>k</td></tr></table> u</li><li><pre>a\n\n&lt;img src=x onerror=a&gt;</pre></li></ul>", [], "- t <table><tr><td>k</td></tr></table>\n    \n     u\n-   ```\n    a\n    \n    <img src=x onerror=a>\n    ```"],
            'pre after an item with a pre kept as HTML' => ["<ul><li><pre>k\n```</pre></li><li><pre>a\n\n&lt;img src=x onerror=a&gt;</pre></li></ul>", ['strip_tags' => true], "- <wbr><pre><code>k&#10;&#96;&#96;&#96;&#10;</code></pre>\n-   ```\n    a\n    \n    <img src=x onerror=a>\n    ```"],
            'pre with a tag at the start of an item' => ['<ul><li><pre>&lt;div&gt;&lt;img src=x onerror=a&gt;&lt;/div&gt;</pre></li></ul>', [], "-   ```\n    <div><img src=x onerror=a></div>\n    ```"],
            'pre with a tag in a numbered item' => ["<ol><li>t <div>k</div> u</li><li><pre>a\n\n&lt;img src=x onerror=a&gt;</pre></li></ol>", [], "1. t <div>k</div> u\n2.  ```\n    a\n    \n    <img src=x onerror=a>\n    ```"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('codeBlockInAListItemProvider')]
    public function testCodeBlockStaysInItsListItem(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('codeBlockInAListItemProvider')]
    #[\PHPUnit\Framework\Attributes\DataProvider('codeBlockAfterARuleInAListItemProvider')]
    public function testCodeBlockInAListItemStaysCodeInMarkdownExtra(string $html, array $options): void
    {
        self::assertMarkdownExtraShowsTheImageAsCode(markdown: self::convert(html: $html, options: $options));
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('fenceProvider')]
    public function testFenceOfACustomConverterInAListItemStaysCodeInMarkdownExtra(string $tag): void
    {
        $htmlConverter = new \League\HTMLToMarkdown\HtmlConverter();
        $htmlConverter->getEnvironment()->addConverter(new class () implements \League\HTMLToMarkdown\Converter\ConverterInterface {
            public function convert(\League\HTMLToMarkdown\ElementInterface $element): string
            {
                return "\n\n```\na\n\n<img src=x onerror=a>\n```\n\n";
            }

            public function getSupportedTags(): array
            {
                return ['x-code'];
            }
        });

        $markdown = $htmlConverter->convert('<ul><li>t ' . $tag . '</li><li><x-code></x-code></li></ul>');

        self::assertStringEndsWith("\n-   ```\n    a\n    \n    <img src=x onerror=a>\n    ```", $markdown);
        self::assertMarkdownExtraShowsTheImageAsCode(markdown: $markdown);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function fenceProvider(): array
    {
        return [
            'after a div' => ['<div>k</div>'],
            'after a table' => ['<table><tr><td>k</td></tr></table>'],
        ];
    }

    /**
     * @return array<string, array{class-string, string, string}>
     */
    public static function codeInOtherParsersProvider(): array
    {
        return [
            'list at the start of an item after a number in cebe\markdown\GithubMarkdown' => [\cebe\markdown\GithubMarkdown::class, "<ol><li>1. a<ul><li><pre>a\n\n&lt;img src=x onerror=a&gt;</pre></li></ul></li></ol>", "1. 1\\. a\n    -   ```\n        a\n        \n        <img src=x onerror=a>\n        ```"],
            'list at the start of an item after a number in cebe\markdown\MarkdownExtra' => [\cebe\markdown\MarkdownExtra::class, "<ol><li>1. a<ul><li><pre>a\n\n&lt;img src=x onerror=a&gt;</pre></li></ul></li></ol>", "1. 1\\. a\n    -   ```\n        a\n        \n        <img src=x onerror=a>\n        ```"],
            'number after a table in cebe\markdown\GithubMarkdown' => [\cebe\markdown\GithubMarkdown::class, "<ul><li><table><tr><td>k</td></tr></table>1. x<ul><li><pre>1. a\n\n&lt;img src=x onerror=a&gt;</pre></li></ul></li></ul>", "- <table><tr><td>k</td></tr></table>\n    \n    1\\. x\n    -   ```\n        1. a\n        \n        <img src=x onerror=a>\n        ```"],
            'number after a table in cebe\markdown\MarkdownExtra' => [\cebe\markdown\MarkdownExtra::class, "<ul><li><table><tr><td>k</td></tr></table>1. x<ul><li><pre>1. a\n\n&lt;img src=x onerror=a&gt;</pre></li></ul></li></ul>", "- <table><tr><td>k</td></tr></table>\n    \n    1\\. x\n    -   ```\n        1. a\n        \n        <img src=x onerror=a>\n        ```"],
            'number after a div in cebe\markdown\GithubMarkdown' => [\cebe\markdown\GithubMarkdown::class, "<ul><li><div>k</div>1. x<ul><li><pre>1. a\n\n&lt;img src=x onerror=a&gt;</pre></li></ul></li></ul>", "- <div>k</div>\n    \n    1\\. x\n    -   ```\n        1. a\n        \n        <img src=x onerror=a>\n        ```"],
            'number after a div in cebe\markdown\MarkdownExtra' => [\cebe\markdown\MarkdownExtra::class, "<ul><li><div>k</div>1. x<ul><li><pre>1. a\n\n&lt;img src=x onerror=a&gt;</pre></li></ul></li></ul>", "- <div>k</div>\n    \n    1\\. x\n    -   ```\n        1. a\n        \n        <img src=x onerror=a>\n        ```"],
            'paragraph after code with a fence in cebe\markdown\Markdown' => [\cebe\markdown\Markdown::class, '<code>``` </code><p><code>` </code><code>&lt;img src=x onerror=a&gt;</code></p>', "` ```  `\n\n `` `  `` `<img src=x onerror=a>`"],
            'paragraph after code with a fence in cebe\markdown\GithubMarkdown' => [\cebe\markdown\GithubMarkdown::class, '<code>``` </code><p><code>` </code><code>&lt;img src=x onerror=a&gt;</code></p>', "` ```  `\n\n `` `  `` `<img src=x onerror=a>`"],
            'paragraph after code with a fence in cebe\markdown\MarkdownExtra' => [\cebe\markdown\MarkdownExtra::class, '<code>``` </code><p><code>` </code><code>&lt;img src=x onerror=a&gt;</code></p>', "` ```  `\n\n `` `  `` `<img src=x onerror=a>`"],
            'heading after code with a fence in cebe\markdown\Markdown' => [\cebe\markdown\Markdown::class, '<code>``` </code><h3><code>` </code><code>&lt;img src=x onerror=a&gt;</code></h3>', "` ```  `\n\n###  `` `  `` `<img src=x onerror=a>`"],
            'heading after code with a fence in cebe\markdown\GithubMarkdown' => [\cebe\markdown\GithubMarkdown::class, '<code>``` </code><h3><code>` </code><code>&lt;img src=x onerror=a&gt;</code></h3>', "` ```  `\n\n###  `` `  `` `<img src=x onerror=a>`"],
            'heading after code with a fence in cebe\markdown\MarkdownExtra' => [\cebe\markdown\MarkdownExtra::class, '<code>``` </code><h3><code>` </code><code>&lt;img src=x onerror=a&gt;</code></h3>', "` ```  `\n\n###  `` `  `` `<img src=x onerror=a>`"],
            'list from 999 after a paragraph in a list in Michelf\Markdown' => [\Michelf\Markdown::class, "<ol><li><pre></pre></li><p>p</p><ol start=\"999\"><li><pre>---\n&lt;img src=x onerror=a&gt;</pre></li></ol></ol>", "1.  ```\n    ```\n\np\n\n999. ```\n     ---\n     <img src=x onerror=a>\n     ```"],
            'list from 999 after a paragraph in a list in Michelf\MarkdownExtra' => [\Michelf\MarkdownExtra::class, "<ol><li><pre></pre></li><p>p</p><ol start=\"999\"><li><pre>---\n&lt;img src=x onerror=a&gt;</pre></li></ol></ol>", "1.  ```\n    ```\n\np\n\n999. ```\n     ---\n     <img src=x onerror=a>\n     ```"],
            'no-break space before a dash in Michelf\Markdown' => [\Michelf\Markdown::class, "<pre></pre>&nbsp;- a<ul><li><pre>---\n&lt;img src=x onerror=a&gt;</pre></li></ul>", "```\n```\n\n - a\n\n-   ```\n    ---\n    <img src=x onerror=a>\n    ```"],
            'no-break space before a dash in Michelf\MarkdownExtra' => [\Michelf\MarkdownExtra::class, "<pre></pre>&nbsp;- a<ul><li><pre>---\n&lt;img src=x onerror=a&gt;</pre></li></ul>", "```\n```\n\n - a\n\n-   ```\n    ---\n    <img src=x onerror=a>\n    ```"],
            'numbered list after text in an item in cebe\markdown\Markdown' => [\cebe\markdown\Markdown::class, "<ul><li>a<ol><li><pre>a\n\n&lt;img src=x onerror=a&gt;</pre></li></ol></li></ul>", "- a\n    1.  ```\n        a\n        \n        <img src=x onerror=a>\n        ```"],
            'list from 0 in cebe\markdown\Markdown' => [\cebe\markdown\Markdown::class, '<ol start="0"><li><pre>* &lt;img src=x onerror=a&gt;</pre></li></ol>', "0.  ```\n    * <img src=x onerror=a>\n    ```"],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('codeInOtherParsersProvider')]
    public function testCodeStaysCodeInOtherParsers(string $parser, string $html, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);

        if (!class_exists($parser)) {
            self::markTestSkipped($parser . ' is not installed.');
        }

        $instance = new $parser();
        $rendered = method_exists($instance, 'parse') ? $instance->parse($expected) : $instance->transform($expected);

        self::assertStringNotContainsString('<img', $rendered);
        self::assertStringContainsString('&lt;img src=x onerror=a&gt;', $rendered);
    }

    private static function assertMarkdownExtraShowsTheImageAsCode(string $markdown): void
    {
        if (!class_exists(\Michelf\MarkdownExtra::class)) {
            self::markTestSkipped('michelf/php-markdown is not installed.');
        }

        $html = \Michelf\MarkdownExtra::defaultTransform($markdown);

        self::assertStringNotContainsString('<img', $html);
        self::assertMatchesRegularExpression('~<code>[^<]*&lt;img src=x onerror=a&gt;[^<]*</code>~', $html);
    }
}
