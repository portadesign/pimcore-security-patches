<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests\ThirdParty;

/**
 * Selected from the tests of thephpleague/html-to-markdown 5.2.11 (SPDX-License-Identifier: MIT): inputs, options
 * and expectations unchanged, without the rows for TableConverter and strip_placeholder_links, which 4.10.0 lacks.
 *
 * The MIT License (MIT)
 *
 * Copyright (c) 2015 Colin O'Dell
 *
 * Originally created by Nick Cernis
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy of
 * this software and associated documentation files (the "Software"), to deal in
 * the Software without restriction, including without limitation the rights to
 * use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of
 * the Software, and to permit persons to whom the Software is furnished to do so,
 * subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS
 * FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR
 * COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER
 * IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
 * CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
 */
#[\PHPUnit\Framework\Attributes\Group('GHSA-pgg8-xfc5-wqqr')]
final class HtmlToMarkdownCodeAndLinkTextUpstreamTest extends \PHPUnit\Framework\TestCase
{
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\HtmlToMarkdownRendering;

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function codeStartingWithATagIsStillFencedProvider(): array
    {
        return [
            '#1' => ['<div>a<pre><code>&lt;!-- x --&gt;</code></pre></div>', [], "<div>a\n\n<pre>&#60;&#33;&#45;&#45; x &#45;&#45;&#62;</pre>\n\n</div>"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('codeStartingWithATagIsStillFencedProvider')]
    public function testCodeStartingWithATagIsStillFenced(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function codeBlockWithAFenceOnALineIsKeptAsHtmlProvider(): array
    {
        return [
            '#1' => ["<pre>```\n&lt;b&gt;</pre>", [], '<pre><code>&#96;&#96;&#96;&#10;&#60;b&#62;&#10;</code></pre>'],
            '#2' => ["<pre><code>```\n&lt;b&gt;</code></pre>", [], '<pre><code>&#96;&#96;&#96;&#10;&#60;b&#62;&#10;</code></pre>'],
            '#3' => ["<pre><code class=\"language-php\">a\n```\n&lt;b&gt;\n</code></pre>", [], '<pre><code class="language-php">a&#10;&#96;&#96;&#96;&#10;&#60;b&#62;&#10;</code></pre>'],
            '#4' => ["<ul><li>x<pre><code class=\"language-php\">a\n```\n&lt;b&gt;</code></pre></li></ul>", [], "- x\n    \n    <wbr><pre><code class=\"language-php\">a&#10;&#96;&#96;&#96;&#10;&#60;b&#62;&#10;</code></pre>"],
            '#5' => ["<blockquote><pre><code class=\"language-php\">a\n```\n&lt;b&gt;</code></pre></blockquote>", [], '> <pre><code class="language-php">a&#10;&#96;&#96;&#96;&#10;&#60;b&#62;&#10;</code></pre>'],
            '#6' => ["<pre>`````\n&lt;b&gt;</pre>", [], '<pre><code>&#96;&#96;&#96;&#96;&#96;&#10;&#60;b&#62;&#10;</code></pre>'],
            '#7' => ["<pre>   ```\n&lt;b&gt;</pre>", [], '<pre><code>   &#96;&#96;&#96;&#10;&#60;b&#62;&#10;</code></pre>'],
            '#8' => ["<pre>        ```\n&lt;b&gt;</pre>", [], '<pre><code>        &#96;&#96;&#96;&#10;&#60;b&#62;&#10;</code></pre>'],
            '#9' => ["<pre>\t```\n&lt;b&gt;</pre>", [], '<pre><code>&#9;&#96;&#96;&#96;&#10;&#60;b&#62;&#10;</code></pre>'],
            '#10' => ["<pre>``` \t\n&lt;b&gt;</pre>", [], '<pre><code>&#96;&#96;&#96; &#9;&#10;&#60;b&#62;&#10;</code></pre>'],
            '#11' => ["<pre><code class=\"language-php\">a\n`````\n&lt;b&gt;\n</code></pre>", [], '<pre><code class="language-php">a&#10;&#96;&#96;&#96;&#96;&#96;&#10;&#60;b&#62;&#10;</code></pre>'],
            '#12' => ["<pre><code class=\"language-php\">a\n   ```\n&lt;b&gt;\n</code></pre>", [], '<pre><code class="language-php">a&#10;   &#96;&#96;&#96;&#10;&#60;b&#62;&#10;</code></pre>'],
            '#13' => ["<pre><code class=\"language-php\">a\n        ```\n&lt;b&gt;\n</code></pre>", [], '<pre><code class="language-php">a&#10;        &#96;&#96;&#96;&#10;&#60;b&#62;&#10;</code></pre>'],
            '#14' => ["<pre><code class=\"language-php\">a\n\t```\n&lt;b&gt;\n</code></pre>", [], '<pre><code class="language-php">a&#10;&#9;&#96;&#96;&#96;&#10;&#60;b&#62;&#10;</code></pre>'],
            '#15' => ["<pre><code class=\"language-php\">a\n``` \t\n&lt;b&gt;\n</code></pre>", [], '<pre><code class="language-php">a&#10;&#96;&#96;&#96; &#9;&#10;&#60;b&#62;&#10;</code></pre>'],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('codeBlockWithAFenceOnALineIsKeptAsHtmlProvider')]
    public function testCodeBlockWithAFenceOnALineIsKeptAsHtml(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function codeBlockKeptAsHtmlForAFenceInItProvider(): array
    {
        return [
            '#1' => ["<pre>a\n```</pre><p><code>&lt;b&gt;</code></p>", [], "<pre><code>a&#10;&#96;&#96;&#96;&#10;</code></pre>\n\n`<b>`"],
            '#2' => ["<pre><code class=\"language-c++\">```\na\n```</code></pre>", [], '<pre><code class="language-cpp">&#96;&#96;&#96;&#10;a&#10;&#96;&#96;&#96;&#10;</code></pre>'],
            '#3' => ["<pre>```\na\n```\n&lt;b&gt;\n```\nb\n```</pre>", [], '<pre><code>&#96;&#96;&#96;&#10;a&#10;&#96;&#96;&#96;&#10;&#60;b&#62;&#10;&#96;&#96;&#96;&#10;b&#10;&#96;&#96;&#96;&#10;</code></pre>'],
            '#4' => ["<pre>a\n\tb\n```</pre>", [], '<pre><code>a&#10;&#9;b&#10;&#96;&#96;&#96;&#10;</code></pre>'],
            '#5' => ['<ul><li><pre>```</pre></li><li><code>&lt;b&gt;</code></li></ul>', [], "- <wbr><pre><code>&#96;&#96;&#96;&#10;</code></pre>\n- `<b>`"],
            '#6' => ['<ul><li>a</li><li> <pre>```</pre></li></ul>', [], "- a\n- <wbr><pre><code>&#96;&#96;&#96;&#10;</code></pre>"],
            '#7' => ['<ul><li><blockquote><pre>```</pre></blockquote></li></ul>', [], '- > <wbr><pre><code>&#96;&#96;&#96;&#10;</code></pre>'],
            '#8' => ['<ul><li>x<pre>```</pre></li><li>a</li></ul>', [], "- x\n    \n    <wbr><pre><code>&#96;&#96;&#96;&#10;</code></pre>\n- a"],
            '#9' => ['<ul><li><blockquote><p>x</p><pre>```</pre></blockquote></li></ul>', [], "- > x\n    > \n    > <wbr><pre><code>&#96;&#96;&#96;&#10;</code></pre>"],
            '#10' => ["<pre>````php\n```\na\n````</pre>", [], '<pre><code class="language-php">&#96;&#96;&#96;&#10;a&#10;</code></pre>'],
            '#11' => ["x<pre>\n\n```</pre>y", [], "x\n\n<pre><code>&#10;&#96;&#96;&#96;&#10;</code></pre>\n\ny"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('codeBlockKeptAsHtmlForAFenceInItProvider')]
    public function testCodeBlockKeptAsHtmlForAFenceInIt(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function preformatAlwaysStartsOnItsOwnLineProvider(): array
    {
        return [
            '#1' => ['<div><pre>&lt;script&gt;alert(1)&lt;/script&gt;</pre></div>', [], "<div>\n\n<pre>&#60;script&#62;alert&#40;1&#41;&#60;&#47;script&#62;</pre>\n\n</div>"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('preformatAlwaysStartsOnItsOwnLineProvider')]
    public function testPreformatAlwaysStartsOnItsOwnLine(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function codeInsideOfRawHtmlStaysAsHtmlProvider(): array
    {
        return [
            '#1' => ['<address>x</address><code>&lt;script&gt;alert(1)&lt;/script&gt;</code>', [], "<address>x</address>\n\n<code>&#60;script&#62;alert&#40;1&#41;&#60;&#47;script&#62;</code>"],
            '#2' => ['<!-- ` --><p><code>&lt;script&gt;alert(1)&lt;/script&gt;</code></p>', ['preserve_comments' => true], "<!-- &#96; -->\n\n<code>&#60;script&#62;alert&#40;1&#41;&#60;&#47;script&#62;</code>"],
            '#3' => ['<body class="home"><p>Use <code>&lt;script&gt;alert(1)&lt;/script&gt;</code></p></body>', [], '<wbr><body class="home">Use <code>&#60;script&#62;alert&#40;1&#41;&#60;&#47;script&#62;</code>'],
            '#4' => ['<html lang="en"><body><p>Use <code>&lt;script&gt;alert(1)&lt;/script&gt;</code></p></body></html>', [], '<wbr><html lang="en"><body>Use <code>&#60;script&#62;alert&#40;1&#41;&#60;&#47;script&#62;</code>'],
            '#5' => ["<p>a</p><style>b{}\n\nc{}</style><code>&lt;script&gt;alert(1)&lt;/script&gt;</code>", [], "a\n\n<style>b{}\n\nc{}</style>\n\n<code>&#60;script&#62;alert&#40;1&#41;&#60;&#47;script&#62;</code>"],
            '#6' => ["<!-- a\n\nb --><p><code>&lt;script&gt;alert(1)&lt;/script&gt;</code></p>", ['preserve_comments' => true], "<!-- a b -->\n\n<code>&#60;script&#62;alert&#40;1&#41;&#60;&#47;script&#62;</code>"],
            '#7' => ['<div><p>a</p><p>Use <code>foo()</code></p></div>', [], "<div>a\n\nUse <code>foo&#40;&#41;</code>\n\n</div>"],
            '#8' => ['<div><p>a</p><div>Use <code>foo()</code></div></div>', [], "<div>a\n\n<div>Use <code>foo&#40;&#41;</code></div>\n</div>"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('codeInsideOfRawHtmlStaysAsHtmlProvider')]
    public function testCodeInsideOfRawHtmlStaysAsHtml(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function codeInsideOfKeptBlocksStaysAsHtmlProvider(): array
    {
        return [
            'later paragraph' => ['<div><p>a</p><p><code>&lt;b&gt;</code> <a href="https://a.b">https://a.b</a></p></div>', [], "<div>a\n\n<code>&#60;b&#62;</code> <https://a.b>\n\n</div>"],
            'code block' => ['<details><p>a</p><pre>&lt;b&gt;</pre><p><b>c</b></p></details>', [], "<details>a\n\n<pre>&#60;b&#62;</pre>\n\n**c**\n\n</details>"],
            'language of a code block' => ['<div><pre><code class="a language-c++">&lt;b&gt;</code></pre></div>', [], "<div>\n\n<pre><code class=\"language-c++\">&#60;b&#62;</code></pre>\n\n</div>"],
            'language of a code block on lines of its own' => ["<div><pre>\n<code class=\"language-php\">a</code>\n</pre></div>", [], "<div>\n\n<pre><code class=\"language-php\">&#10;a&#10;</code></pre>\n\n</div>"],
            'custom element with blocks in it' => ['<x-y><p>a</p><p><code>&lt;b&gt;</code></p></x-y>', [], "<x-y>a\n\n<code>&#60;b&#62;</code>\n\n</x-y>"],
            'code block in an inline tag' => ['<ins><pre>&lt;b&gt;</pre></ins>', [], "<ins>\n\n<pre>&#60;b&#62;</pre>\n\n</ins>"],
            'inline tag which hides Markdown' => ['<p>a <video><code>&lt;b&gt;</code></video></p>', [], 'a <video><code>&#60;b&#62;</code></video>'],
            'after the block' => ['<div><p>a</p></div><p>b</p><p><code>&lt;c&gt;</code></p>', [], "<div>a\n\n</div>\n\nb\n\n`<c>`"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('codeInsideOfKeptBlocksStaysAsHtmlProvider')]
    public function testCodeInsideOfKeptBlocksStaysAsHtml(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function commentsHaveNoTagsOrLinksInThemProvider(): array
    {
        return [
            '#1' => ['<p><!--![--> <a href="u">a<!--]--></a></p>', ['preserve_comments' => true], '<!--!&#91;--> [a<!--&#93;-->](u)'],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('commentsHaveNoTagsOrLinksInThemProvider')]
    public function testCommentsHaveNoTagsOrLinksInThem(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function textAfterALinkIsNotALinkDefinitionProvider(): array
    {
        return [
            '#1' => ['<p><a href="u">[1]:<code>`</code></a></p>', [], '[\[1\]&#58;<code>&#96;</code>](u)'],
            '#2' => ['<p><a href="u">a</a> b[0]: <a href="v"><code>`</code></a></p>', [], '[a](u) b\[0\]&#58; [<code>&#96;</code>](v)'],
            '#3' => ['<p><a href="u">a</a> b[0]: c</p>', [], '[a](u) b\[0\]&#58; c'],
            '#4' => ['<p><a href="u">a</a> <code>b[0]: c</code></p>', [], '[a](u) <code>b&#91;0&#93;&#58; c</code>'],
            '#5' => ['<p><a href="u">a</a> <span>[0]</span><span>: b</span></p>', ['strip_tags' => true], '[a](u) \[0\]&#58; b'],
            '#6' => ['<p> <a href="u">a</a> [0] : b</p>', [], ' [a](u) \[0\] &#58; b'],
            '#7' => ['<p>a <a href="u">b</a> c[0]: d <code>e[0]: f</code></p>', [], 'a [b](u) c\[0\]: d `e[0]: f`'],
            '#8' => ['<p><a href="u">a</a> b</p><p>c[0]: d</p>', [], "[a](u) b\n\nc\\[0\\]: d"],
            '#9' => ['<p><a href="u">a</a> <code>[b]</code></p>', [], '[a](u) `[b]`'],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('textAfterALinkIsNotALinkDefinitionProvider')]
    public function testTextAfterALinkIsNotALinkDefinition(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function codeInALinkIsNotALinkDefinitionProvider(): array
    {
        return [
            '#1' => ['<a href="u"><code>] :</code></a> <code>]: b</code>', [], '[<code>&#93; &#58;</code>](u) <code>&#93;&#58; b</code>'],
            '#2' => ['<a href="u"><code>a[0] : b</code></a>', [], '[<code>a&#91;0&#93; &#58; b</code>](u)'],
            '#3' => ['<p><a href="u">a</a> <code>b[0] : c</code></p>', [], '[a](u) <code>b&#91;0&#93; &#58; c</code>'],
            '#4' => ['<a href="u"><code>a[0]&#9;: b</code></a>', [], "[<code>a&#91;0&#93;\t&#58; b</code>](u)"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('codeInALinkIsNotALinkDefinitionProvider')]
    public function testCodeInALinkIsNotALinkDefinition(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function emphasisDelimitersInCodeAreEncodedProvider(): array
    {
        return [
            '#1' => ['<p><i>a <a href="u"><code>*</code></a> <code>&lt;b&gt;</code></i> <code>*</code></p>', [], '*a [<code>&#42;</code>](u) `<b>`* <code>&#42;</code>'],
            '#2' => ['<p>~~a <code>b~~</code> <code>~</code></p>', [], '~~a <code>b&#126;&#126;</code> <code>&#126;</code>'],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('emphasisDelimitersInCodeAreEncodedProvider')]
    public function testEmphasisDelimitersInCodeAreEncoded(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function codeIsKeptApartFromEarlierDelimitersProvider(): array
    {
        return [
            '#1' => ['<p>a ~<code>&lt;b&gt;</code></p>', [], 'a ~<code>&#60;b&#62;</code>'],
            '#2' => ['<p>~a <code>~&lt;b&gt;</code></p>', [], '~a <code>&#126;&#60;b&#62;</code>'],
            '#3' => ['<p>\~a <code>~</code></p>', [], '\\\~a <code>&#126;</code>'],
            '#4' => ['<p><code>a`</code> <em>b</em> <code>*&lt;b&gt;</code></p>', [], '`` a` `` *b* <code>&#42;&#60;b&#62;</code>'],
            '#5' => ['<p><em>b</em> <code>_</code></p>', ['italic_style' => '_'], '_b_ <code>&#95;</code>'],
            '#6' => ['<p><a href="_a"><code>`</code></a> <code>_</code></p>', [], '[<code>&#96;</code>](_a) <code>&#95;</code>'],
            '#7' => ['<p><a href="_a"><code>]</code></a> <code>_</code></p>', [], '[<code>&#93;</code>](_a) <code>&#95;</code>'],
            '#8' => ['<p>~.<img src="https://a.b/c~" alt="~"><code>d</code></p>', [], '~.![~](https://a.b/c~)<code>d</code>'],
            '#9' => ['<p><a href="_a">b<br>c</a> <code>_</code></p>', [], "[b  \nc](_a) <code>&#95;</code>"],
            '#10' => ['<ol><li></li><li>~a</li><li><code>~</code></li></ol>', [], "1. \n2. ~a\n3. <code>&#126;</code>"],
            '#11' => ['<ul><li>~a<ul><li><code>~</code></li><li></li></ul></li></ul>', [], "- ~a\n    - <code>&#126;</code>\n    -"],
            '#12' => ['<p>https://a.b/_<u>c</u> <code>_</code></p>', [], 'https://a.b/\_<u>c</u> <code>&#95;</code>'],
            '#13' => ['<p>https:<!-- -->//a.b/*<u>c</u> <code>*</code></p>', [], 'https://a.b/\*<u>c</u> <code>&#42;</code>'],
            '#14' => ['<p><a href="_a">b <span><a href="u">c</a></span></a> <code>_</code></p>', [], '[b <span>[c](u)</span>](_a) <code>&#95;</code>'],
            '#15' => ['<p>https://a.b/<a href="_a">b c</a> <code>_</code></p>', [], 'https://a.b/[b c](_a) <code>&#95;</code>'],
            '#16' => ['<div><p>~a</p><section><code>~</code></section></div>', ['strip_tags' => true], "~a\n\n<code>&#126;</code>"],
            '#17' => ['<p>a <script>~b</script><code>~&lt;b&gt;</code></p>', ['strip_tags' => true], 'a ~b<code>&#126;&#60;b&#62;</code>'],
            '#18' => ['<p>a <style>~b</style><code>~&lt;b&gt;</code></p>', ['strip_tags' => true], 'a ~b<code>&#126;&#60;b&#62;</code>'],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('codeIsKeptApartFromEarlierDelimitersProvider')]
    public function testCodeIsKeptApartFromEarlierDelimiters(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function codeIsKeptApartFromABacktickInAScriptProvider(): array
    {
        return [
            '#2' => ['<ul><li></li><li><style>`</style></li><li>a</li><li><code>b</code></li></ul>', [], "- \n- <style>`</style>\n- a\n- <code>b</code>"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('codeIsKeptApartFromABacktickInAScriptProvider')]
    public function testCodeIsKeptApartFromABacktickInAScript(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function codeIsKeptApartFromABacktickInAScriptNextToAKeptScriptProvider(): array
    {
        return [
            '#1' => ['<ol><li></li><li><script>`</script></li><li><code>&lt;b&gt;</code></li></ol>', [], "1. \n2. <script>`</script>\n3. <code>&#60;b&#62;</code>"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('codeIsKeptApartFromABacktickInAScriptNextToAKeptScriptProvider')]
    public function testCodeIsKeptApartFromABacktickInAScriptNextToAKeptScript(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertSame(1, self::countNodes(document: self::render(markdown: $expected), expression: '//script'));
        self::assertSame(0, self::countNodes(document: self::render(markdown: $expected), expression: '//*[@*[starts-with(name(), "on")]] | //*[starts-with(@href, "javascript:") or starts-with(@src, "javascript:")]'));
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function codeDoesNotEndTheTextOfALinkProvider(): array
    {
        return [
            '#1' => ['<a href="u"><code>`](&lt;b&gt;</code></a>', [], '[<code>&#96;&#93;&#40;&#60;b&#62;</code>](u)'],
            '#2' => ['<a href="u"><code>`</code></a> <code>](</code>', [], '[<code>&#96;</code>](u) <code>&#93;&#40;</code>'],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('codeDoesNotEndTheTextOfALinkProvider')]
    public function testCodeDoesNotEndTheTextOfALink(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function textInALinkIsNotAnotherLinkProvider(): array
    {
        return [
            '#1' => ['<a href="u">[a](javascript:b)</a>', [], '[&#91;a&#93;(javascript:b)](u)'],
            '#2' => ['<a href="u">[a]<b></b>(javascript:b)</a>', [], '[&#91;a&#93;(javascript:b)](u)'],
            '#3' => ['<a href="u">![](<code>)&lt;b&gt;</code></a>', [], '[!&#91;&#93;(`)<b>`](u)'],
            '#4' => ['<a href="u"><u>!</u>[a</a>', ['strip_tags' => true], '[!&#91;a](u)'],
            '#5' => ['<p><a href="u"><code>`</code></a> [a](b) <a href="u"><code>`</code></a></p>', [], '[<code>&#96;</code>](u) &#91;a&#93;(b) [<code>&#96;</code>](u)'],
            '#6' => ['<p><a href="u">a~</a> [a](b)</p>', [], '[a~](u) &#91;a&#93;(b)'],
            '#7' => ['<p><a href="u"><i>\<a href="_a">b</a><code>_</code></i></a></p>', [], '[*\\\[b](_a)<code>&#95;</code>*](u)'],
            '#8' => ['<p><a href="u">[1]</a><a href="v">[<i>2]</i></a></p><p>[a](b)</p>', [], "[\\[1\\]](u)[&#91;*2&#93;*](v)\n\n\\[a\\](b)"],
            '#9' => ['<a href="https://a.b/[c](d)">https://a.b/[c](d)</a>', [], '<https://a.b/%5Bc%5D(d)>'],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('textInALinkIsNotAnotherLinkProvider')]
    public function testTextInALinkIsNotAnotherLink(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function bracketsInALinkArePairedProvider(): array
    {
        return [
            '#1' => ['<p><a href="u">*http://a.b/[a](javascript:b)</a></p>', [], '[\*http://a.b/&#91;a&#93;(javascript:b)](u)'],
            '#2' => ['<p><a href="u"><code>_&lt;b&gt;`</code>[a](javascript:b)</a></p>', [], '[<code>&#95;&#60;b&#62;&#96;</code>&#91;a&#93;(javascript:b)](u)'],
            '#3' => ['<a href="u">![1]</a>', [], '[!&#91;1&#93;](u)'],
            '#4' => ['<a href="u">[<b>1</b>]</a>', [], '[&#91;**1**&#93;](u)'],
            '#5' => ['<a href="u">]a[</a>', [], '[&#93;a&#91;](u)'],
            '#6' => ['<a href="u">]<code>[a</code></a>', [], '[&#93;<code>&#91;a</code>](u)'],
            '#7' => ['<a href="u"><code>a`</code> <code>*`</code></a>', [], '[<code>a&#96;</code> <code>&#42;&#96;</code>](u)'],
            '#8' => ['<p><a href="u">a]</a><code>b[0]: c</code></p>', [], '[a&#93;](u)<code>b&#91;0&#93;&#58; c</code>'],
            '#9' => ['<p><a href="u">a[</a><code>]: b</code></p>', [], '[a&#91;](u)<code>&#93;&#58; b</code>'],
            '#10' => ['<a href="u"><b>[a]</b> (b)</a>', [], '[**&#91;a&#93;** (b)](u)'],
            '#11' => ['<a href="u"><span>[a]</span>(b)</a>', ['strip_tags' => true], '[&#91;a&#93;(b)](u)'],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('bracketsInALinkArePairedProvider')]
    public function testBracketsInALinkArePaired(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function linksAreNotFootnotesProvider(): array
    {
        return [
            '#1' => ['<p><a href="u">^a<code>]</code></a><code>&lt;b&gt;</code></p>', [], '[&#94;a<code>&#93;</code>](u)`<b>`'],
            '#2' => ['<p>a^<a href="u">b<code>]</code></a><code>&lt;b&gt;</code></p>', [], 'a&#94;[b<code>&#93;</code>](u)`<b>`'],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('linksAreNotFootnotesProvider')]
    public function testLinksAreNotFootnotes(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function codeDelimitersCannotBeEscapedProvider(): array
    {
        return [
            '#1' => ['<div>\<code>a</code> and <code>b</code></div>', ['strip_tags' => true], '\\\<code>a</code> and `b`'],
            '#2' => ['<p>\<code>a</code></p>', [], '\\\<code>a</code>'],
            '#3' => ['<ul><li>a<br><code>- b</code></li></ul>', [], "- a  \n    `- b`"],
            '#4' => ['<ul><li>a<br>- b</li></ul>', [], "- a  \n    \\- b"],
            '#5' => ['<ul><li>a<br><span>- b</span></li></ul>', ['strip_tags' => true], "- a  \n    \\- b"],
            '#6' => ['<ul><li>a<br>* b</li></ul>', [], "- a  \n    \\* b"],
            '#7' => ['<ul><li>a<br><div>* b</div></li></ul>', ['strip_tags' => true], "- a  \n    \\* b"],
            '#8' => ['<ul><li>a<br><b>* b</b></li></ul>', [], "- a  \n    **\\* b**"],
            '#9' => ['<ul><li>a<br><span><code>- b</code></span></li></ul>', ['strip_tags' => true], "- a  \n    `- b`"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('codeDelimitersCannotBeEscapedProvider')]
    public function testCodeDelimitersCannotBeEscaped(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function blocksContainingCodeStartOnTheirOwnLineProvider(): array
    {
        return [
            '#1' => ['<div><ul><li><h2></h2><h2></h2><code>&lt;script&gt;alert(1)&lt;/script&gt;</code></li></ul></div>', [], "<div>\n\n- <code>&#60;script&#62;alert&#40;1&#41;&#60;&#47;script&#62;</code>\n\n</div>"],
            '#2' => ['<ul><li><address>x</address><ul><li><code>a</code></li></ul></li></ul>', [], "- <address>x</address>\n    \n    - `a`"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('blocksContainingCodeStartOnTheirOwnLineProvider')]
    public function testBlocksContainingCodeStartOnTheirOwnLine(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function preformatWhichCannotBeFencedStaysAsHtmlProvider(): array
    {
        return [
            '#1' => ['<ul><li><ul><li>a</li><li><pre>&lt;script&gt;alert(1)&lt;/script&gt;</pre></li></ul></li></ul>', [], "-   - a\n    - <pre>&#60;script&#62;alert&#40;1&#41;&#60;&#47;script&#62;</pre>"],
            '#2' => ['<ul><li><ul><li><details>a</details></li><li><code>&lt;script&gt;alert(1)&lt;/script&gt;</code></li></ul></li></ul>', [], "-   - <details>a</details>\n    - <code>&#60;script&#62;alert&#40;1&#41;&#60;&#47;script&#62;</code>"],
            '#3' => ['<ul><li>a<ul><li><pre>a</pre></li></ul></li></ul>', [], "- a\n    -   ```\n        a\n        ```"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('preformatWhichCannotBeFencedStaysAsHtmlProvider')]
    public function testPreformatWhichCannotBeFencedStaysAsHtml(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function codeLanguageCannotEndTheInfoStringProvider(): array
    {
        return [
            '#1' => ['<pre><code class="language-a`b">a</code></pre>', [], "```\na\n```"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('codeLanguageCannotEndTheInfoStringProvider')]
    public function testCodeLanguageCannotEndTheInfoString(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function codeLanguagesCanBeReadByEveryParserProvider(): array
    {
        return [
            '#1' => ['<pre><code class="language-c++">a</code></pre>', [], "```cpp\na\n```"],
            '#2' => ["<pre>```c++\na\n```</pre>", [], "```cpp\na\n```"],
            '#3' => ['<pre><code class="language-C++">a</code></pre>', [], "```cpp\na\n```"],
            '#4' => ["<pre>```C++\na\n```</pre>", [], "```cpp\na\n```"],
            '#5' => ['<pre><code class="language-c&#43;&#43;">a</code></pre>', [], "```cpp\na\n```"],
            '#6' => ["<pre>```c&#43;&#43;\na\n```</pre>", [], "```cpp\na\n```"],
            '#7' => ['<pre><code class="language-c#">a</code></pre>', [], "```csharp\na\n```"],
            '#8' => ["<pre>```c#\na\n```</pre>", [], "```csharp\na\n```"],
            '#9' => ['<pre><code class="language-F#">a</code></pre>', [], "```fsharp\na\n```"],
            '#10' => ["<pre>```F#\na\n```</pre>", [], "```fsharp\na\n```"],
            '#11' => ['<pre><code class="language-obj-c++">a</code></pre>', [], "```\na\n```"],
            '#12' => ["<pre>```obj-c++\na\n```</pre>", [], "```\na\n```"],
            '#13' => ['<pre><code class="language-c++17">a</code></pre>', [], "```\na\n```"],
            '#14' => ["<pre>```c++17\na\n```</pre>", [], "```\na\n```"],
            '#15' => ['<pre><code class="language-asp.net">a</code></pre>', [], "```\na\n```"],
            '#16' => ["<pre>```asp.net\na\n```</pre>", [], "```\na\n```"],
            '#17' => ['<pre><code class="language-.env">a</code></pre>', [], "```\na\n```"],
            '#18' => ["<pre>```.env\na\n```</pre>", [], "```\na\n```"],
            '#19' => ['<pre><code class="language-a:b">a</code></pre>', [], "```\na\n```"],
            '#20' => ["<pre>```a:b\na\n```</pre>", [], "```\na\n```"],
            '#21' => ['<pre><code class="language-{.php}">a</code></pre>', [], "```\na\n```"],
            '#22' => ["<pre>```{.php}\na\n```</pre>", [], "```\na\n```"],
            '#23' => ['<pre><code class="language-é">a</code></pre>', [], "```\na\n```"],
            '#24' => ["<pre>```é\na\n```</pre>", [], "```\na\n```"],
            '#25' => ['<pre><code class="language-a_b">a</code></pre>', [], "```a_b\na\n```"],
            '#26' => ["<pre>```a_b\na\n```</pre>", [], "```a_b\na\n```"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('codeLanguagesCanBeReadByEveryParserProvider')]
    public function testCodeLanguagesCanBeReadByEveryParser(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function textAfterTheLanguageOfACodeBlockProvider(): array
    {
        return [
            '#1' => ["<pre>```c++ {.b}\na\n```</pre>", [], "```cpp\na\n```"],
            '#2' => ["<pre>\n<code class=\"language-c++\">```c# b\na</code>\n</pre>", [], "````cpp\n```c# b\na\n````"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('textAfterTheLanguageOfACodeBlockProvider')]
    public function testTextAfterTheLanguageOfACodeBlock(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function codeAfterTagsWhichMightStartAnHtmlBlockProvider(): array
    {
        return [
            'inside of it' => ['<p><label><code>&lt;b&gt;</code></label></p>', [], '<label><code>&#60;b&#62;</code></label>'],
            'custom element' => ['<p><x-y><code>&lt;b&gt;</code></x-y></p>', [], '<x-y><code>&#60;b&#62;</code></x-y>'],
            'after it' => ['<p><label>a</label> b <code>&lt;b&gt;</code></p>', [], '<wbr><label>a</label> b <code>&#60;b&#62;</code>'],
            'on a later line' => ['<p><label>a</label><br>b<br><code>&lt;b&gt;</code></p>', [], "<wbr><label>a</label>  \nb  \n<code>&#60;b&#62;</code>"],
            'after a line break' => ['<p>a<br><label>b</label><code>&lt;b&gt;</code></p>', [], "a  \n<wbr><label>b</label><code>&#60;b&#62;</code>"],
            'after whitespace' => ['<p>a<br> <label><code>&lt;b&gt;</code></label></p>', [], "a  \n <label><code>&#60;b&#62;</code></label>"],
            'after an empty tag' => ['<p><b></b><label><code>&lt;b&gt;</code></label></p>', [], '<label><code>&#60;b&#62;</code></label>'],
            'inside of emphasis after a line break' => ['<p>a <b>b<br><label><code>&lt;b&gt;</code></label></b></p>', [], "a **b  \n<wbr><label><code>&#60;b&#62;</code></label>**"],
            'nested tags' => ['<p><label><span><b><code>&lt;b&gt;</code></b></span></label></p>', [], '<label><span>**<code>&#60;b&#62;</code>**</span></label>'],
            'link' => ['<p><label><a href="u"><code>&lt;b&gt;</code></a></label></p>', [], '<label>[<code>&#60;b&#62;</code>](u)</label>'],
            'autolink' => ['<p><label>a</label> <a href="https://a.b">https://a.b</a></p>', [], '<label>a</label> [https://a.b](https://a.b)'],
            'top level' => ['<label>a</label> <code>&lt;b&gt;</code>', [], '<wbr><label>a</label> <code>&#60;b&#62;</code>'],
            'heading with an underline' => ['<h1><label><code>&lt;b&gt;</code></label></h1>', [], "<label><code>&#60;b&#62;</code></label>\n======================================="],
            'list item' => ['<ul><li><input><code>&lt;b&gt;</code></li></ul>', [], '- <input></input><code>&#60;b&#62;</code>'],
            'nested list' => ['<ul><li><label>a</label><ul><li>b</li><li><code>&lt;b&gt;</code></li></ul></li></ul>', [], "- <wbr><label>a</label>\n    - b\n    - <code>&#60;b&#62;</code>"],
            'paragraph in a nested list' => ['<ul><li><label>a</label><ul><li><p><code>&lt;b&gt;</code></p></li></ul></li></ul>', [], "- <wbr><label>a</label>\n    - <code>&#60;b&#62;</code>"],
            'code block in a nested list' => ['<ul><li><label>a</label><ul><li><pre>&lt;b&gt;</pre></li></ul></li></ul>', [], "- <wbr><label>a</label>\n    - <pre>&#60;b&#62;</pre>"],
            'list at the start of an item' => ['<ul><li>a</li><li><ul><li><label>b</label></li><li><code>&lt;b&gt;</code></li></ul></li></ul>', [], "- a\n-   - <label>b</label>\n    - <code>&#60;b&#62;</code>"],
            'after an empty item' => ['<ul><li></li><li><label>b</label></li><li><code>&lt;b&gt;</code></li></ul>', [], "- \n- <label>b</label>\n- <code>&#60;b&#62;</code>"],
            'blockquote' => ['<blockquote><label><code>&lt;b&gt;</code></label></blockquote>', [], '> <label><code>&#60;b&#62;</code></label>'],
            'after a list marker' => ['<p>1. <label><code>&lt;b&gt;</code></label></p>', [], '1\. <label><code>&#60;b&#62;</code></label>'],
            'tag which is raw anywhere' => ['<p>a <svg><code>&lt;b&gt;</code></svg> <code>b</code></p>', [], 'a <svg><code>&#60;b&#62;</code></svg> `b`'],
            'link which looks like a tag' => ['<p><a href="tel:123">tel:123</a> <code>&lt;b&gt;</code></p>', [], '[tel:123](tel:123) `<b>`'],
            'code block after it' => ['<label>a</label><pre>&lt;b&gt;</pre>', [], "<wbr><label>a</label>\n\n```\n<b>\n```"],
            'code block after a paragraph in an item' => ['<ul><li><label>a</label><pre>&lt;b&gt;</pre></li></ul>', [], "- <wbr><label>a</label>\n    \n    ```\n    <b>\n    ```"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('codeAfterTagsWhichMightStartAnHtmlBlockProvider')]
    public function testCodeAfterTagsWhichMightStartAnHtmlBlock(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function codeAfterALinkWithBlocksInItsTextIsNotTakenForItsDestinationProvider(): array
    {
        return [
            '#1' => ['<a href="u"><p>a</p><h2>b</h2></a><code>](c)</code>', [], '[a<br>## b](u)<code>&#93;&#40;c&#41;</code>'],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('codeAfterALinkWithBlocksInItsTextIsNotTakenForItsDestinationProvider')]
    public function testCodeAfterALinkWithBlocksInItsTextIsNotTakenForItsDestination(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function linksWithBlocksInTheirTextStayLinksProvider(): array
    {
        return [
            'paragraphs' => ['<a href="u">a<img src="i" alt="b"><p>c</p><p>d</p></a>', [], "[a![b](i)c  \nd](u)"],
            'paragraphs with hard breaks' => ['<a href="u"><p>a</p><p>b</p></a>', ['hard_break' => true], "[a\nb](u)"],
            'line breaks' => ['<p><a href="u">a<br><br>b</a></p>', [], "[a  \nb](u)"],
            'headings' => ['<a href="u"><h1>a</h1><h2>b</h2><h3>c</h3>d</a>', [], "[# a<br>## b<br>### c  \nd](u)"],
            'heading and paragraph' => ['<a href="u"><h2>a</h2><p>b</p></a>', [], "[## a  \nb](u)"],
            'list' => ['<a href="u"><ul><li>a</li><li>b</li></ul></a>', [], '[- a<br>- b](u)'],
            'numbered list' => ['<a href="u"><ol><li>a</li><li>b</li></ol></a>', [], '[1. a<br>2. b](u)'],
            'rule' => ['<a href="u">a<br><hr>b</a>', [], "[a<br>---  \nb](u)"],
            'blockquote' => ['<a href="u">a<br><blockquote>b</blockquote></a>', [], '[a<br>> b](u)'],
            'tag which starts an HTML block' => ['<a href="u">a<br><div>b</div></a>', [], '[a<br><div>b</div>](u)'],
            'text which looks like a block' => ['<a href="u">a<br>- b<br>1. c</a>', [], '[a<br>- b<br>1. c](u)'],
            'link in an ATX heading' => ['<h3><a href="u">a<p>b</p><p>c</p></a></h3>', [], '### [ab<br>c](u)'],
            'style' => ["<a href=\"u\">a<style>\n\n#b {}\n</style></a>", [], '[a<style> #b {} </style>](u)'],
            'script' => ["<a href=\"u\">a<script>b\n\nc</script></a>", [], '[a](u)'],
            'bracket in a comment' => ['<a href="u">a<!-- [ --></a>', ['preserve_comments' => true], '[a<!-- &#91; -->](u)'],
            '#16' => ['<a href="u"><b><b><h2>x</h2> </b>y</b></a>', [], "[**## x  \ny**](u)"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('linksWithBlocksInTheirTextStayLinksProvider')]
    public function testLinksWithBlocksInTheirTextStayLinks(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function keptBlocksEndBeforeWhatFollowsProvider(): array
    {
        return [
            'paragraphs' => ['<div>a</div><p>b</p><p><code>&lt;c&gt;</code></p>', [], "<div>a</div>\n\nb\n\n`<c>`"],
            'comment after a line break' => ['<p>a<br><!-- b -->c <code>&lt;d&gt;</code></p>', ['preserve_comments' => true], "a  \n<wbr><!-- b -->c `<d>`"],
            'code block kept as HTML in a heading' => ['<h1><pre>a</pre>b</h1><p><code>&lt;c&gt;</code></p>', [], "<pre>a</pre>\nb\n==============\n\n`<c>`"],
            'comment before a line break' => ['<!-- a --><br><pre>&lt;b&gt;</pre>', ['preserve_comments' => true], "<!-- a -->\n\n  \n\n```\n<b>\n```"],
            'code after an unknown tag with a block in it' => ['<x-y><p>a</p></x-y><p>1. <code>&lt;b&gt;</code></p><p><code>&lt;c&gt;</code></p>', [], "<x-y>a\n\n</x-y>\n\n1\\. <code>&#60;b&#62;</code>\n\n`<c>`"],
            'code after a block when an earlier one stays open' => ['<p><b>x<br><div>a</div></b></p><div>b</div><code>&lt;c&gt;</code>', [], "**x  \n<div>a</div>**\n\n<div>b</div>\n\n<code>&#60;c&#62;</code>"],
            'code in a paragraph after a block' => ['<div>a</div><p>b <code>&lt;c&gt;</code></p><p><code>&lt;d&gt;</code></p>', [], "<div>a</div>\n\nb <code>&#60;c&#62;</code>\n\n`<d>`"],
            'code after a block and a removed list' => ['<div>a</div><ul><li>b</li></ul><code>&lt;c&gt;</code>', ['remove_nodes' => 'ul'], "<div>a</div>\n\n<code>&#60;c&#62;</code>"],
            'whole document' => ['<html><head><title>a</title><style>b {}</style></head><body><p>c</p><p><code>&lt;d&gt;</code></p></body></html>', [], "<title>a</title>\n<style>b {}</style>\n</head><body>c\n\n`<d>`"],
            'whole document with attributes' => ['<html lang="en"><head><title>a</title></head><body class="b"><p>c</p><p><code>&lt;d&gt;</code></p></body></html>', [], "<wbr><html lang=\"en\"><head>\n<title>a</title>\n</head><body class=\"b\">c\n\n`<d>`"],
            '#11' => ['<div>a</div>b <b>c</b>', [], "<div>a</div>\n\nb **c**"],
            '#12' => ['<div>a</div><h3>b</h3>', [], "<div>a</div>\n\n### b"],
            '#13' => ['<ul><li><div>a</div>b</li><li><div>c</div></li></ul>', [], "- <div>a</div>\n    \n    b\n- <div>c</div>"],
            '#14' => ['<blockquote><div>a</div>b</blockquote>', [], "> <div>a</div>\n> \n> b"],
            '#15' => ['<div><div>a</div><div>b</div></div>c', [], "<div><div>a</div><div>b</div></div>\n\nc"],
            '#16' => ['<div>a<br><div>b</div>c</div>d', [], "<div>a  \n<div>b</div>\nc</div>\n\nd"],
            '#17' => ['<h1><div>a</div>b</h1>', [], "<div>a</div>\nb\n=============="],
            '#18' => ['<!-- a --><p>b</p>', ['preserve_comments' => true], "<!-- a -->\n\nb"],
            '#19' => ['<html><head><!-- a --></head><body>b</body></html>', ['preserve_comments' => true, 'strip_tags' => true], "<!-- a -->\n\nb"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('keptBlocksEndBeforeWhatFollowsProvider')]
    public function testKeptBlocksEndBeforeWhatFollows(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function codeInBodyAfterOtherContentProvider(): array
    {
        return [
            '#1' => ['<head><noframes><body></noframes></head>b<body><pre>&lt;img&gt;</pre>', [], "</head>b\n\n<wbr><body>\n\n```\n<img>\n```"],
            '#2' => ['<html><head><title>a</title></head><body><p><code>&lt;b&gt;</code></p></body></html>', [], "<title>a</title>\n</head><body><code>&#60;b&#62;</code>"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('codeInBodyAfterOtherContentProvider')]
    public function testCodeInBodyAfterOtherContent(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function contentsOfStrippedRawTextTagsProvider(): array
    {
        return [
            '#1' => ['<p><style>\</style><code>&lt;img&gt;</code></p>', ['strip_tags' => true], '\\\<code>&#60;img&#62;</code>'],
            '#2' => ['<style>p > a {}</style><p>b</p>', ['strip_tags' => true], "p &gt; a {}\n\nb"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('contentsOfStrippedRawTextTagsProvider')]
    public function testContentsOfStrippedRawTextTags(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function listItemsAfterOtherContentInTheListProvider(): array
    {
        return [
            '#1' => ['<ul><div>a</div><p>b</p><li><code>&lt;b&gt;</code></li></ul>', [], "<div>a</div>\n\nb\n\n- `<b>`"],
            '#2' => ['<ul><div>a</div>' . str_repeat('<!---->', 101) . '<li><code>&lt;b&gt;</code></li></ul>', [], "<div>a</div>\n\n\n\n- `<b>`"],
            '#3' => ['<ul><div>a</div>' . str_repeat('<!---->', 102) . '<li><code>&lt;b&gt;</code></li></ul>', [], "<div>a</div>\n\n\n\n- `<b>`"],
            '#4' => ['<ul><li>a</li><!--b--><li><pre>&lt;b&gt;</pre></li><li><pre>&lt;b&gt;</pre></li></ul>', ['preserve_comments' => true], "- a\n<!--b-->\n\n-   ```\n    <b>\n    ```\n-   ```\n    <b>\n    ```"],
            '#5' => ['<ul><li>a</li>b<li><pre>&lt;b&gt;</pre></li></ul>', [], "- a\nb\n\n-   ```\n    <b>\n    ```"],
            '#6' => ['<ol>a<br><li><pre>&lt;b&gt;</pre></li></ol>', [], "a  \n\n2.  ```\n    <b>\n    ```"],
            '#7' => ['<ol>a<li>b</li><li><pre>&lt;b&gt;</pre></li></ol>', [], "a\n\n2. b\n3.  ```\n    <b>\n    ```"],
            '#8' => ['<ul><b>a</b><li>b<p>c</p></li><li>d<blockquote>e</blockquote></li></ul>', [], "**a**\n\n- b\n    \n    c\n- d\n    \n    > e"],
            '#9' => ['<ul><li>a</li>b' . str_repeat('<!---->', 99) . '<li><pre>&lt;b&gt;</pre></li></ul>', [], "- a\nb\n\n-   ```\n    <b>\n    ```"],
            '#10' => ['<ul><li>a</li>b' . str_repeat('<!---->', 100) . '<li><pre>&lt;b&gt;</pre></li></ul>', [], "- a\nb\n\n-   ```\n    <b>\n    ```"],
            '#11' => ['<ul><li>a</li>b' . str_repeat('<!---->', 101) . '<li><pre>&lt;b&gt;</pre></li></ul>', [], "- a\nb\n\n-   ```\n    <b>\n    ```"],
            '#12' => ['<ul><li>a</li>b' . str_repeat('<!---->', 102) . '<li><pre>&lt;b&gt;</pre></li></ul>', [], "- a\nb\n\n-   ```\n    <b>\n    ```"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('listItemsAfterOtherContentInTheListProvider')]
    public function testListItemsAfterOtherContentInTheList(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function headersProvider(): array
    {
        return [
            '#1' => ['<h1>1. Introduction</h1>', [], "1\\. Introduction\n================"],
            '#2' => ['<h2>2) Setup</h2>', [], "2\\) Setup\n---------"],
            '#3' => ['<h2>- Draft</h2>', [], "\\- Draft\n--------"],
            '#4' => ['<h1>+ Plus</h1>', [], "\\+ Plus\n======="],
            '#5' => ['<h2>---</h2>', [], "\\---\n----"],
            '#6' => ['<h1>Foo<br>1. Bar</h1>', [], "Foo  \n1\\. Bar\n============="],
            '#7' => ["<p>Foo</p><h2>\n  1. Introduction\n</h2>", [], "Foo\n\n 1\\. Introduction \n------------------"],
            '#8' => ['<h1>Foo<br>  1. Bar</h1>', [], "Foo  \n 1\\. Bar\n=============="],
            '#9' => ["<h2>\t- Draft</h2><p>Foo</p>", [], " \\- Draft\n---------\n\nFoo"],
            '#10' => ['<h1><span>Foo<br>- Bar</span></h1>', [], "<span>Foo  \n\\- Bar</span>\n========================="],
            '#11' => ['<h1><div>Foo</div>- Bar</h1>', ['remove_nodes' => 'div'], "\\- Bar\n======"],
            '#12' => ['<h1><ul><li>Foo</li></ul></h1><h2>- Bar</h2>', [], "- Foo\n\n\n=======\n\n\\- Bar\n------"],
            '#13' => ['<div><p>Foo</p><h2>- Draft</h2></div>', [], "<div>Foo\n\n\\- Draft\n--------\n\n</div>"],
            '#14' => ['<div><h2>- Draft</h2></div>', ['strip_tags' => true], "\\- Draft\n--------"],
            '#15' => ['<h3>C #</h3>', [], '### C \#'],
            '#16' => ['<h3>Test ##</h3>', [], '### Test \##'],
            '#17' => ['<h3>Test #<br></h3>', [], '### Test \#  '],
            '#18' => ['<h1>Test #</h1>', ['header_style' => 'atx'], '# Test \#'],
            '#19' => ['<blockquote><h2>Test #</h2></blockquote>', [], '> ## Test \#'],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('headersProvider')]
    public function testHeaders(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function lineBreaksInHeadersProvider(): array
    {
        return [
            '#1' => ['<h3>Foo<br>Bar</h3>', [], '### Foo<br>Bar'],
            '#2' => ['<h3>Foo<br>Bar</h3>', ['hard_break' => true], '### Foo<br>Bar'],
            '#3' => ['<h1>Foo<br>Bar</h1>', ['header_style' => 'atx'], '# Foo<br>Bar'],
            '#4' => ['<blockquote><h2>Foo<br>Bar</h2></blockquote>', [], '> ## Foo<br>Bar'],
            '#5' => ['<h3><b>Foo<br>Bar</b></h3>', [], '### **Foo<br>Bar**'],
            '#6' => ['<h3><br>Foo</h3>', [], '### <br>Foo'],
            '#7' => ['<h2>Foo<br><br>Bar</h2>', [], "Foo<br><br>Bar\n--------------"],
            '#8' => ['<h2>Foo<br><br>Bar</h2>', ['hard_break' => true], "Foo<br><br>Bar\n--------------"],
            '#9' => ['<h2>Foo<br></h2>', [], "Foo  \n-----"],
            '#10' => ['<h2>Foo<br></h2>', ['hard_break' => true], "Foo\n---"],
            '#11' => ['<h2><b>Foo<br></b><br></h2><p>Bar</p>', [], "**Foo**   \n----------\n\nBar"],
            '#12' => ['<h2><br></h2><p>Bar</p>', [], 'Bar'],
            '#13' => ['<h3>Foo<b><br></b>Bar</h3>', [], '### Foo<br>Bar'],
            '#14' => ['<h2>Foo<b><br></b><i><br></i>Bar</h2>', [], "Foo  \n<br>Bar\n-------------"],
            '#15' => ['<h2>Foo<b><br><br></b>Bar</h2>', [], "Foo<br><br>Bar\n--------------"],
            '#16' => ['<h2>Foo<br><b><br></b></h2>', [], "Foo    \n-------"],
            '#17' => ['<h2>Foo<br><!--x-->Bar</h2>', ['preserve_comments' => true], "Foo<br><!--x-->Bar\n------------------"],
            '#18' => ['<h2>Foo<br><!--x--></h2>', [], "Foo  \n-----"],
            '#19' => ['<h2>Foo<br><b><!--x--></b></h2>', [], "Foo  \n-----"],
            '#20' => ['<h2>Foo<br><span></span></h2>', ['strip_tags' => true], "Foo  \n-----"],
            '#21' => ['<h2>Foo<br><code></code></h2>', [], "Foo  \n-----"],
            '#22' => ['<h2>Foo<br>&nbsp;</h2>', [], "Foo  \n-----"],
            '#23' => ['<h2>Foo<br><b>&nbsp;</b></h2>', [], "Foo  \n-----"],
            '#24' => ['<h3>Foo<br>&nbsp;Bar</h3>', [], '### Foo<br> Bar'],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('lineBreaksInHeadersProvider')]
    public function testLineBreaksInHeaders(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function spansProvider(): array
    {
        return [
            '#1' => ['<em>0</em>', [], '*0*'],
            '#2' => ['<strong>0</strong>', [], '**0**'],
            '#3' => ['<p>value <em>0</em> here</p>', [], 'value *0* here'],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('spansProvider')]
    public function testSpans(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function emphasisWithConsecutiveBreaksProvider(): array
    {
        return [
            '#1' => ['<b>Hello<br><br>World</b>', [], '**Hello<br><br>World**'],
            '#2' => ['<b>Hello<br><br>World</b>', ['hard_break' => true], '**Hello<br><br>World**'],
            '#3' => ['<strong>Hello<br><br>World</strong>', [], '**Hello<br><br>World**'],
            '#4' => ['<strong>Hello<br><br>World</strong>', ['hard_break' => true], '**Hello<br><br>World**'],
            '#5' => ['<i>Hello<br><br>World</i>', [], '*Hello<br><br>World*'],
            '#6' => ['<i>Hello<br><br>World</i>', ['hard_break' => true], '*Hello<br><br>World*'],
            '#7' => ['<em>Hello<br><br>World</em>', [], '*Hello<br><br>World*'],
            '#8' => ['<em>Hello<br><br>World</em>', ['hard_break' => true], '*Hello<br><br>World*'],
            '#9' => ['<b>Hello<br><br><br>World</b>', [], '**Hello<br><br><br>World**'],
            '#10' => ['<b>Hello<br><br><br>World</b>', ['hard_break' => true], '**Hello<br><br><br>World**'],
            '#11' => ["<b>Hello<br>&#32;\t\n<br>World</b>", [], '**Hello<br> <br>World**'],
            '#12' => ["<b>Hello<br>&#32;\t\n<br>World</b>", ['hard_break' => true], '**Hello<br> <br>World**'],
            '#13' => ['<b>Hello<br><!--x--><br>World</b>', [], '**Hello<br><br>World**'],
            '#14' => ['<b>Hello<br><!--x--><br>World</b>', ['hard_break' => true], '**Hello<br><br>World**'],
            '#15' => ['<b>Hello<br><!--x--><!--y--><br>World</b>', ['preserve_comments' => true], "**Hello<br><!--x--><!--y-->  \nWorld**"],
            '#16' => ['<b>Hello<br><!--x--><!--y--><br>World</b>', ['preserve_comments' => true, 'hard_break' => true], "**Hello<br><!--x--><!--y-->\nWorld**"],
            '#17' => ['<b>Hello<br><!--x-->World</b>', ['preserve_comments' => true], '**Hello<br><!--x-->World**'],
            '#18' => ['<b>Hello<br><!--x-->World</b>', ['preserve_comments' => true, 'hard_break' => true], '**Hello<br><!--x-->World**'],
            '#19' => ['<b>Hello<br><!--x--><i><br></i>World</b>', ['preserve_comments' => true], "**Hello<br><!--x-->  \nWorld**"],
            '#20' => ['<b>Hello<br><!--x--><i><br></i>World</b>', ['preserve_comments' => true, 'hard_break' => true], "**Hello<br><!--x-->\nWorld**"],
            '#21' => ['<b>Hello<br><!-- y -->World</b>', ['preserve_comments' => ['y']], '**Hello<br><!-- y -->World**'],
            '#22' => ['<b>Hello<br><!-- y -->World</b>', ['preserve_comments' => ['y'], 'hard_break' => true], '**Hello<br><!-- y -->World**'],
            '#23' => ['<b>Hello<br><span>x</span><br>World</b>', ['remove_nodes' => 'span'], '**Hello<br><br>World**'],
            '#24' => ['<b>Hello<br><span>x</span><br>World</b>', ['remove_nodes' => 'span', 'hard_break' => true], '**Hello<br><br>World**'],
            '#25' => ['<b>Hello<br><i>x</i><br>World</b>', ['remove_nodes' => 'i'], '**Hello<br><br>World**'],
            '#26' => ['<b>Hello<br><i>x</i><br>World</b>', ['remove_nodes' => 'i', 'hard_break' => true], '**Hello<br><br>World**'],
            '#27' => ['<b>Hello<br><foo></foo><br>World</b>', ['strip_tags' => true], "**Hello  \n<br>World**"],
            '#28' => ['<b>Hello<br><foo></foo><br>World</b>', ['strip_tags' => true, 'hard_break' => true], "**Hello\n<br>World**"],
            '#29' => ['<b>Hello<br>&nbsp;<br>World</b>', [], "**Hello  \n   \nWorld**"],
            '#30' => ['<b>Hello<br>&nbsp;<br>World</b>', ['hard_break' => true], "**Hello\n \nWorld**"],
            '#31' => ['<b>Hello<br><br><em>World</em></b>', [], '**Hello<br><br>*World***'],
            '#32' => ['<b>Hello<br><br><em>World</em></b>', ['hard_break' => true], '**Hello<br><br>*World***'],
            '#33' => ['<b>A<i>Hello<br><br>World</i>B</b>', [], '**A*Hello<br><br>World*B**'],
            '#34' => ['<b>A<i>Hello<br><br>World</i>B</b>', ['hard_break' => true], '**A*Hello<br><br>World*B**'],
            '#35' => ['<b>Hello<br></b><strong><br>World</strong>', [], '**Hello<br><br>World**'],
            '#36' => ['<b>Hello<br></b><strong><br>World</strong>', ['hard_break' => true], '**Hello<br><br>World**'],
            '#37' => ['<b><a href="x">Hello<br><br>World</a></b>', [], '**[Hello<br><br>World](x)**'],
            '#38' => ['<b><a href="x">Hello<br><br>World</a></b>', ['hard_break' => true], '**[Hello<br><br>World](x)**'],
            '#39' => ['<ul><li><b>Hello<br><br>World</b></li></ul>', [], '- **Hello<br><br>World**'],
            '#40' => ['<ul><li><b>Hello<br><br>World</b></li></ul>', ['hard_break' => true], '- **Hello<br><br>World**'],
            '#41' => ['<blockquote><b>Hello<br><br>World</b></blockquote>', [], '> **Hello<br><br>World**'],
            '#42' => ['<blockquote><b>Hello<br><br>World</b></blockquote>', ['hard_break' => true], '> **Hello<br><br>World**'],
            '#43' => ['<b><a href="x">Hello</a><br><br><code>World</code></b>', [], '**[Hello](x)<br><br>`World`**'],
            '#44' => ['<b><a href="x">Hello</a><br><br><code>World</code></b>', ['hard_break' => true], '**[Hello](x)<br><br>`World`**'],
            '#45' => ['<b>Hello<br><br><img src="x"></b>', [], '**Hello<br><br>![](x)**'],
            '#46' => ['<b>Hello<br><br><img src="x"></b>', ['hard_break' => true], '**Hello<br><br>![](x)**'],
            '#47' => ['before<b> Hello<br><br>World </b>after', [], 'before **Hello<br><br>World** after'],
            '#48' => ['before<b> Hello<br><br>World </b>after', ['hard_break' => true], 'before **Hello<br><br>World** after'],
            '#49' => ['before<b><br>&nbsp;<br><br>Hello</b>', [], 'before   **Hello**'],
            '#50' => ['before<b><br>&nbsp;<br><br>Hello</b>', ['hard_break' => true], 'before   **Hello**'],
            '#51' => ['<b>Hello<br><br>&nbsp;<br></b>after', [], '**Hello**   after'],
            '#52' => ['<b>Hello<br><br>&nbsp;<br></b>after', ['hard_break' => true], '**Hello**   after'],
            '#53' => ['<b>Hello<br><br><code>&lt;br&gt;</code></b>after', [], '<b>Hello<br><br>`<br>`</b>after'],
            '#54' => ['<b>Hello<br><br><code>&lt;br&gt;</code></b>after', ['hard_break' => true], '<b>Hello<br><br>`<br>`</b>after'],
            '#55' => ['<b><code>&lt;br&gt;</code><br><br>Hello</b>', [], '**`<br>`<br><br>Hello**'],
            '#56' => ['<b><code>&lt;br&gt;</code><br><br>Hello</b>', ['hard_break' => true], '**`<br>`<br><br>Hello**'],
            '#57' => ['<b>Hello<br><br>&lt;br&gt;</b>', [], '**Hello<br><br>&lt;br&gt;**'],
            '#58' => ['<b>Hello<br><br>&lt;br&gt;</b>', ['hard_break' => true], '**Hello<br><br>&lt;br&gt;**'],
            '#59' => ['<h3><b>Hello<br><br>World</b></h3>', [], '### **Hello<br><br>World**'],
            '#60' => ['<h3><b>Hello<br><br>World</b></h3>', ['hard_break' => true], '### **Hello<br><br>World**'],
            '#61' => ['<b>Hello<!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><br>World</b>', [], '**Hello<br>World**'],
            '#62' => ['<b>Hello<!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><!--x--><br>World</b>', ['hard_break' => true], '**Hello<br>World**'],
            '#63' => ['<b><span>Hello<br><br></span>World</b>', [], '**<span>Hello<br><br></span>World**'],
            '#64' => ['<b><span>Hello<br><br></span>World</b>', ['hard_break' => true], '**<span>Hello<br><br></span>World**'],
            '#65' => ['<b>Hello<br><br><i>World</i></b>', ['bold_style' => '__', 'italic_style' => '_'], '__Hello<br><br>_World___'],
            '#66' => ['<b>Hello<br><br><i>World</i></b>', ['bold_style' => '__', 'italic_style' => '_', 'hard_break' => true], '__Hello<br><br>_World___'],
            '#67' => ['<b>Items:<br><br><ul><li>one</li><li>two</li></ul></b>', [], "**Items:<br>  \n  \n- one\n- two** "],
            '#68' => ['<b>Items:<br><br><ul><li>one</li><li>two</li></ul></b>', ['hard_break' => true], "**Items:<br>\n\n- one\n- two** "],
            '#69' => ['<b>A<i><br><br></i><h3>B</h3></b>', [], "**A<br>  \n  \n### B** "],
            '#70' => ['<b>A<i><br><br></i><h3>B</h3></b>', ['hard_break' => true], "**A<br>\n\n### B** "],
            '#71' => ['<b>Items:<i><br></i><br><ul><li>one</li></ul></b>', [], "**Items:<br>  \n  \n- one** "],
            '#72' => ['<b>Items:<i><br></i><br><ul><li>one</li></ul></b>', ['hard_break' => true], "**Items:<br>\n\n- one** "],
            '#73' => ['<b>Above<br><br><hr>Below</b>', [], "**Above<br>  \n  \n---\n\nBelow**"],
            '#74' => ['<b>Above<br><br><hr>Below</b>', ['hard_break' => true], "**Above<br>\n\n---\n\nBelow**"],
            '#75' => ['<b>Quote:<br><br><br><blockquote>one</blockquote></b>', [], "**Quote:<br><br>  \n  \n> one** "],
            '#76' => ['<b>Quote:<br><br><br><blockquote>one</blockquote></b>', ['hard_break' => true], "**Quote:<br><br>\n\n> one** "],
            '#77' => ['<b>Hello<i><br><br></i>World</b>', [], '**Hello<br><br>World**'],
            '#78' => ['<b>Hello<i><br><br></i>World</b>', ['hard_break' => true], '**Hello<br><br>World**'],
            '#79' => ['<b>A<br><i><br></i>B</b>', [], "**A  \n<br>B**"],
            '#80' => ['<b>A<br><i><br></i>B</b>', ['hard_break' => true], "**A\n<br>B**"],
            '#81' => ['<b>Hello<i><br></i><br>World</b>', [], '**Hello<br><br>World**'],
            '#82' => ['<b>Hello<i><br></i><br>World</b>', ['hard_break' => true], '**Hello<br><br>World**'],
            '#83' => ['<b>Hello<br><span><br></span>World</b>', ['strip_tags' => true], "**Hello  \n<br>World**"],
            '#84' => ['<b>Hello<br><span><br></span>World</b>', ['strip_tags' => true, 'hard_break' => true], "**Hello\n<br>World**"],
            '#85' => ['<b>Hello<span><br></span><span><br></span>World</b>', ['strip_tags' => true], "**Hello  \n<br>World**"],
            '#86' => ['<b>Hello<span><br></span><span><br></span>World</b>', ['strip_tags' => true, 'hard_break' => true], "**Hello\n<br>World**"],
            '#87' => ['<b>A<br><br><!--c--></b> x', ['preserve_comments' => true], '**A<br><br><!--c-->** x'],
            '#88' => ['<b>A<br><br><!--c--></b> x', ['preserve_comments' => true, 'hard_break' => true], '**A<br><br><!--c-->** x'],
            '#89' => ['<i>A<br><br><b>B<br><br>C</b><br><br>D</i>', [], '*A<br><br>**B<br><br>C**<br><br>D*'],
            '#90' => ['<i>A<br><br><b>B<br><br>C</b><br><br>D</i>', ['hard_break' => true], '*A<br><br>**B<br><br>C**<br><br>D*'],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('emphasisWithConsecutiveBreaksProvider')]
    public function testEmphasisWithConsecutiveBreaks(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function consecutiveSpansProvider(): array
    {
        return [
            '#1' => ['<em>Foo</em><em>Bar</em>', [], '*FooBar*'],
            '#2' => ['<i>Foo</i><i>Bar</i>', [], '*FooBar*'],
            '#3' => ['<em>Foo</em><i>Bar</i><em>Foo</em>', [], '*FooBarFoo*'],
            '#4' => ['<strong>Foo</strong><strong>Bar</strong>', [], '**FooBar**'],
            '#5' => ['<b>Foo</b><b>Bar</b>', [], '**FooBar**'],
            '#6' => ['<strong>Foo</strong><b>Bar</b><strong>Foo</strong>', [], '**FooBarFoo**'],
            '#7' => ['<strong>Foo</strong><b>Bar</b><em>Foo</em>', [], '**FooBar***Foo*'],
            '#8' => ['<strong>a</strong><strong></strong><strong>b</strong>', [], '**ab**'],
            '#9' => ['<b></b><b>a</b><b>b</b>', [], '**ab**'],
            '#10' => ['<strong>a</strong><strong><img src="b.png"></strong><strong>c</strong>', [], '**a![](b.png)c**'],
            '#11' => ['<em>Foo</em><em><br></em><em>Bar</em>', [], "*Foo  \nBar*"],
            '#12' => ['<b>a</b><b><i>b</i></b><b>c</b>', [], '**a*b*c**'],
            '#13' => ['<b><i>a</i></b><b><i>b</i></b>', [], '***ab***'],
            '#14' => ['<ul><li><b>a</b><b></b><b>b</b></li></ul>', [], '- **ab**'],
            '#15' => ['<strong>a</strong><b>b</b><strong>c</strong>', ['remove_nodes' => 'b'], '**ac**'],
            '#16' => ['<b>a</b><strong>b</strong><strong>c</strong>', ['remove_nodes' => 'b'], '**bc**'],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('consecutiveSpansProvider')]
    public function testConsecutiveSpans(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function emphasisInsideOfTheSameKindProvider(): array
    {
        return [
            '#1' => ['<p><b><strong>foo</strong></b></p>', [], '**foo**'],
            '#2' => ['<p><i><em>foo</em></i></p>', [], '*foo*'],
            '#3' => ['<p><strong>foo <b>bar</b> baz</strong></p>', [], '**foo bar baz**'],
            '#4' => ['<p><strong>foo<strong>bar</strong></strong></p>', [], '**foobar**'],
            '#5' => ['<p><b>foo<b> bar </b>baz</b></p>', [], '**foo bar baz**'],
            '#6' => ['<p><b><i><b>foo</b></i></b></p>', [], '***foo***'],
            '#7' => ['<p><b>a<i>b</i><b><i>c</i>d</b></b></p>', [], '**a*bc*d**'],
            '#8' => ['<p><b>a<b><code><b>b</b></code></b></b></p>', [], '**a`<b>b</b>`**'],
            '#9' => ['<b>a<p><b>b</b></p></b>', [], "**a**\n\n**b**"],
            '#10' => ['<p><b>a<strong>b</strong><b>c</b></b></p>', ['remove_nodes' => 'strong'], '**ac**'],
            '#11' => ['<p><b><a href="u"><b>foo</b></a></b></p>', [], '**[foo](u)**'],
            '#12' => ['<p><b>foo<br><br><b>bar</b></b></p>', [], '**foo<br><br>bar**'],
            '#13' => ['<p><em>foo<br><em>1. bar</em></em></p>', [], "*foo  \n1\\. bar*"],
            '#14' => ['<p><b>foo<br><b><strong>===</strong></b><br>bar</b></p>', [], "**foo  \n\\===  \nbar**"],
            '#15' => ['<p><b>foo<br><b>=</b>==<br>bar</b></p>', [], "**foo  \n\\===  \nbar**"],
            '#16' => ['<p><b>foo<br>=<b>==</b><br>bar</b></p>', [], "**foo  \n\\===  \nbar**"],
            '#17' => ['<p><b>foo<br>=</b><b>==<br>bar</b></p>', [], "**foo  \n\\===  \nbar**"],
            '#18' => ["<p><b>foo<br>\n<b>===</b><br>bar</b></p>", [], "**foo  \n\\===  \nbar**"],
            '#19' => ['<ul><li><b>q<br><b>+</b> x</b></li></ul>', [], "- **q  \n    \\+ x**"],
            '#20' => ['<p>a</p><p><b><b>===</b></b></p>', [], "a\n\n**===**"],
            '#21' => ['<p><b>foo<b>bar:</b></b>baz</p>', [], '<b>foobar:</b>baz'],
            '#22' => ['<p><b><i><b>foo:</b></i>bar</b></p>', [], '**<i>foo:</i>bar**'],
            '#23' => ['<p><i>foo <i>bar</i> <b>a<b>b</b></b></i></p>', ['italic_style' => '_', 'bold_style' => '__'], '_foo bar __ab___'],
            '#24' => ['<p><b><i><b>foo</b></i></b></p>', ['italic_style' => '_'], '**_foo_**'],
            '#25' => ['<p><b><span><b>foo</b></span></b></p>', ['strip_tags' => true], '**foo**'],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('emphasisInsideOfTheSameKindProvider')]
    public function testEmphasisInsideOfTheSameKind(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function emphasisNextToTextProvider(): array
    {
        return [
            '#1' => ['<p><strong>Note:</strong>text</p>', [], '<strong>Note:</strong>text'],
            '#2' => ['<p>foo<em>(bar)</em></p>', [], 'foo<em>(bar)</em>'],
            '#3' => ['<p>Price<b>€5</b></p>', [], 'Price<b>€5</b>'],
            '#4' => ['<p><b style="color: red">Note:</b>text</p>', [], '<b>Note:</b>text'],
            '#5' => ['<p>foo<em>(bar) </em>baz</p>', [], 'foo<em>(bar)</em> baz'],
            '#6' => ['<p>foo<em><br>(bar)</em>baz</p>', [], 'foo <em>(bar)</em>baz'],
            '#7' => ['<p><strong>Note:</strong><em>text</em></p>', [], '<strong>Note:</strong>*text*'],
            '#8' => ['<p><em>text</em><strong>(note)</strong></p>', [], '*text*<strong>(note)</strong>'],
            '#9' => ['<p><em>foo <strong>bar.</strong></em>baz</p>', [], '<em>foo <strong>bar.</strong></em>baz'],
            '#10' => ['<p>foo<em>bar</em>baz <b>a</b>b</p>', ['italic_style' => '_', 'bold_style' => '__'], 'foo<em>bar</em>baz <b>a</b>b'],
            '#11' => ['<p><b>Note:</b><code></code>text</p>', [], '<b>Note:</b>text'],
            '#12' => ['<p><b>Note:</b><code><!-- c --></code>text</p>', [], '<b>Note:</b>text'],
            '#13' => ['<p><b>Note:</b><code><code></code></code>text</p>', [], '<b>Note:</b>text'],
            '#14' => ["<p><b>Note:</b><em><code>\n</code></em>text</p>", ['italic_style' => '_'], '<b>Note:</b>text'],
            '#15' => ['<p><b>Note:</b><!--drop-->text</p>', ['preserve_comments' => ['keep']], '<b>Note:</b>text'],
            '#16' => ['<p><b>Note:</b><!--a--b-->text</p>', ['preserve_comments' => true], '<b>Note:</b>text'],
            '#17' => ['<p>x<my_tag><my_tag><my_tag><my_tag><my_tag><my_tag><my_tag><my_tag><my_tag><b>.a.</b></my_tag></my_tag></my_tag></my_tag></my_tag></my_tag></my_tag></my_tag></my_tag></p>', [], 'x<b>.a.</b>'],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('emphasisNextToTextProvider')]
    public function testEmphasisNextToText(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function textStartingItemOrQuoteProvider(): array
    {
        return [
            '#1' => ['<ul><li>- foo</li><li>+</li></ul>', [], "- \\- foo\n- \\+"],
            '#2' => ['<ul><li>1986. A great year</li><li>2) foo</li></ul>', [], "- 1986\\. A great year\n- 2\\) foo"],
            '#3' => ['<ol><li>1. foo</li></ol>', [], '1. 1\. foo'],
            '#4' => ['<ul><li>---</li></ul>', [], '- \---'],
            '#5' => ["<ul><li>\n  - foo</li></ul>", [], '- \- foo'],
            '#6' => ['<ul><li>foo<ul><li>- bar</li></ul></li></ul>', [], "- foo\n    - \\- bar"],
            '#7' => ['<blockquote>- foo</blockquote>', [], '> \- foo'],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('textStartingItemOrQuoteProvider')]
    public function testTextStartingItemOrQuote(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function anchorProvider(): array
    {
        return [
            '#1' => ['<a href="https://example.com/?a=1&amp;b=2">https://example.com/?a=1&amp;b=2</a>', [], '<https://example.com/?a=1&b=2>'],
            '#2' => ['<a href="https://example.com/?a=1&b=foo%2Fbar">https://example.com/?a=1&amp;b=foo/bar</a>', [], '<https://example.com/?a=1&b=foo%2Fbar>'],
            '#3' => ['<a href="https://example.com/caf%C3%A9">https://example.com/café</a>', [], '<https://example.com/caf%C3%A9>'],
            '#4' => ['<a href="https://example.com/a b">https://example.com/a b</a>', [], '<https://example.com/a%20b>'],
            '#5' => ['<a href="https://example.com/a%2fb">https://example.com/a%2Fb</a>', [], '<https://example.com/a%2fb>'],
            '#6' => ['<a href="https://example.com/&lt;b&gt;">https://example.com/&lt;b&gt;</a>', [], '<https://example.com/%3Cb%3E>'],
            '#7' => ['<a href="https://example.com/a_b*c">https://example.com/a_b*c</a>', [], '<https://example.com/a_b%2Ac>'],
            '#8' => ['<a href="https://example.com/a%5Fb">https://example.com/a_b</a>', [], '<https://example.com/a%5Fb>'],
            '#9' => ['<a href="https://example.com/%60">https://example.com/`</a>', [], '<https://example.com/%60>'],
            '#10' => ['<a href="https://example.com/&amp;%2396;">https://example.com/&amp;#96;</a>', [], '<https://example.com/&%2396;>'],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('anchorProvider')]
    public function testAnchor(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function zeroLinkDestinationProvider(): array
    {
        return [
            '#1' => ['<a href="0">Test</a>', [], '[Test](0)'],
            '#2' => ['<a href="0" title="Title">Test</a>', [], '[Test](0 "Title")'],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('zeroLinkDestinationProvider')]
    public function testZeroLinkDestination(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function noAutolinksWhereMarkdownMightNotBeParsedProvider(): array
    {
        return [
            '#1' => ['<div>a</div><a href="https://example.com/a">https://example.com/a</a>', [], "<div>a</div>\n\n[https://example.com/a](https://example.com/a)"],
            '#2' => ['<div>a</div><a href="mailto:me@example.com">me@example.com</a>', [], "<div>a</div>\n\n[me@example.com](mailto:me@example.com)"],
            '#3' => ['<div>a</div><p><a href="https://example.com/a">https://example.com/a</a></p>', [], "<div>a</div>\n\n[https://example.com/a](https://example.com/a)"],
            '#4' => ['<div>a</div><p><a href="mailto:me@example.com">me@example.com</a></p>', [], "<div>a</div>\n\n[me@example.com](mailto:me@example.com)"],
            '#5' => ['<!-- c --><a href="https://example.com/a">https://example.com/a</a>', ['preserve_comments' => true], "<!-- c -->\n\n[https://example.com/a](https://example.com/a)"],
            '#6' => ['<!-- c --><a href="mailto:me@example.com">me@example.com</a>', ['preserve_comments' => true], "<!-- c -->\n\n[me@example.com](mailto:me@example.com)"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('noAutolinksWhereMarkdownMightNotBeParsedProvider')]
    public function testNoAutolinksWhereMarkdownMightNotBeParsed(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function autolinksWhereMarkdownIsParsedProvider(): array
    {
        return [
            '#1' => ['<div>a</div><p>b</p><p><a href="https://example.com/a">https://example.com/a</a></p>', [], "<div>a</div>\n\nb\n\n<https://example.com/a>"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('autolinksWhereMarkdownIsParsedProvider')]
    public function testAutolinksWhereMarkdownIsParsed(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function horizontalRuleProvider(): array
    {
        return [
            '#1' => ['<hr>', [], '---'],
            '#2' => ['<hr/>', [], '---'],
            '#3' => ['<hr />', [], '---'],
            '#4' => ['<hr  />', [], '---'],
            '#5' => ['<p>Test</p><hr>', [], "Test\n\n---"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('horizontalRuleProvider')]
    public function testHorizontalRule(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function listsProvider(): array
    {
        return [
            '#1' => ['<ul><li>  <h3> Item A</h3><p>Description</p></li><li>   Item B</li></ul>', [], "- ###  Item A\n    \n    Description\n- Item B"],
            '#2' => ['<ol><li>  <h3> Item A</h3><p>Description</p></li><li>   Item B</li></ol>', [], "1. ###  Item A\n    \n    Description\n2. Item B"],
            '#3' => ['<ol start="0"><li>Item A</li><li>Item B</li></ol>', [], "0. Item A\n1. Item B"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('listsProvider')]
    public function testLists(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function nestedListsProvider(): array
    {
        return [
            '#1' => ['<ul><li>Item A</li><li>Item B<ul><li>Nested A</li><li>Nested B</li></ul></li><li>Item C</li></ul>', [], "- Item A\n- Item B\n    - Nested A\n    - Nested B\n- Item C"],
            '#2' => ['<ul><li>   Item A<ol><li>Nested A</li></ol></li><li>   Item B</li></ul>', [], "- Item A\n    1. Nested A\n- Item B"],
            '#3' => ['<ol><li>Item A<ul><li>Nested A</li></ul></li><li>Item B</li></ol>', [], "1. Item A\n    - Nested A\n2. Item B"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('nestedListsProvider')]
    public function testNestedLists(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function complexNestedListsProvider(): array
    {
        return [
            '#1' => ["<ul>\n<li>Item A</li>\n<li>Item B\n<ul>\n<li>Nested A</li>\n<li>Nested B\n<ul>\n<li>Subnested A</li>\n<li>Subnested B</li>\n</ul>\n</li>\n</ul>\n</li>\n<li>Item C</li>\n</ul>", [], "- Item A\n- Item B \n    - Nested A\n    - Nested B \n        - Subnested A\n        - Subnested B\n- Item C"],
            '#2' => ["<ul>\n<li>Item A</li>\n<li><h2>Item B</h2>\n<p>Paragraph Item B</p>\n<ul>\n<li>Nested A</li>\n<li>Nested B\n<ul>\n<li>Subnested A</li>\n<li>Subnested B</li>\n</ul>\n</li>\n</ul>\n</li>\n<li>Item C</li>\n</ul>", ['list_item_style' => '*', 'header_style' => 'atx'], "* Item A\n* ## Item B\n    \n    Paragraph Item B\n    \n    * Nested A\n    * Nested B \n        * Subnested A\n        * Subnested B\n* Item C"],
            '#3' => ["<ul>\n<li>Item A</li>\n<li><h2>Item B</h2>\n<p>Paragraph Item B</p>\n<ul>\n<li>Nested A</li>\n<li><h2>Nested B</h2>\n<p>Paragraph Nested B</p>\n<ul>\n<li>Subnested A</li>\n<li>Subnested B\n<ul>\n<li>Subsubnested A</li>\n<li><h2>Subsubnested B</h2>\n<p>Paragraph Subsubnested B</p>\n<ul>\n<li>Subsubsubnested A</li>\n<li>Subsubsubnested B</li>\n</ul>\n</li>\n</ul>\n</li>\n</ul>\n</li>\n</ul>\n</li>\n<li>Item C</li>\n</ul>", ['list_item_style' => '*', 'header_style' => 'atx'], "* Item A\n* ## Item B\n    \n    Paragraph Item B\n    \n    * Nested A\n    * ## Nested B\n        \n        Paragraph Nested B\n        \n        * Subnested A\n        * Subnested B \n            * Subsubnested A\n            * ## Subsubnested B\n                \n                Paragraph Subsubnested B\n                \n                * Subsubsubnested A\n                * Subsubsubnested B\n* Item C"],
            '#4' => ["<ul>\n<li>Item A</li>\n<li>Item B\n<ul>\n<li>Nested A</li>\n<li>Nested B\n<ul>\n<li>Subnested A</li>\n<li>Subnested B\n<ul>\n<li>Subsubnested A</li>\n<li>Subsubnested B                                            \n<ul>\n<li>Subsubsubnested A</li>\n<li>Subsubsubnested B</li>\n</ul>\n</li>\n</ul>\n</li>\n</ul>\n</li>\n</ul>\n</li>\n<li>Item C</li>\n</ul>", ['list_item_style' => '*', 'header_style' => 'atx'], "* Item A\n* Item B \n    * Nested A\n    * Nested B \n        * Subnested A\n        * Subnested B \n            * Subsubnested A\n            * Subsubnested B \n                * Subsubsubnested A\n                * Subsubsubnested B\n* Item C"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('complexNestedListsProvider')]
    public function testComplexNestedLists(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function bulletListAtTheStartOfABulletListItemProvider(): array
    {
        return [
            '#1' => ['<ul><li><ul><li>a</li><li>b</li></ul></li><li>c</li></ul>', [], "-   - a\n    - b\n- c"],
            '#2' => ['<ul><li><ul><li><ul><li>a</li><li>b</li></ul></li></ul></li></ul>', [], "-   -   - a\n        - b"],
            '#3' => ['<ul><li><ul><li>a</li><li>b</li></ul></li></ul>', ['list_item_style' => '*'], "*   * a\n    * b"],
            '#4' => ['<ul><li><ul><li><p>a</p><p>b</p></li></ul></li></ul>', [], "-   - a\n        \n        b"],
            '#5' => ['<ul><li><ol><li>a</li><li>b</li></ol></li></ul>', [], "- 1. a\n    2. b"],
            '#6' => ['<ol><li><ul><li>a</li><li>b</li></ul></li></ol>', [], "1. - a\n    - b"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('bulletListAtTheStartOfABulletListItemProvider')]
    public function testBulletListAtTheStartOfABulletListItem(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function nestedListAfterParagraphHasOneBlankLineBeforeItProvider(): array
    {
        return [
            '#1' => ['<ul><li><p>Item A</p><ul><li>Nested A</li></ul></li></ul>', [], "- Item A\n    \n    - Nested A"],
            '#2' => ["<ol>\n<li>\n<p>Item A</p>\n\n<ol>\n<li>\n<p>Nested A</p>\n\n<ol>\n<li><p>Subnested A</p></li>\n</ol>\n</li>\n<li><p>Nested B</p></li>\n</ol>\n</li>\n<li><p>Item B</p></li>\n</ol>", [], "1. Item A\n    \n    1. Nested A\n        \n        1. Subnested A\n    2. Nested B\n2. Item B"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('nestedListAfterParagraphHasOneBlankLineBeforeItProvider')]
    public function testNestedListAfterParagraphHasOneBlankLineBeforeIt(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function listItemsAreNumberedByWhatWasOutputBeforeThemProvider(): array
    {
        return [
            '#1' => ["<ol>\n<li>A</li>\n\n<li>B<ol><li>N1</li> <li>N2</li></ol></li>\n<li>C</li></ol>", [], "1. A\n2. B\n    1. N1\n    2. N2\n3. C"],
            '#2' => ['<ul><li>A<ul><li>N1</li><li>N2</li></ul></li><li>B</li></ul><ul><li>C</li><li>D</li></ul>', ['list_item_style_alternate' => '*'], "- A\n    * N1\n    * N2\n- B\n\n* C\n* D"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('listItemsAreNumberedByWhatWasOutputBeforeThemProvider')]
    public function testListItemsAreNumberedByWhatWasOutputBeforeThem(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function codeSamplesProvider(): array
    {
        return [
            '#1' => ["<pre><code>a\nb\n</code></pre>", [], "```\na\nb\n```"],
            '#2' => ["<pre><code class=\"language-php\">a\r\n</code></pre>", [], "```php\na\n```"],
            '#3' => ["<pre><code>a\n\n</code></pre>", [], "```\na\n\n```"],
            '#4' => ['<pre><code></code></pre>', [], "```\n```"],
            '#5' => ["<ul><li><pre><code>a\n</code></pre></li></ul>", [], "-   ```\n    a\n    ```"],
            '#6' => ['<ul><li><pre>&lt;b&gt;</pre></li></ul>', ['list_item_style' => '*'], "*   ```\n    <b>\n    ```"],
            '#7' => ['<ul><li><pre>&lt;b&gt;</pre></li></ul>', ['list_item_style' => '+'], "+   ```\n    <b>\n    ```"],
            '#8' => ['<ul><li><pre>&lt;b&gt;</pre></li></ul>', ['list_item_style' => '>'], "> ```\n    <b>\n    ```"],
            '#9' => ["<ol><li><pre><code>a\n  b\n</code></pre><p>c</p></li></ol>", [], "1.  ```\n    a\n      b\n    ```\n    \n    c"],
            '#10' => ["<ul><li><p>a</p><pre><code>b\n</code></pre></li></ul>", [], "- a\n    \n    ```\n    b\n    ```"],
            '#11' => ['<ul><li>a</li><li><pre>b</pre></li><li>c</li></ul>', [], "- a\n-   ```\n    b\n    ```\n- c"],
            '#12' => ['<ul><li>a<ol><li><pre>b</pre></li></ol></li></ul>', [], "- a\n    1.  ```\n        b\n        ```"],
            '#13' => ['<ul><li><pre>```a</pre></li></ul>', [], "-   ````\n    ```a\n    ````"],
            '#14' => ['<ul><li><code>` ``</code><br>b</li></ul>', [], "- ``` ` `` ```  \n    b"],
            '#15' => ["<ul>\n  <li>\n    <p>a</p>\n    <!-- b -->\n    <ul>\n      <li><pre>c</pre></li>\n    </ul>\n  </li>\n</ul>", [], "- a\n    \n     \n    -   ```\n        c\n        ```"],
            '#16' => ['<ul><li><p>a</p> <!--b--><ol><li><pre>c</pre></li></ol></li></ul>', [], "- a\n    \n     \n    1.  ```\n        c\n        ```"],
            '#17' => ['<ul><li><pre>a</pre> <!--b--> <!--c--> <ol><li><pre>d</pre></li></ol></li></ul>', [], "-   ```\n    a\n    ```\n    \n      \n    1.  ```\n        d\n        ```"],
            '#18' => ["<blockquote><pre><code>a\n</code></pre></blockquote>", [], "> ```\n> a\n> ```"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('codeSamplesProvider')]
    public function testCodeSamples(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function codeBlockLanguageClassPrefixProvider(): array
    {
        return [
            '#1' => ['<pre><code class="no-language-detection language-php">a</code></pre>', [], "```php\na\n```"],
            '#2' => ['<pre><code class="language-example-language-name">a</code></pre>', [], "```example-language-name\na\n```"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('codeBlockLanguageClassPrefixProvider')]
    public function testCodeBlockLanguageClassPrefix(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function preformatProvider(): array
    {
        return [
            '#1' => ["<pre>\n</pre>", [], "```\n```"],
            '#2' => ["<pre>\nfoo</pre>", [], "```\nfoo\n```"],
            '#3' => ["<pre>\nfoo\n</pre>", [], "```\nfoo\n```"],
            '#4' => ["<pre>\r\nfoo</pre>", [], "```\nfoo\n```"],
            '#5' => ["<pre>\n\nfoo</pre>", [], "```\n\nfoo\n```"],
            '#6' => ["<pre>\n\n</pre>", [], "```\n\n```"],
            '#7' => ["<pre>\n\n\n</pre>", [], "```\n\n\n```"],
            '#8' => ["<pre>\n</pre><pre>\n</pre>", [], "```\n```\n\n```\n```"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('preformatProvider')]
    public function testPreformat(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function codeContainingTextWhichLooksLikeDocumentTagsProvider(): array
    {
        return [
            '#1' => ['<pre><code>&lt;/body&gt;</code></pre>', [], "```\n</body>\n```"],
            '#2' => ['<pre><code>&lt;/html&gt;</code></pre>', [], "```\n</html>\n```"],
            '#3' => ['<pre><code>&lt;/head&gt;&lt;/body&gt;&lt;/html&gt;</code></pre>', [], "```\n</head></body></html>\n```"],
            '#4' => ['<p>a <code>&lt;/body&gt;&lt;/html&gt;</code></p>', [], 'a `</body></html>`'],
            '#5' => ['<!DOCTYPE html><pre><code>&lt;!DOCTYPE html&gt;&lt;/html&gt;</code></pre>', [], "```\n<!DOCTYPE html></html>\n```"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('codeContainingTextWhichLooksLikeDocumentTagsProvider')]
    public function testCodeContainingTextWhichLooksLikeDocumentTags(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function blocksAfterInlineContentStartOnTheirOwnLineProvider(): array
    {
        return [
            '#1' => ["<img src=\"a.png\" />\n<h3>A new header</h3>", [], "![](a.png)\n\n### A new header"],
            '#2' => ['<img src="a.png" /><p>Paragraph</p>', [], "![](a.png)\n\nParagraph"],
            '#3' => ['<a href="b.html"><img src="a.png" /></a><h3>A new header</h3>', [], "[![](a.png)](b.html)\n\n### A new header"],
            '#4' => ['<blockquote><img src="a.png" /><p>Paragraph</p></blockquote>', [], "> ![](a.png)\n> \n> Paragraph"],
            '#5' => ['<img src="a.png"><hr>', [], "![](a.png)\n\n---"],
            '#6' => ['<b>bold</b><p>P</p>', [], "**bold**\n\nP"],
            '#7' => ['<span>x</span><h1>H</h1>', [], "<span>x</span>\n\nH\n="],
            '#8' => ['<img src="a.png"><!-- c --><p>P</p>', [], "![](a.png)\n\nP"],
            '#9' => ['<img src="a.png"><p></p><p>P</p>', [], "![](a.png)\n\nP"],
            '#10' => ['<ul><li>a<p>b</p></li><li>c</li></ul>', [], "- a\n    \n    b\n- c"],
            '#11' => ['<ol><li>item<h3>H</h3></li></ol>', [], "1. item\n    \n    ### H"],
            '#12' => ['<ol><li>a<hr></li></ol>', [], "1. a\n    \n    ---"],
            '#13' => ['<ul><li>a<ul><li>b</li></ul></li></ul>', [], "- a\n    - b"],
            '#14' => ['<img src="a.png"><br><h1>H</h1>', [], "![](a.png)  \n\nH\n="],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('blocksAfterInlineContentStartOnTheirOwnLineProvider')]
    public function testBlocksAfterInlineContentStartOnTheirOwnLine(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function invisibleCharactersDoNotLeaveEmphasisTagsAloneProvider(): array
    {
        return [
            '#1' => ['<p><b>&#xFEFF;<br><code>c</code></b>x</p>', [], "﻿  \n<b>`c`</b>x"],
            '#2' => ['<p><i>&#xFEFF;<br><br><code>c</code></i>x</p>', [], '﻿<i><br><br>`c`</i>x'],
            '#3' => ['<p><b>a&#xFEFF;<br><code>c</code></b>x</p>', [], "<b>a﻿  \n`c`</b>x"],
            '#4' => ['<p>a<i>&#xFEFF;</i>b</p>', ['italic_style' => '_'], 'a﻿b'],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('invisibleCharactersDoNotLeaveEmphasisTagsAloneProvider')]
    public function testInvisibleCharactersDoNotLeaveEmphasisTagsAlone(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function carriageReturnsInRawHtmlDoNotEndListItemsProvider(): array
    {
        return [
            '#1' => ["<ul><li><style>\r</style></li><li><code>&lt;b&gt;</code></li></ul>", [], "- <style>\n    </style>\n- `<b>`"],
            '#2' => ["<ul><li><style>\r\n</style></li><li><code>&lt;b&gt;</code></li></ul>", [], "- <style>\n    </style>\n- `<b>`"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('carriageReturnsInRawHtmlDoNotEndListItemsProvider')]
    public function testCarriageReturnsInRawHtmlDoNotEndListItems(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function documentDoesNotStartWithFrontMatterProvider(): array
    {
        return [
            '#1' => ["<hr><pre><code>a\n---\n&lt;b&gt;</code></pre>", [], "***\n\n```\na\n---\n<b>\n```"],
            '#2' => ['<h6></h6><hr><p>a: b</p><hr>', [], "***\n\na: b\n\n---"],
            '#3' => ['<hr><p>Å---</p>', [], "***\n\nÅ---"],
            '#4' => ['<hr><p>a</p>', [], "---\n\na"],
            '#5' => ['<hr><p>é---</p>', [], "---\n\né---"],
            '#6' => ['<p>a</p><hr><p>b</p><hr>', [], "a\n\n---\n\nb\n\n---"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('documentDoesNotStartWithFrontMatterProvider')]
    public function testDocumentDoesNotStartWithFrontMatter(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function codeAndTextInALinkInsideOfNestedEmphasisProvider(): array
    {
        return [
            '#1' => ['<p><i>a <i>b</i></i> <code>*&lt;b&gt;</code></p>', [], '*a b* <code>&#42;&#60;b&#62;</code>'],
            '#2' => ['<p><b><b>~</b><b><code>&lt;b&gt;</code></b></b></p>', [], '**&#126;`<b>`**'],
            '#3' => ['<a href="u"><b>x]<b>(javascript:b)</b></b></a>', [], '[**x&#93;(javascript:b)**](u)'],
            '#4' => ['<a href="u"><i>!<i>[a</i></i></a>', [], '[*!&#91;a*](u)'],
            '#5' => ['<a href="u"><b>a<b><code>](&lt;b&gt;</code></b></b></a>', [], '[**a<code>&#93;&#40;&#60;b&#62;</code>**](u)'],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('codeAndTextInALinkInsideOfNestedEmphasisProvider')]
    public function testCodeAndTextInALinkInsideOfNestedEmphasis(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function tagsWhichMarkdownDoesNotRecognizeAreReplacedByTheirContentsProvider(): array
    {
        return [
            '#1' => ['<p><b>Note:</b><x_y>b</x_y></p>', [], '<b>Note:</b>b'],
            '#2' => ['<p><b>a<br><x_y><br>b</x_y></b></p>', [], "**a  \n<br>b**"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('tagsWhichMarkdownDoesNotRecognizeAreReplacedByTheirContentsProvider')]
    public function testTagsWhichMarkdownDoesNotRecognizeAreReplacedByTheirContents(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function linkAndImageAttributesStayInsideOfTheirSyntaxProvider(): array
    {
        return [
            '#1' => ['<a href="http://[::1]/">http://[::1]/</a>', [], '<http://%5B::1%5D/>'],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('linkAndImageAttributesStayInsideOfTheirSyntaxProvider')]
    public function testLinkAndImageAttributesStayInsideOfTheirSyntax(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function exclamationMarkBeforeALinkDoesNotMakeItAnImageProvider(): array
    {
        return [
            '#1' => ['<p>a<b>!</b><a href="u">x</a></p>', [], 'a<b>!</b>[x](u)'],
            '#2' => ['<p>a<b>!<a href="u">x</a>:</b>b</p>', [], 'a<b>\![x](u):</b>b'],
            '#3' => ['<div>\<span>!<a href="u">x</a><p>\!<a href="v">y</a></p></span></div>', ['strip_tags' => true], "\\\\\\![x](u)\n\n\\\\\\![y](v)"],
            '#4' => ['<div>\<p>!<a href="u">x</a></p></div>', ['strip_tags' => true], "\\\\\n\n\\![x](u)"],
            '#5' => ['<h2>- !<a href="u">x</a></h2>', [], "\\- \\![x](u)\n-----------"],
            '#6' => ['<h2>1. a!<a href="u">x</a></h2>', [], "1\\. a\\![x](u)\n-------------"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('exclamationMarkBeforeALinkDoesNotMakeItAnImageProvider')]
    public function testExclamationMarkBeforeALinkDoesNotMakeItAnImage(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function linkTo0IsNotTreatedAsRawHtmlProvider(): array
    {
        return [
            '#1' => ['<p><a href="0">a<br>b</a> <code>c</code></p>', [], "[a  \nb](0) `c`"],
            '#2' => ['<p><a href="0">a<br>b</a> <a href="https://e.com">https://e.com</a></p>', [], "[a  \nb](0) <https://e.com>"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('linkTo0IsNotTreatedAsRawHtmlProvider')]
    public function testLinkTo0IsNotTreatedAsRawHtml(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function codeBlockStaysInsideOfItsListItemProvider(): array
    {
        return [
            '#1' => ["<ul><li><pre><code>a\r**b**</code></pre></li></ul>", [], "-   ```\n    a\n    **b**\n    ```"],
            '#2' => ['<ol start="1000000000"><li><pre>a</pre></li></ol>', [], "1.  ```\n    a\n    ```"],
            '#3' => ['<ul><li>y</li>t<ol><li><pre>a</pre></li></ol></ul>', [], "- y\nt\n\n1.  ```\n    a\n    ```"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('codeBlockStaysInsideOfItsListItemProvider')]
    public function testCodeBlockStaysInsideOfItsListItem(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function carriageReturnsInPreAreOutputAsNewlinesProvider(): array
    {
        return [
            '#1' => ["<ul><li>x<pre>```&#13;a\n&lt;b&gt;\n```</pre></li></ul>", [], "- x\n    \n    ```\n    a\n    <b>\n    ```"],
            '#2' => ["<ol><li><pre>```\na&#13;&lt;b&gt;\n```</pre></li></ol>", [], "1.  ```\n    a\n    <b>\n    ```"],
            '#3' => ['<ul><li>x<pre><code>a&#13;&lt;b&gt;&#13;&#10;c</code></pre></li></ul>', [], "- x\n    \n    ```\n    a\n    <b>\n    c\n    ```"],
            '#4' => ['<ul><li>x<pre>a&#13;&lt;b&gt;</pre></li></ul>', [], "- x\n    \n    ```\n    a\n    <b>\n    ```"],
            '#5' => ['<pre>&#13;&#10;a&#13;&#13;b</pre>', [], "```\na\n\nb\n```"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('carriageReturnsInPreAreOutputAsNewlinesProvider')]
    public function testCarriageReturnsInPreAreOutputAsNewlines(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function listMarkerAfterLineBreakIsEscapedOnItsOwnProvider(): array
    {
        return [
            '#1' => ['<ul><li>Steps:<br>1. a<br>2) b</li></ul>', [], "- Steps:  \n    1\\. a  \n    2\\) b"],
            '#2' => ['<ol><li><b>a</b><br>10. <i>b</i></li></ol>', [], "1. **a**  \n    10\\. *b*"],
            '#3' => ['<blockquote>a<br>- b<br>+ c<br>1. d</blockquote>', [], "> a  \n> \\- b  \n> \\+ c  \n> 1\\. d"],
            '#4' => ['<blockquote><ul><li>a<br>1. b</li></ul></blockquote>', [], "> - a  \n>     1\\. b"],
            '#5' => ["<ul><li>a<br>\n  1. b<br>\n  - c</li></ul>", [], "- a  \n     1\\. b  \n     \\- c"],
            '#6' => ['<blockquote>a<br> - b<br><br> 2. c</blockquote>', [], "> a  \n>  \\- b  \n>   \n>  2\\. c"],
            '#7' => ['<blockquote><div>a</div>b<br>1. c<br>- d</blockquote>', [], "> <div>a</div>\n> \n> b  \n> 1\\. c  \n> \\- d"],
            '#8' => ['<ul><li><div>a</div><br> 2) b</li></ul>', [], "- <div>a</div>  \n     2&#41; b"],
            '#9' => ['<blockquote>a<div>b</div>c<br>1. d</blockquote>', [], "> a<div>b</div>c  \n> 1&#46; d"],
            '#10' => ['<div>a</div><blockquote>b<br>1. c</blockquote>', [], "<div>a</div>\n\n> b  \n> 1\\. c"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('listMarkerAfterLineBreakIsEscapedOnItsOwnProvider')]
    public function testListMarkerAfterLineBreakIsEscapedOnItsOwn(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function entitiesInUrlsAreNotDecodedProvider(): array
    {
        return [
            '#1' => ['<a href="http://example.com/?a=1&amp;b=2">http://example.com/?a=1&amp;b=2</a>', [], '<http://example.com/?a=1&b=2>'],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('entitiesInUrlsAreNotDecodedProvider')]
    public function testEntitiesInUrlsAreNotDecoded(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function delimitersAreNotTooLongForParsersProvider(): array
    {
        return [
            '#1' => ['<pre>' . str_repeat('`', 254) . "x\n&lt;b&gt;</pre>", [], str_repeat('`', 255) . "\n" . str_repeat('`', 254) . "x\n<b>\n" . str_repeat('`', 255)],
            '#2' => ['<pre>' . str_repeat('`', 255) . "x\n&lt;b&gt;</pre>", [], '<pre><code>' . str_repeat('&#96;', 255) . 'x&#10;&#60;b&#62;&#10;</code></pre>'],
            '#3' => ['<pre><code>' . str_repeat('`', 255) . "x\n&lt;b&gt;</code></pre>", [], '<pre><code>' . str_repeat('&#96;', 255) . 'x&#10;&#60;b&#62;&#10;</code></pre>'],
            '#4' => ['<pre>' . str_repeat('`', 256) . "\n`\n&lt;b&gt;\n" . str_repeat('`', 256) . "\n</pre>", [], '<pre><code>' . str_repeat('&#96;', 256) . '&#10;&#96;&#10;&#60;b&#62;&#10;' . str_repeat('&#96;', 256) . '&#10;</code></pre>'],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('delimitersAreNotTooLongForParsersProvider')]
    public function testDelimitersAreNotTooLongForParsers(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function textOnItsOwnLineDoesNotMakeATableProvider(): array
    {
        return [
            '#1' => ['<p>a</p><p>--</p><ul><li>a</li><li>-</li></ul><h3>-</h3>', [], "a\n\n\\--\n\n- a\n- \\-\n\n### -"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('textOnItsOwnLineDoesNotMakeATableProvider')]
    public function testTextOnItsOwnLineDoesNotMakeATable(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function preserveCommentsProvider(): array
    {
        return [
            '#1' => ['<!-- Test comment --><p>Test</p><!-- Test comment -->', ['preserve_comments' => true], "<!-- Test comment -->\n\nTest\n\n<!-- Test comment -->"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('preserveCommentsProvider')]
    public function testPreserveComments(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function commentMatchingEncodingHintIsPreservedProvider(): array
    {
        return [
            '#1' => ['<!--?xml encoding="UTF-8"--><p>café</p>', ['preserve_comments' => true], "<!--?xml encoding=\"UTF-8\"-->\n\ncafé"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('commentMatchingEncodingHintIsPreservedProvider')]
    public function testCommentMatchingEncodingHintIsPreserved(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function preserveCommentOrderProvider(): array
    {
        return [
            '#1' => ['<!-- 1 --><!-- 2 --><p>Test</p><!-- 3 -->', ['preserve_comments' => true], "<!-- 1 -->\n\n<!-- 2 -->\n\nTest\n\n<!-- 3 -->"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('preserveCommentOrderProvider')]
    public function testPreserveCommentOrder(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function lineFeedsSeparateInlineContentProvider(): array
    {
        return [
            '#1' => ["<p><a href='url'>hello</a>\nworld</p>", [], '[hello](url) world'],
            '#2' => ["<p><strong>one</strong>\n<strong>two</strong></p>", [], '**one** **two**'],
            '#3' => ["<p>hello<strong>\nworld</strong></p>", [], 'hello **world**'],
            '#4' => ["<p><a href='url'>hello</a><span>\nworld</span></p>", ['strip_tags' => true], '[hello](url) world'],
            '#5' => ["<p>hello<!-- omitted --><strong>\nworld</strong></p>", [], 'hello **world**'],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('lineFeedsSeparateInlineContentProvider')]
    public function testLineFeedsSeparateInlineContent(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function divsProvider(): array
    {
        return [
            '#1' => ['<div>Hello</div><div>World</div>', [], "<div>Hello</div>\n\n<div>World</div>"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('divsProvider')]
    public function testDivs(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function nonBreakingSpacesProvider(): array
    {
        return [
            '#1' => ['<p>This is a test and&nbsp;test</p>', [], 'This is a test and test'],
            '#2' => ["<p>12,50  € \n total</p>", [], '12,50  € total'],
            '#3' => ['<p>12&#x202F;€ and 1&#x2007;000</p>', [], '12 € and 1 000'],
            '#4' => ['<p><a href="u">a&nbsp;b</a> <span>c</span>&nbsp;<span>d</span></p>', [], '[a b](u) <span>c</span> <span>d</span>'],
            '#5' => ['<ul><li>a&nbsp;b</li></ul>', [], '- a b'],
            '#6' => ['<p>foo&nbsp;<br>bar</p>', [], "foo   \nbar"],
            '#7' => ['<p>&nbsp;- not a list</p>', [], ' - not a list'],
            '#8' => ['<blockquote><p>&nbsp;- not a list</p></blockquote>', [], '>  - not a list'],
            '#9' => ['<ul><li><p>&nbsp;- not a list</p></li><li>&nbsp;- nor this</li></ul>', [], "-  - not a list\n-  - nor this"],
            '#10' => ['<p><strong>Total:&nbsp;</strong>12,50&nbsp;€</p>', [], '**Total:** 12,50 €'],
            '#11' => ['<p>a<b>&nbsp;x</b>b</p>', [], 'a **x**b'],
            '#12' => ['<p>a<b>b&nbsp;</b><b>c</b>d</p>', [], 'a**b c**d'],
            '#13' => ['<p>a<em>&nbsp;</em>b</p>', [], 'a b'],
            '#14' => ['<p>a<em>&nbsp; b</em>c<em>d &nbsp;</em>e</p>', [], 'a  *b*c*d*  e'],
            '#15' => ['<p>a</p>&nbsp;<pre>b</pre> <table><tr><td>c</td></tr></table>', [], "a\n\n```\nb\n```\n\n<table><tr><td>c</td></tr></table>"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('nonBreakingSpacesProvider')]
    public function testNonBreakingSpaces(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function sanitizationProvider(): array
    {
        return [
            '#1' => ['<p>Foo<br>=<br>Bar<br>===<br>a = b<br>= =<br>=<em>x</em></p>', [], "Foo  \n\\=  \nBar  \n\\===  \na = b  \n= =  \n=*x*"],
            '#2' => ['<p>Foo<br>   ===&nbsp;</p>', [], "Foo  \n \\==="],
            '#3' => ['<p>Foo<br>=<br>Bar</p>', ['hard_break' => true], "Foo\n\\=\nBar"],
            '#4' => ['<ul><li>Foo<br>=</li><li>Bar<br>---</li></ul>', [], "- Foo  \n    \\=\n- Bar  \n    \\---"],
            '#5' => ['<blockquote>Foo<br>=<br>Bar<br>-</blockquote>', [], "> Foo  \n> \\=  \n> Bar  \n> \\-"],
            '#6' => ['<h1>Foo<br>=</h1>', [], "Foo  \n\\=\n========"],
            '#7' => ['<ul><li>Foo<br>=<pre>x</pre></li></ul>', [], "- Foo  \n    \\=\n    \n    ```\n    x\n    ```"],
            '#8' => ['<p><u>Foo<br>Bar</u><br>=</p>', [], "<u>Foo  \nBar</u>  \n\\="],
            '#9' => ['<p>Foo<br> 1) Bar</p>', [], "Foo  \n 1\\) Bar"],
            '#10' => ["<p>\n  # Foo\n</p>", [], ' \# Foo'],
            '#11' => ['<p>Foo<br> ###### Bar</p>', [], "Foo  \n \\###### Bar"],
            '#12' => ['<p>Foo<br> #</p>', [], "Foo  \n \\#"],
            '#13' => ['<blockquote> # Foo</blockquote>', [], '> \# Foo'],
            '#14' => ['<ul><li> ## Foo</li></ul>', [], '- \## Foo'],
            '#15' => ['<ul><li>Foo<br> # Bar</li></ul>', [], "- Foo  \n     \\# Bar"],
            '#16' => ['<blockquote>Foo<br> # Bar</blockquote>', [], "> Foo  \n>  \\# Bar"],
            '#17' => ['<div> # Foo</div>', ['strip_tags' => true], '\# Foo'],
            '#18' => ['<h2> # Foo</h2>', [], " \\# Foo\n-------"],
            '#19' => ['<p>Foo</p> # Bar', [], "Foo\n\n \\# Bar"],
            '#20' => ['<p>Foo<br><b> </b><i> </i> 1. Bar</p>', [], "Foo  \n   1\\. Bar"],
            '#21' => ['<p>Foo<br><b> </b><i> </i> # Bar</p>', [], "Foo  \n   \\# Bar"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('sanitizationProvider')]
    public function testSanitization(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function contentsAfterRootElementProvider(): array
    {
        return [
            '#1' => ['<html><body><p>a</p></body></html><html><head><title>t</title></head><body class="x"><p>b</p></body></html>', ['strip_tags' => true], "a\n\nt\n\nb"],
            '#2' => ['<p>a</p></body><div><p>b</p><body><pre>&lt;img&gt;</pre></div>', [], "a\n\n<div>b\n\n<wbr><body>\n\n<pre>&#60;img&#62;</pre>\n\n</body></div>"],
            '#3' => ['<p>a</p></body><div><p>b</p><body><code>&lt;b&gt;</code></div>', [], "a\n\n<div>b\n\n<wbr><body><code>&#60;b&#62;</code></body></div>"],
            '#4' => ['<title>a</title></head></html><p>b</p>', ['strip_tags' => true], "a\n\nb"],
            '#5' => ['<!-- c --><title>a</title>', ['preserve_comments' => true], "<!-- c -->\n\n<title>a</title>"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('contentsAfterRootElementProvider')]
    public function testContentsAfterRootElement(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function longRunsOfEmptySiblingsProvider(): array
    {
        return [
            '#1' => ['<p>\<!---->\<!---->\<!---->\<!---->\<!---->\<!---->\<!---->\<!---->\<!---->\<!---->\<!---->\<!---->\<!---->\<!---->\<!---->\<!---->\<!---->\<!---->\<!---->\<!---->\<!---->\<!---->\<!---->\<!---->\<!---->\<!---->\<!---->\<!---->\<!---->\<!---->\<!---->\<!---->\<!---->\<!---->\<!---->\<!---->\<!---->\<!---->\<!---->\<!---->\<!---->\<!---->\<!---->\<!---->\<!---->\<!---->\<!---->\<!---->\<!---->\<!----><code>x</code></p>', [], '\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\<code>x</code>'],
            '#2' => ['<p>a</p><div>' . str_repeat('<p></p>', 30) . '<section>' . str_repeat('<p></p>', 30) . '<section>' . str_repeat('<p></p>', 30) . '<section>' . str_repeat('<p></p>', 30) . '<section>' . str_repeat('<p></p>', 30) . '<section><p>b</p></section></section></section></section></section></div>', ['strip_tags' => true], "a\n\n\n\nb"],
            '#3' => [str_repeat('<p></p>', 30) . '<section>' . str_repeat('<p></p>', 30) . '<section>' . str_repeat('<p></p>', 30) . '<section>' . str_repeat('<p></p>', 30) . '<section>' . str_repeat('<p></p>', 30) . '<section><ul><li><pre>&lt;b&gt;</pre></li></ul></section></section></section></section></section>', ['strip_tags' => true], "-   ```\n    <b>\n    ```"],
            '#4' => ['<ul><li>a<p></p><p></p><p></p><p></p><p></p><p></p><p></p><p></p><p></p><p></p><section><p></p><p></p><p></p><p></p><p></p><p></p><p></p><p></p><p></p><p></p><section><p></p><p></p><p></p><p></p><p></p><p></p><p></p><p></p><p></p><p></p><section><p></p><p></p><p></p><p></p><p></p><p></p><p></p><p></p><p></p><p></p><section><p></p><p></p><p></p><p></p><p></p><p></p><p></p><p></p><p></p><p></p><section><ul><li><pre>&lt;b&gt;</pre></li></ul></section></section></section></section></section></li></ul>', ['strip_tags' => true], "- a\n    \n    \n    -   ```\n        <b>\n        ```"],
            '#5' => ['<ul><li>a<section>' . str_repeat('<p></p>', 101) . '<ul><li><pre>&lt;b&gt;</pre></li></ul></section></li></ul>', ['strip_tags' => true], "- a\n    \n    \n    - <pre>&#60;b&#62;</pre>"],
            '#6' => ['<ul><li>a' . str_repeat('<p></p>', 30) . '<section>' . str_repeat('<p></p>', 30) . '<section>' . str_repeat('<p></p>', 30) . '<section>' . str_repeat('<p></p>', 30) . '<section>' . str_repeat('<p></p>', 30) . '<section><ul><li><pre>&lt;b&gt;</pre></li></ul></section></section></section></section></section></li></ul>', ['strip_tags' => true], "- a\n    \n    \n    - <pre>&#60;b&#62;</pre>"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('longRunsOfEmptySiblingsProvider')]
    public function testLongRunsOfEmptySiblings(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function spacesBeforeANestedListDoNotIndentItsMarkerProvider(): array
    {
        return [
            '#1' => ['<ol><li><p>a</p> <!--b--> <!--c--> <ol><li>d<ul><li><pre>&lt;b&gt;</pre></li></ul></li></ol></li></ol>', [], "1. a\n    \n      \n    1. d\n        -   ```\n            <b>\n            ```"],
            '#2' => ['<ol><li><p>a</p> <b></b> <i></i> <ul><li><pre>&lt;b&gt;</pre></li></ul></li></ol>', [], "1. a\n    \n      \n    -   ```\n        <b>\n        ```"],
            '#3' => ['<ul><li><p>a</p> <ul><li>b</li></ul></li></ul>', [], "- a\n    \n    - b"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('spacesBeforeANestedListDoNotIndentItsMarkerProvider')]
    public function testSpacesBeforeANestedListDoNotIndentItsMarker(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function nestedOrderedListWhichCannotInterruptAParagraphProvider(): array
    {
        return [
            '#1' => ['<ul><li>a<ol><li><pre>&lt;b&gt;</pre></li></ol></li></ul>', [], "- a\n    1.  ```\n        <b>\n        ```"],
            '#2' => ['<ul><li>a<ol start="2"><li><pre>&lt;b&gt;</pre></li></ol></li></ul>', [], "- a\n    \n    2.  ```\n        <b>\n        ```"],
            '#3' => ['<ul><li>a<ol start="0"><li><pre>&lt;b&gt;</pre></li></ol></li></ul>', [], "- a\n    \n    0.  ```\n        <b>\n        ```"],
            '#4' => ['<ul><li>a<ol><li></li><li><pre>&lt;b&gt;</pre></li></ol></li></ul>', [], "- a\n    \n    1. \n    2.  ```\n        <b>\n        ```"],
            '#5' => ['<ul><li><p>a</p><ol start="2"><li><pre>&lt;b&gt;</pre></li></ol></li></ul>', [], "- a\n    \n    2.  ```\n        <b>\n        ```"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('nestedOrderedListWhichCannotInterruptAParagraphProvider')]
    public function testNestedOrderedListWhichCannotInterruptAParagraph(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }
}
