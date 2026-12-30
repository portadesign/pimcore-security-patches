<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests\ThirdParty;

final class HtmlToMarkdownPimcoreMailTextTest extends \PHPUnit\Framework\TestCase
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
    public static function mailBodyProvider(): array
    {
        $html = [
            'headings' => '<h1>Order confirmation</h1><h2>Summary</h2><h3>Details</h3><p>Thank you for your order.</p>',
            'links' => '<p>See <a href="https://example.com/orders/42?x=1&amp;y=2">your order</a>, <a href="https://example.com">https://example.com</a> or <a href="mailto:info@example.com">info@example.com</a>.</p>',
            'link with title' => '<p><a href="https://example.com/a" title="Open order">Order</a></p>',
            'lists' => '<ul><li>First</li><li>Second <strong>bold</strong></li></ul><ol><li>One</li><li>Two</li></ol><ul><li>Three<ul><li>Nested</li></ul></li></ul>',
            'ordered start' => '<ol start="3"><li>Three</li><li>Four</li></ol>',
            'image' => '<p><img src="https://example.com/logo.png" alt="Company logo"> <img src="/var/assets/a.jpg" alt="Photo" title="A photo"></p>',
            'table' => '<table border="0" cellpadding="4"><tr><th>Item</th><th>Qty</th></tr><tr><td>Chair</td><td>2</td></tr></table><p>Total: 2</p>',
            'emphasis and breaks' => '<p><strong>Name:</strong> Alex<br><em>Note:</em> call back<br>Thanks</p>',
            'blockquote and hr' => '<blockquote><p>Quoted reply</p></blockquote><hr><p>Footer</p>',
            'pre and code' => '<p>Your code: <code>ABC-123</code></p><pre>line 1' . "\n" . 'line 2</pre>',
        ];
        $text = [
            'headings' => 'Order confirmation
==================

Summary
-------

### Details

Thank you for your order.',
            'links' => 'See [your order](https://example.com/orders/42?x=1&y=2), <https://example.com> or <info@example.com>.',
            'link with title' => '[Order](https://example.com/a "Open order")',
            'lists' => '- First
- Second **bold**

1. One
2. Two

- Three
    - Nested',
            'ordered start' => '3. Three
4. Four',
            'image' => '![Company logo](https://example.com/logo.png) ![Photo](/var/assets/a.jpg "A photo")',
            'table' => '<table border="0" cellpadding="4"><tr><th>Item</th><th>Qty</th></tr><tr><td>Chair</td><td>2</td></tr></table>

Total: 2',
            'emphasis and breaks' => '**Name:** Alex  
*Note:* call back  
Thanks',
            'blockquote and hr' => '> Quoted reply

---

Footer',
            'pre and code' => 'Your code: `ABC-123`

```
line 1
line 2
```',
        ];

        $rows = [];
        foreach ($html as $name => $body) {
            $rows[$name] = [$body, $text[$name]];
        }

        return $rows;
    }

    #[\PHPUnit\Framework\Attributes\Group('GHSA-8m5h-gv5q-jmp5')]
    #[\PHPUnit\Framework\Attributes\Group('GHSA-r2cp-59h5-vgjj')]
    #[\PHPUnit\Framework\Attributes\DataProvider('mailBodyProvider')]
    public function testControlPlainTextMailBodyIsUnchanged(string $html, string $expected): void
    {
        $converter = new \League\HTMLToMarkdown\HtmlConverter();
        $converter->getConfig()->merge(['ignore_errors' => true]);

        self::assertSame($expected, $converter->convert($html));
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function mailBodyWithKeptTagsProvider(): array
    {
        return [
            'layout divs and spans' => ['<div class="header"><span style="color:#333">Hello</span> customer</div><div><p>Body text</p></div>', "<div class=\"header\"><span style=\"color:#333\">Hello</span> customer</div>\n\n<div>Body text\n\n</div>"],
            'full mail document' => ['<!DOCTYPE html><html><head><title>Mail</title><style>p{color:red}</style></head><body><h1>Hi Alex</h1><p>Your <a href="https://example.com/reset?token=abc">password reset link</a>.</p><ul><li>valid 24 h</li></ul></body></html>', "<title>Mail</title>\n<style>p{color:red}</style>\n</head><body>Hi Alex\n=======\n\nYour [password reset link](https://example.com/reset?token=abc).\n\n- valid 24 h"],
        ];
    }

    #[\PHPUnit\Framework\Attributes\Group('GHSA-pgg8-xfc5-wqqr')]
    #[\PHPUnit\Framework\Attributes\DataProvider('mailBodyWithKeptTagsProvider')]
    public function testKeptTagsInAPlainTextMailBodyStandOnTheirOwn(string $html, string $expected): void
    {
        $converter = new \League\HTMLToMarkdown\HtmlConverter();
        $converter->getConfig()->merge(['ignore_errors' => true]);

        self::assertSame($expected, $converter->convert($html));
    }

    #[\PHPUnit\Framework\Attributes\Group('GHSA-pgg8-xfc5-wqqr')]
    public function testErrorHandlingOfLibxmlIsLeftAsItWas(): void
    {
        $previous = libxml_use_internal_errors(false);

        try {
            (new \League\HTMLToMarkdown\HtmlConverter())->convert('<p>a</b></p>');

            self::assertFalse(libxml_use_internal_errors(false));
        } finally {
            libxml_use_internal_errors($previous);
        }
    }

    #[\PHPUnit\Framework\Attributes\Group('GHSA-qwh3-w46j-mj7q')]
    public function testListInAnOrderedItemIsIndentedByFourColumns(): void
    {
        $converter = new \League\HTMLToMarkdown\HtmlConverter();

        self::assertSame("1. One\n2. Two\n    - Nested", $converter->convert('<ol><li>One</li><li>Two<ul><li>Nested</li></ul></li></ol>'));
    }

    #[\PHPUnit\Framework\Attributes\Group('GHSA-qwh3-w46j-mj7q')]
    public function testRuleAtTheStartOfABulletItemIsReadInPlaceOfTheItem(): void
    {
        $converter = new \League\HTMLToMarkdown\HtmlConverter();

        self::assertSame("- ---\n    \n    a\n- b", $converter->convert('<ul><li><hr>a</li><li>b</li></ul>'));
    }

    #[\PHPUnit\Framework\Attributes\Group('PD-2026-016')]
    public function testCommentsAroundAMailDocumentStayOutOfThePlainText(): void
    {
        $converter = new \League\HTMLToMarkdown\HtmlConverter();
        $converter->getConfig()->merge(['ignore_errors' => true]);

        $text = $converter->convert('<!-- Mail template v2 --><!DOCTYPE html><html><head><title>Mail</title></head><body><h1>Hi Alex</h1><p>Text</p></body></html><!-- end -->');

        self::assertSame("<title>Mail</title>\n</head><body>Hi Alex\n=======\n\nText", $text);
    }
}
