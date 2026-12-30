<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests\ThirdParty;

#[\PHPUnit\Framework\Attributes\Group('GHSA-q66f-692c-7294')]
final class HtmlToMarkdownAutolinkTest extends \PHPUnit\Framework\TestCase
{
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\HtmlToMarkdownRendering;

    private const URL = 'https://autofocus/contenteditable/onfocus=alert(1)';

    private const MAIL = 'a/onfocus=b@example.com';

    private const EVENT_HANDLER_TAG = '~<[a-z][^\s/>]*/[^>]*\bon[a-z]+=~i';

    /**
     * @return array<string, array{string, array<string, mixed>}>
     */
    public static function rawHtmlContextProvider(): array
    {
        $link = '<a href="' . self::URL . '">' . self::URL . '</a>';

        return [
            'div' => ['<div>' . $link . '</div>', []],
            'section' => ['<section>' . $link . '</section>', []],
            'table cell' => ['<table><tr><td>' . $link . '</td></tr></table>', []],
            'paragraph after a div' => ['<div>a</div><p>' . $link . '</p>', []],
            'span after a break' => ['<span><br>' . $link . '</span>', []],
            'div in a list item' => ['<ul><li><div>' . $link . '</div></li></ul>', []],
            'after a kept comment' => ['<!-- c -->' . $link, ['strip_tags' => true, 'preserve_comments' => true]],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('rawHtmlContextProvider')]
    public function testLinkInRawHtmlDoesNotBecomeATagWithAnEventHandler(string $html, array $options): void
    {
        $markdown = self::convert(html: $html, options: $options);

        self::assertDoesNotMatchRegularExpression(self::EVENT_HANDLER_TAG, self::renderHtml(markdown: $markdown));
        self::assertStringContainsString('[' . self::URL . '](' . self::URL . ')', $markdown);
    }

    /**
     * @return array<string, array{array<string, mixed>}>
     */
    public static function mailOptionsProvider(): array
    {
        return [
            'default options' => [[]],
            'use_autolinks off' => [['use_autolinks' => false]],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('mailOptionsProvider')]
    public function testMailLinkInADivDoesNotBecomeATagWithAnEventHandler(array $options): void
    {
        $markdown = self::convert(html: '<div><a href="mailto:' . self::MAIL . '">' . self::MAIL . '</a></div>', options: $options);

        self::assertDoesNotMatchRegularExpression(self::EVENT_HANDLER_TAG, self::renderHtml(markdown: $markdown));
        self::assertStringContainsString('[' . self::MAIL . '](mailto:' . self::MAIL . ')', $markdown);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function exclamationMarkProvider(): array
    {
        $link = '<a href="https://e.com/x/a=1">https://e.com/x/a=1</a>';

        return [
            'in a paragraph' => ['<p>Hi!' . $link . '</p>'],
            'in a div after a paragraph' => ['<div><p>Head</p>Hi!' . $link . '</div>'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('exclamationMarkProvider')]
    public function testControlLinkAfterAnExclamationMarkDoesNotBecomeAnImage(string $html): void
    {
        $markdown = self::convert(html: $html);

        foreach ([false, true] as $gfm) {
            $rendered = self::renderHtml(markdown: $markdown, gfm: $gfm);

            self::assertStringNotContainsString('<img', $rendered);
            self::assertStringContainsString('<a href="https://e.com/x/a=1"', $rendered);
        }
    }

    /**
     * @return array<string, array{string, array<string, mixed>, string}>
     */
    public static function escapedExclamationMarkProvider(): array
    {
        $link = '<a href="u">x</a>';

        return [
            'before an empty element and the link' => ['<p>Hello!<em></em>' . $link . '</p>', [], 'Hello\![x](u)'],
            'before a link in a div' => ['<div>Hello!' . $link . '</div>', [], '<div>Hello&#33;[x](u)</div>'],
            'before a stripped span starting with an empty element' => ['<p>Hello!<span><b></b>' . $link . '.</span></p>', ['strip_tags' => true], 'Hello\![x](u).'],
            'before a link holding a div' => ['!<a href="u"><div>y</div></a>', [], '\![<div>y</div>](u)'],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('escapedExclamationMarkProvider')]
    public function testExclamationMarkBeforeALinkIsEscaped(string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html, options: $options));
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function separatedExclamationMarkProvider(): array
    {
        $link = '<a href="u">x</a>';

        return [
            'emphasis between it and the link' => ['<p>Hello!<em>' . $link . '</em></p>', 'Hello!*[x](u)*'],
            'line break between it and the link' => ['<p>Hello!<br>' . $link . '</p>', "Hello!  \n[x](u)"],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('separatedExclamationMarkProvider')]
    public function testControlExclamationMarkNotRightBeforeALinkIsNotEscaped(string $html, string $expected): void
    {
        self::assertSame($expected, self::convert(html: $html));
    }

    public function testSlashedUrlInAParagraphIsWrittenAsALink(): void
    {
        self::assertSame('[' . self::URL . '](' . self::URL . ')', self::convert(html: '<p><a href="' . self::URL . '">' . self::URL . '</a></p>'));
    }
}
