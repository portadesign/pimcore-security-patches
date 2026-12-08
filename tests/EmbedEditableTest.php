<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests;

#[\PHPUnit\Framework\Attributes\Group('CVE-2026-5362')]
final class EmbedEditableTest extends \PHPUnit\Framework\TestCase
{
    protected function setUp(): void
    {
        \Pimcore\Cache::clearTag('embed');
    }

    protected function tearDown(): void
    {
        \Pimcore\Cache::clearTag('embed');
    }

    /**
     * @return array<string, array{string}>
     */
    public static function maliciousUrlProvider(): array
    {
        return [
            'attribute breakout' => ['https://example.com/"onmouseover="alert(1)'],
            'single quote breakout' => ["https://example.com/'onmouseover='alert(1)"],
            'angle brackets inside the url' => ['https://example.com/<script>alert(1)</script>'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('maliciousUrlProvider')]
    public function testFrontendNeverOutputsMarkupFromTheStoredValue(string $url): void
    {
        $html = $this->frontend($url);

        $this->assertSame('', $html);
    }

    public function testAdminPreviewNeverOutputsMarkupFromTheStoredValue(): void
    {
        $admin = $this->embed('<script>alert(1)</script>')->admin();

        $this->assertStringNotContainsString('<script', $admin);
    }

    public function testValueStoredThroughEditmodeIsOutputEscaped(): void
    {
        $embed = new \Pimcore\Model\Document\Editable\Embed();
        $embed->setName('pd_sec_embed');
        $embed->setDataFromEditmode(['url' => 'https://example.com/a?x=1&y=2']);

        $this->assertSame('https://example.com/a?x=1&amp;y=2', $embed->frontend());
    }

    public function testPlainUrlIsOutputEscaped(): void
    {
        $html = $this->frontend('https://example.com/page?a=1&b=2');

        $this->assertSame('https://example.com/page?a=1&amp;b=2', $html);
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function internationalUrlProvider(): array
    {
        return [
            'unicode host and path with query' => ['http://müller.de/straße?q=ä&x=1', 'http://müller.de/straße?q=ä&amp;x=1'],
            'punycode host' => ['https://xn--mller-kva.de/', 'https://xn--mller-kva.de/'],
            'non latin host and path' => ['https://例え.テスト/パス', 'https://例え.テスト/パス'],
            'upper case scheme and host' => ['HTTPS://MÜLLER.DE/', 'HTTPS://MÜLLER.DE/'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('internationalUrlProvider')]
    public function testInternationalUrlIsOutputEscapedByFrontend(string $url, string $expected): void
    {
        $this->assertSame($expected, $this->frontend($url));
    }

    public function testInternationalUrlIsOutputEscapedByAdminPreview(): void
    {
        $this->assertStringContainsString('http://müller.de/straße?q=ä&amp;x=1', $this->embed('http://müller.de/straße?q=ä&x=1')->admin());
    }

    /**
     * @return array<string, array{string}>
     */
    public static function rejectedInternationalUrlProvider(): array
    {
        return [
            'no-break space then handler' => ["https://müller.de/\u{00A0}onmouseover=alert(1)"],
            'right to left override' => ["https://müller.de/\u{202E}gpj.exe"],
            'latin-1 encoded host' => ["https://m\xFCller.de/"],
            'invalid utf-8 in the path' => ["https://müller.de/\xC3"],
            'javascript scheme with unicode host' => ['javascript://müller.de/%0Aalert(1)'],
            'ideographic space' => ["https://müller.de/\u{3000}x"],
            'zero width space' => ["https://müller.de/\u{200B}x"],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('rejectedInternationalUrlProvider')]
    public function testInternationalUrlWithControlSeparatorOrBrokenEncodingIsRejected(string $url): void
    {
        $this->assertSame('', $this->frontend($url));
    }

    public function testAdminPreviewRejectsInternationalUrlWithSeparator(): void
    {
        $admin = $this->embed("https://müller.de/\u{00A0}onmouseover=alert(1)")->admin();

        $this->assertStringNotContainsString('onmouseover', $admin);
        $this->assertStringNotContainsString('müller', $admin);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function urlWithoutAuthorityProvider(): array
    {
        return [
            'scheme without slashes' => ['http:example.com'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('urlWithoutAuthorityProvider')]
    public function testUrlWithoutHostIsRejected(string $url): void
    {
        $this->assertSame('', $this->frontend($url));
    }

    public function testHostWithoutDotIsOutputEscaped(): void
    {
        $this->assertSame('http://localhost/a?x=1&amp;y=2', $this->frontend('http://localhost/a?x=1&y=2'));
    }

    public function testFullwidthAngleBracketsInTheUrlStayInert(): void
    {
        $html = $this->frontend('https://müller.de/＜script＞alert(1)＜/script＞');

        $this->assertSame('https://müller.de/＜script＞alert(1)＜/script＞', $html);
    }

    public function testProviderUrlStillEmbedsWithoutNetworkAccess(): void
    {
        $embed = $this->embed('https://www.youtube.com/watch?v=dQw4w9WgXcQ');
        $embed->setConfig(['fake_responses' => \Embera\Embera::ONLY_FAKE_RESPONSES]);

        $html = (string) $embed->frontend();

        $this->assertStringContainsString('<iframe', $html);
        $this->assertStringContainsString('youtube.com/embed/dQw4w9WgXcQ', $html);
    }

    public function testEmptyUrlProducesNoOutput(): void
    {
        $this->assertSame('', $this->frontend(''));
    }

    private function frontend(string $url): string
    {
        return (string) $this->embed($url)->frontend();
    }

    private function embed(string $url): \Pimcore\Model\Document\Editable\Embed
    {
        $embed = new \Pimcore\Model\Document\Editable\Embed();
        $embed->setName('pd_sec_embed');
        $embed->setDataFromResource(serialize(['url' => $url]));

        return $embed;
    }
}
