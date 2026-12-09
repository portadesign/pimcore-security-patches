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
            'image with handler' => ['<img src=x onerror=alert(1)>'],
            'script tag' => ['<script>alert(1)</script>'],
            'script before a provider url' => ['<script>alert(1)</script> https://www.youtube.com/watch?v=dQw4w9WgXcQ'],
            'attribute breakout' => ['https://example.com/"onmouseover="alert(1)'],
            'single quote breakout' => ["https://example.com/'onmouseover='alert(1)"],
            'tag after a url' => ['https://example.com/ <svg onload=alert(1)>'],
            'javascript scheme' => ['javascript:alert(1)'],
            'data scheme' => ['data:text/html,<script>alert(1)</script>'],
            'angle brackets inside the url' => ['https://example.com/<script>alert(1)</script>'],
            'whitespace separated payload' => ["https://example.com/\n<img src=x onerror=alert(1)>"],
            'javascript scheme with authority' => ['javascript://example.com/%0Aalert(1)'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('maliciousUrlProvider')]
    public function testFrontendNeverOutputsMarkupFromTheStoredValue(string $url): void
    {
        $html = $this->frontend($url);

        $this->assertSame('', $html);
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('maliciousUrlProvider')]
    public function testAdminPreviewNeverOutputsMarkupFromTheStoredValue(string $url): void
    {
        $admin = $this->embed($url)->admin();

        $this->assertStringNotContainsString('<script', $admin);
        $this->assertStringNotContainsString('<img src=x', $admin);
        $this->assertStringNotContainsString('<svg', $admin);
        $this->assertStringNotContainsString('javascript:', $admin);
    }

    public function testValueStoredThroughEditmodeIsNotRenderedAsMarkup(): void
    {
        $embed = new \Pimcore\Model\Document\Editable\Embed();
        $embed->setName('pd_sec_embed');
        $embed->setDataFromEditmode(['url' => '<img src=x onerror=alert(1)>']);

        $this->assertStringNotContainsString('<img', (string) $embed->frontend());
    }

    public function testArrayUrlThroughEditmodeProducesNoOutput(): void
    {
        $embed = new \Pimcore\Model\Document\Editable\Embed();
        $embed->setName('pd_sec_embed');
        $embed->setDataFromEditmode(['url' => ['https://example.com']]);

        $this->assertSame('', (string) $embed->frontend());
    }

    public function testArrayUrlFromResourceProducesNoOutput(): void
    {
        $this->assertSame('', (string) $this->embedRaw(['url' => ['https://example.com']])->frontend());
    }

    public function testUppercaseSchemeIsOutputAsUrl(): void
    {
        $this->assertSame('HTTPS://EXAMPLE.COM', $this->frontend('HTTPS://EXAMPLE.COM'));
    }

    public function testSurroundingWhitespaceIsTrimmed(): void
    {
        $this->assertSame('https://example.com', $this->frontend(' https://example.com '));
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
        return $this->embedRaw(['url' => $url]);
    }

    /**
     * @param array<string, mixed> $data
     */
    private function embedRaw(array $data): \Pimcore\Model\Document\Editable\Embed
    {
        $embed = new \Pimcore\Model\Document\Editable\Embed();
        $embed->setName('pd_sec_embed');
        $embed->setDataFromResource(serialize($data));

        return $embed;
    }
}
