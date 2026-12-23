<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests\ThirdParty;

final class HtmlToMarkdownLinearTimeTest extends \PHPUnit\Framework\TestCase
{
    private const RATIO_LIMIT = 8.0;

    protected function setUp(): void
    {
        if (!class_exists(\League\HTMLToMarkdown\HtmlConverter::class)) {
            self::markTestSkipped('league/html-to-markdown is not installed.');
        }
    }

    /**
     * @return array<string, array{string, int}>
     */
    public static function siblingProvider(): array
    {
        return [
            'ordered list items' => ['ordered list', 6000],
            'pre and code blocks' => ['pre code', 6000],
            'preserved spans' => ['spans', 5000],
        ];
    }

    #[\PHPUnit\Framework\Attributes\Group('GHSA-h3wg-gqjr-jjmw')]
    #[\PHPUnit\Framework\Attributes\DataProvider('siblingProvider')]
    public function testManySiblingsConvertInLinearTime(string $shape, int $n): void
    {
        self::assertLinear(shape: $shape, n: $n);
    }

    /**
     * @return array<string, array{string, int}>
     */
    public static function inputShapeProvider(): array
    {
        return [
            'backslashes before a code span' => ['backslashes', 24000],
            'content after a large list item' => ['large list item', 6000],
            'processing instructions' => ['processing instructions', 8000],
        ];
    }

    #[\PHPUnit\Framework\Attributes\Group('GHSA-4xjf-2r66-5r28')]
    #[\PHPUnit\Framework\Attributes\DataProvider('inputShapeProvider')]
    public function testInputShapesConvertInLinearTime(string $shape, int $n): void
    {
        self::assertLinear(shape: $shape, n: $n);
    }

    /**
     * @return array<string, array{string, int}>
     */
    public static function outsideTheRootProvider(): array
    {
        return [
            'comments' => ['root comments', 12000],
            'processing instructions' => ['root processing instructions', 8000],
        ];
    }

    #[\PHPUnit\Framework\Attributes\Group('GHSA-4xjf-2r66-5r28')]
    #[\PHPUnit\Framework\Attributes\Group('PD-2026-016')]
    #[\PHPUnit\Framework\Attributes\DataProvider('outsideTheRootProvider')]
    public function testControlNodesOutsideTheRootConvertInLinearTime(string $shape, int $n): void
    {
        self::assertLinear(shape: $shape, n: $n);
    }

    #[\PHPUnit\Framework\Attributes\Group('GHSA-qwh3-w46j-mj7q')]
    public function testEmptyListsAtEveryLevelConvertInLinearTime(): void
    {
        self::assertLinear(shape: 'empty lists at every level', n: 24);
    }

    private static function assertLinear(string $shape, int $n): void
    {
        $small = self::fastest(html: self::html(shape: $shape, n: $n));
        $large = self::fastest(html: self::html(shape: $shape, n: 4 * $n));
        $ratio = $large / max($small, 1e-6);

        self::assertLessThan(self::RATIO_LIMIT, $ratio, sprintf('%s: %.3f s for n = %d, %.3f s for 4n (ratio %.1f)', $shape, $small, $n, $large, $ratio));
    }

    private static function fastest(string $html): float
    {
        $fastest = INF;
        $spent = 0.0;
        for ($run = 0; $run < 3 && $spent < 4.0; $run++) {
            $start = hrtime(as_number: true);
            (new \League\HTMLToMarkdown\HtmlConverter())->convert($html);
            $elapsed = (hrtime(as_number: true) - $start) / 1e9;
            $fastest = min($fastest, $elapsed);
            $spent += $elapsed;
        }

        return $fastest;
    }

    private static function html(string $shape, int $n): string
    {
        return match ($shape) {
            'ordered list' => '<ol>' . str_repeat('<li>x</li>', $n) . '</ol>',
            'pre code' => str_repeat('<pre><code>x</code></pre>', $n),
            'spans' => '<p>' . str_repeat('<span>x</span> ', $n) . '</p>',
            'backslashes' => '<p>' . str_repeat('\\<b></b>', $n) . '<code>x</code></p>',
            'large list item' => '<ul><li>' . str_repeat('a', 100 * $n) . '</li>x<li><div>' . str_repeat('<code>a</code> ', $n) . '</div></li></ul>',
            'processing instructions' => '<p>x</p>' . str_repeat('<?pi x?>', 2 * $n),
            'root comments' => str_repeat('<!-- c -->', 2 * $n) . '<p>x</p>',
            'root processing instructions' => str_repeat('<?pi x?>', 2 * $n) . '<p>x</p>',
            'empty lists at every level' => str_repeat(str_repeat('<ul> </ul>', $n) . '<div>', 200) . str_repeat('</div>', 200),
            default => throw new \InvalidArgumentException('Unknown shape ' . $shape),
        };
    }
}
