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

    /**
     * @return array<string, array{string, int, array<string, mixed>}>
     */
    public static function removedOrEmptyTreeProvider(): array
    {
        return [
            'removed subtrees in a div' => ['removed tree', 2048, ['strip_tags' => true, 'remove_nodes' => 's']],
            'removed subtrees in a div, tags kept' => ['removed wrappers', 2048, ['remove_nodes' => 's']],
            'empty lists after a long item' => ['empty list tree', 2048, ['strip_tags' => true]],
            'empty lists after tildes' => ['empty lists after tildes', 45000, ['strip_tags' => true]],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\Group('GHSA-f66c-wrc3-j96w')]
    #[\PHPUnit\Framework\Attributes\DataProvider('removedOrEmptyTreeProvider')]
    public function testRemovedAndEmptyNodesConvertInLinearTime(string $shape, int $n, array $options): void
    {
        self::assertLinear(shape: $shape, n: $n, options: $options);
    }

    #[\PHPUnit\Framework\Attributes\Group('GHSA-q66f-692c-7294')]
    public function testControlLongAutolinkConvertsInLinearTime(): void
    {
        self::assertLinear(shape: 'long autolink', n: 160000);
    }

    #[\PHPUnit\Framework\Attributes\Group('GHSA-q66f-692c-7294')]
    public function testControlManyLinksInOneCellConvertInLinearTime(): void
    {
        self::assertLinear(shape: 'links in one cell', n: 4000);
    }

    #[\PHPUnit\Framework\Attributes\Group('GHSA-26v6-c5gq-m3jr')]
    public function testControlLineSeparatorsInAStyleConvertInLinearTime(): void
    {
        self::assertLinear(shape: 'line separators', n: 40000);
    }

    #[\PHPUnit\Framework\Attributes\Group('GHSA-26v6-c5gq-m3jr')]
    public function testControlInvalidUtf8ConvertsInLinearTime(): void
    {
        self::assertLinear(shape: 'invalid utf-8', n: 100000);
    }

    #[\PHPUnit\Framework\Attributes\Group('GHSA-f66c-wrc3-j96w')]
    public function testBacktickRunsOfManyLengthsAreWrappedInLinearTime(): void
    {
        $factor = 16;
        $small = self::fastestSpan(content: self::backtickRuns(n: 200000));
        $large = self::fastestSpan(content: self::backtickRuns(n: $factor * 200000));
        $ratio = $large / max($small, 1e-6);

        self::assertLessThan(2 * $factor, $ratio, sprintf('%.3f s for n, %.3f s for 16n (ratio %.1f)', $small, $large, $ratio));
    }

    /**
     * @return array<string, array{string, int, array<string, mixed>}>
     */
    public static function codeAndLinkTextProvider(): array
    {
        return [
            'tags at line starts' => ['tags at line starts', 5000, []],
            'kept blocks' => ['kept blocks', 5000, []],
            'blocks in a link' => ['blocks in a link', 5000, []],
            'code after tildes' => ['code after tildes', 2500, []],
            'stripped sections' => ['stripped sections', 2500, ['strip_tags' => true]],
            'URLs after an underscore' => ['URLs after an underscore', 5000, []],
            'unpaired brackets in a link' => ['unpaired brackets in a link', 5000, []],
            'links after a URL' => ['links after a URL', 2500, []],
            'items after an empty item' => ['items after an empty item', 2500, []],
            'lines which are almost a fence' => ['lines which are almost a fence', 40000, []],
            'nested custom elements' => ['nested custom elements', 500, []],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\Group('GHSA-pgg8-xfc5-wqqr')]
    #[\PHPUnit\Framework\Attributes\DataProvider('codeAndLinkTextProvider')]
    public function testControlCodeAndLinkTextConvertInLinearTime(string $shape, int $n, array $options): void
    {
        self::assertLinear(shape: $shape, n: $n, options: $options);
    }

    private static function backtickRuns(int $n): string
    {
        $runs = '';
        for ($length = 1; $length * $length <= $n; $length++) {
            $runs .= str_repeat('`', $length) . 'x';
        }

        return str_repeat('`x', intdiv($n, 4)) . $runs;
    }

    private static function fastestSpan(string $content): float
    {
        $fastest = INF;
        $spent = 0.0;
        for ($run = 0; $run < 3 && $spent < 4.0; $run++) {
            $start = hrtime(as_number: true);
            \League\HTMLToMarkdown\Backticks::wrapSpan($content);
            $elapsed = (hrtime(as_number: true) - $start) / 1e9;
            $fastest = min($fastest, $elapsed);
            $spent += $elapsed;
        }

        return $fastest;
    }

    /**
     * @param array<string, mixed> $options
     */
    private static function assertLinear(string $shape, int $n, array $options = []): void
    {
        $small = self::fastest(html: self::html(shape: $shape, n: $n), options: $options);
        $large = self::fastest(html: self::html(shape: $shape, n: 4 * $n), options: $options);
        $ratio = $large / max($small, 1e-6);

        self::assertLessThan(self::RATIO_LIMIT, $ratio, sprintf('%s: %.3f s for n = %d, %.3f s for 4n (ratio %.1f)', $shape, $small, $n, $large, $ratio));
    }

    private static function tree(string $leaf, int $leaves, string $wrapper): string
    {
        $tree = $leaf;
        for ($count = 1; $count < $leaves; $count *= 2) {
            $tree = str_repeat('<' . $wrapper . '>' . $tree . '</' . $wrapper . '>', 2);
        }

        return $tree;
    }

    /**
     * @param array<string, mixed> $options
     */
    private static function fastest(string $html, array $options): float
    {
        $fastest = INF;
        $spent = 0.0;
        for ($run = 0; $run < 3 && $spent < 4.0; $run++) {
            $start = hrtime(as_number: true);
            (new \League\HTMLToMarkdown\HtmlConverter($options))->convert($html);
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
            'removed tree' => '<div>' . str_repeat('x', 100 * $n) . self::tree(leaf: '<s><ul><li>x</li></ul></s>', leaves: $n, wrapper: 'u') . '</div>',
            'removed wrappers' => '<div>' . str_repeat('x', 100 * $n) . self::tree(leaf: '<s><ul><li>x</li></ul></s>', leaves: $n, wrapper: 's') . '</div>',
            'empty list tree' => '<ul><li>' . str_repeat('x', 100 * $n) . ' ' . self::tree(leaf: '<ul><b></b></ul>', leaves: $n, wrapper: 'u') . '</li></ul>',
            'empty lists after tildes' => '<ul><li>' . str_repeat('~', 4 * $n) . ' ' . self::tree(leaf: '<ul><b></b></ul>', leaves: intdiv($n, 180), wrapper: 'u') . '</li></ul>',
            'long autolink' => '<p><a href="https://example.com' . str_repeat('/a', $n) . '">https://example.com' . str_repeat('/a', $n) . '</a></p>',
            'links in one cell' => '<table><tr><td>' . str_repeat('<div>Item [1] <a href="https://example.com/a">https://example.com/a</a></div>', $n) . '</td></tr></table>',
            'line separators' => '<p>a <style>' . str_repeat("\u{2028}", $n) . '</style></p>',
            'invalid utf-8' => '<p>' . str_repeat("a\xE9", $n) . '</p>',
            'tags at line starts' => '<p>' . str_repeat('<br><label>a</label><b></b>', $n) . '<code>x</code></p>',
            'kept blocks' => str_repeat('<div>a</div> <!-- b --><x-y>c</x-y>', $n) . '<div>' . str_repeat('<div>d</div>e', $n) . '</div><code>f</code>',
            'blocks in a link' => '<a href="u">' . str_repeat('<h1>a</h1><p>b</p>- c<br><br>', $n) . '</a>',
            'code after tildes' => '<p>~a <b>b</b> ' . str_repeat('<a href="u_~"><code>``</code></a>~<code>~*</code> ', $n) . '</p>',
            'stripped sections' => str_repeat('<section>', 200) . str_repeat('<b></b><p>~a <i>b</i></p>', $n) . str_repeat('</section>', 200),
            'URLs after an underscore' => '<p>' . str_repeat('a_<!---->', $n) . '</p><p>_' . str_repeat('www.', $n) . '</p>',
            'unpaired brackets in a link' => '<p><a href="u">' . str_repeat('[', $n) . str_repeat('<b>]</b><code>[</code><i>[1]</i>', $n) . '<code>' . str_repeat('[]', $n) . '</code></a></p>',
            'links after a URL' => '<p>https://a.b/' . str_repeat('<a href="c_d">e</a>', $n) . '</p>',
            'items after an empty item' => '<ol><li></li><li>~a</li>' . str_repeat('<li><code>~</code><p>b</p></li>', $n) . '</ol>',
            'lines which are almost a fence' => '<pre>' . str_repeat("  ```  x\n", intdiv($n, 8)) . str_repeat(' ', $n) . '```' . str_repeat(' ', $n) . 'x</pre>',
            'nested custom elements' => str_repeat(str_repeat('<x-y>', 200) . 'a' . str_repeat('</x-y>', 200) . ' ', intdiv($n, 50)) . '<code>a</code>',
            default => throw new \InvalidArgumentException('Unknown shape ' . $shape),
        };
    }
}
