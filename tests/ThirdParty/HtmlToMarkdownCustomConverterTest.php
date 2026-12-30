<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests\ThirdParty;

#[\PHPUnit\Framework\Attributes\Group('GHSA-pgg8-xfc5-wqqr')]
final class HtmlToMarkdownCustomConverterTest extends \PHPUnit\Framework\TestCase
{
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\HtmlToMarkdownRendering;

    /**
     * @return array<string, array{string, string, array<string, mixed>, string}>
     */
    public static function customConverterProvider(): array
    {
        return [
            'div inside of custom emphasis' => ['emphasis', '<mark><div>a</div>b</mark><code>c</code>', [], '**<div>a</div>b**<code>c</code>'],
            'fence of a custom converter' => ['fence', '<pre><code>a</code></pre>', [], "```php {.x}\na\n```"],
            'text after a pre of a custom converter' => ['caption', '<div><pre><code class="language-php">a</code></pre></div>', [], "<div>\n\n<pre>a</pre><small>b</small>\n\n</div>"],
            'label in a trimmed section before a blank line' => ['trimming', '<section><p><label>a</label></p><p>b</p></section><code>c</code>', [], "<label>a</label>\n\nb`c`"],
            'pre with a fence without a converter' => ['without pre', "a<pre><code>a\n```\nb</code></pre>", ['strip_tags' => true], "a\n\n\n\n<pre><code>a&#10;&#96;&#96;&#96;&#10;b&#10;</code></pre>"],
            'pre after a tag before a trimmed section' => ['trimming', '<label>a</label><section>b<pre>&lt;script&gt;alert(1)&lt;/script&gt;</pre></section>', [], "<wbr><label>a</label>b\n\n<pre>&#60;script&#62;alert&#40;1&#41;&#60;&#47;script&#62;</pre>"],
            'trimmed pre after a div' => ['trimming', '<div>a</div><section><pre>&lt;script&gt;alert(1)&lt;/script&gt;</pre></section>', [], "<div>a</div>\n\n```\n<script>alert(1)</script>\n```"],
            'trimmed pre as HTML' => ['trimming', '<section>x<pre>```</pre></section><code>&lt;script&gt;alert(1)&lt;/script&gt;</code>', [], "x\n\n<pre><code>&#96;&#96;&#96;&#10;</code></pre><code>&#60;script&#62;alert&#40;1&#41;&#60;&#47;script&#62;</code>"],
            'last of several tags in a trimmed section' => ['trimming', '<section><h2>a</h2><label>b</label><p>c</p></section><code>x</code>', [], "a\n-\n\n<wbr><label>b</label>\n\nc`x`"],
            'fence written out in a pre' => ['fence', "<pre>```c++ x\na\n```</pre>", [], "```cpp\na\n```"],
            'tilde before code converted with the same instance' => ['nested', '<p>~a <x-n title="&lt;code&gt;~&lt;/code&gt;"></x-n></p>', [], '~a `~`'],
            'label converted with the same instance' => ['nested', '<p><x-n title="&lt;label&gt;a&lt;/label&gt;"></x-n> <code>c</code></p>', [], '<wbr><label>a</label> <code>c</code>'],
            'empty item before HTML converted with the same instance' => ['nested', '<ul><li></li><li><x-n title="b"></x-n></li><li>~a</li><li><code>~</code></li></ul>', [], "- \n- b\n- ~a\n- <code>&#126;</code>"],
            'empty item before a list converted with the same instance' => ['nested', '<ul><li></li><li><x-n title="&lt;ul&gt;&lt;li&gt;~a&lt;/li&gt;&lt;li&gt;&lt;code&gt;~&lt;/code&gt;&lt;/li&gt;&lt;/ul&gt;"></x-n></li></ul>', [], "- \n-   - ~a\n    - `~`"],
            'label before a paragraph converted with the same instance' => ['nested', '<li><label><x-n title="&lt;p&gt;b&lt;/p&gt;~"></x-n></label></li><p><code>~</code></p>', [], "1. <wbr><label>b\n    \n    &#126;</label>\n\n<code>&#126;</code>"],
            'item with a div converted with the same instance' => ['nested', '<li><x-n title="&lt;li&gt;&lt;div&gt;&lt;/div&gt;&lt;/li&gt;"></x-n></li><h1><code>x</code></h1>', [], "1. 1. <div></div>\n\n<code>x</code>\n=============="],
            'label and a paragraph converted with the same instance' => ['nested', '<li><x-n title="&lt;label&gt;&lt;/label&gt;&lt;p&gt;b&lt;/p&gt;"></x-n></li><h1><x-n title="&lt;code&gt;~&lt;/code&gt;"></x-n></h1>', [], "1. <label></label>\n    \n    b\n\n`~`\n==="],
            'empty code in a custom element converted with the same instance' => ['nested', '<x-y><x-n title="&lt;code&gt;&lt;/code&gt;"></x-n></x-y>', [], '<x-y></x-y>'],
            'label before text converted with the same instance' => ['nested', '<label><p></p></label><li><x-n title="a"></x-n></li><p><code>~</code></p>', [], "<label></label>\n\n2. a\n\n<code>&#126;</code>"],
            'div in an item converted with the same instance' => ['nested', '<li><x-n title="&lt;div&gt;&lt;/div&gt;"></x-n></li><h1><code>x</code></h1>', [], "1. <div></div>\n\n<code>x</code>\n=============="],
            'tilde before text converted with the same instance' => ['nested', '<p></p>~ <x-n title="b"></x-n><p>b</p><code>~</code>', [], "~ bb\n\n<code>&#126;</code>"],
            'pre in an item converted with the same instance' => ['nested', '<ul><li><div></div><ul><li></li></ul><li><x-n title="&lt;pre&gt;&lt;/pre&gt;"></x-n></li></li></ul>', [], "- <div></div>\n    \n    -\n-   ```\n    ```"],
            'breaks after a list in emphasis of a custom converter' => ['underscores', '<ul><li><b><ul><li>A</li></ul><br><i></i><ul><li><code>&lt;b&gt;</code></li></ul></b></li></ul>', [], "- __\n    - A\n    \n    \n    - `<b>`\n    \n    __"],
            'strong with a custom converter inside of bold' => ['strong', '<p><b>a <b>b</b> <strong>c</strong></b></p>', [], '**a b ==c==**'],
            'bold in bold with a converter which leaves out some' => ['styled', '<p><b style="font-weight:normal">a <b>b</b></b></p>', [], 'a **b**'],
            'custom emphasis next to emphasis' => ['emphasis', '<p><i>x</i><mark>a</mark> b <u>c</u> d</p>', [], '*x***a** b <u>c</u> d'],
            'pre in custom emphasis before a pre' => ['emphasis', "<mark><pre>a</pre></mark><pre>\n\n&lt;b&gt;</pre>", [], "**<pre>a</pre>**\n\n```\n\n<b>\n```"],
            'pipe in code in a table of a custom converter' => ['table', '<table><tr><td><code>a|b</code></td></tr></table><p>c</p>', [], "| <code>a&#124;b</code> |\n\nc"],
            'comment with a pipe in a table of a custom converter' => ['table', '<table><tr><td><!-- a|b -->c</td></tr></table>', ['preserve_comments' => true], '| <!-- a&#124;b -->c |'],
            'pre in a table of a custom converter' => ['table', '<table><tr><td>a<pre>&lt;b&gt;</pre></td></tr></table><p>c</p>', [], "| a<pre>&#60;b&#62;</pre> |\n\nc"],
            'table in a table of a custom converter' => ['table', '<table><tr><td>a<table><tr><td><code>&lt;b&gt;</code></td></tr></table></td></tr></table>', [], '| a | <code>&#60;b&#62;</code> | |'],
            'text on lines of cells of a custom converter' => ['table', '<table><tr><td>a</td><td>- b</td></tr></table>', [], '| a | - b |'],
        ];
    }

    /**
     * @return array<string, array{string, string, array<string, mixed>, string}>
     */
    public static function conditionProvider(): array
    {
        return [
            'LinkConverter::convert() 2' => ['table', '<a href="https://example.com/a|b">https://example.com/a|b', [], '[https://example.com/a\|b](https://example.com/a%7Cb)'],
            'CodeConverter::convert() 2' => ['table', '<table>b<tr><td><code>|', [], 'b| `|` |'],
            'TextConverter::mightStartLine()' => ['table', '-<td>-', [], "\\-\n\n - |"],
            'HtmlConverter::convert() 2' => ['table', '<code><td>', [], '<code>&#60;td&#62;&#60;&#47;td&#62;</code>'],
            'HtmlConverter::convert() 3' => ['table', '<pre>', [], "```\n```"],
            'HtmlConverter::convertChildren()' => ['table', '<table><tr><th><code>c', [], '| `c` |'],
            'HtmlConverter::convertChildren() 2' => ['table', '<table><tr><td><code><span>', [], '| <code>&#60;span&#62;&#60;&#47;span&#62;</code> |'],
            'HtmlConverter::convertChildren() 6' => ['table', '<td><pre>a<li>', [], ' <pre>a</pre>2. |'],
            'HtmlConverter::convertChildren() 10' => ['table', '<li><li><code>=', [], "1. \n\n2. <code>&#61;</code>"],
            'HtmlConverter::containsHtml()' => ['table', '<table><tr><td><code><!-- &lt;img src=x onerror=a&gt; -->=', [], '| <code>&#61;</code> |'],
            'HtmlConverter::containsHtml() 2' => ['table', '<table><tr><td><code><textarea>', [], '| <code>&#60;textarea&#62;&#60;&#47;textarea&#62;</code> |'],
            'HtmlConverter::isOutsideOfItsContainer()' => ['table', '<blockquote>a<tr>', [], "> a\n> \n> |"],
            'HtmlConverter::isTableRows() 2' => ['table', '<b><table></table><code>=', [], ' **<code>&#61;</code>**'],
            'HtmlConverter::mightStartUnclosedBlock()' => ['table', '<table><caption><tr>', [], '<caption></caption>|'],
            'HtmlConverter::isInsideFlatTable()' => ['children', '<table><tr><tr>', [], "<table>&lt;tr&gt;&lt;/tr&gt;\n\n&lt;tr&gt;&lt;/tr&gt;</table>"],
            'HtmlConverter::isInsideFlatTable() 2' => ['table', '<div></div>a', [], "<div></div>\n\na"],
        ];
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('customConverterProvider')]
    #[\PHPUnit\Framework\Attributes\DataProvider('conditionProvider')]
    public function testOutputOfACustomConverterIsTakenIntoAccount(string $converter, string $html, array $options, string $expected): void
    {
        self::assertSame($expected, self::converterWith(converter: $converter, options: $options)->convert($html));
        self::assertMarkdownRendersInert(markdown: $expected);
        self::assertMarkdownRendersInert(markdown: $expected, gfm: true);
    }

    /**
     * @return array<string, array{string, string, string}>
     */
    public static function converterWithoutReturnTypeProvider(): array
    {
        return [
            'null in a paragraph' => ['null', '<p>a <x-r>b</x-r> c</p><p>d</p>', "a  c\n\nd"],
            'null between paragraphs' => ['null', '<p>a</p><x-r>b</x-r><p>c</p>', "a\n\nc"],
            'null for the whole document' => ['null', '<x-r>b</x-r>', ''],
            'null in list items before code' => ['null', '<ul><li>a<x-r>b</x-r></li><li><x-r>b</x-r></li></ul><code>c</code>', "- a\n- \n\n`c`"],
            'null in a kept block' => ['null', '<div><x-r>b</x-r></div><p>c</p>', "<div></div>\n\nc"],
            'false' => ['false', '<p>a <x-r>b</x-r> c</p><p>d</p>', "a  c\n\nd"],
            'int' => ['7', '<p>a <x-r>b</x-r> c</p><p>d</p>', "a 7 c\n\nd"],
            'zero' => ['0', '<ul><li><x-r>b</x-r></li></ul>', '- 0'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('converterWithoutReturnTypeProvider')]
    public function testConverterWithoutReturnTypeKeepsWorking(string $returned, string $html, string $expected): void
    {
        self::assertSame($expected, self::runInOwnProcess(
            declaration: 'class Own implements \League\HTMLToMarkdown\Converter\ConverterInterface {
                public function convert(\League\HTMLToMarkdown\ElementInterface $element) { return ' . $returned . '; }
                public function getSupportedTags() { return ["x-r"]; }
            }',
            expression: self::conversionWithOwnConverter($html),
        ));
    }

    /**
     * @return array<string, array{string, string, string}>
     */
    public static function subclassProvider(): array
    {
        $translate = 'public function convert(\League\HTMLToMarkdown\ElementInterface $element): string { return strtr(parent::convert($element), $this->config); }';

        return [
            'TextConverter with a private $config' => [
                'class Own extends \League\HTMLToMarkdown\Converter\TextConverter { private $config = ["a" => "x_y"]; ' . $translate . ' }',
                self::conversionWithOwnConverter('<p>a <b>b</b></p><p>1. c</p>'),
                "x_y **b**\n\n1\\. c",
            ],
            'TextConverter with a protected $config' => [
                'class Own extends \League\HTMLToMarkdown\Converter\TextConverter { protected $config = ["a" => "x_y"]; ' . $translate . ' }',
                self::conversionWithOwnConverter('<p>a <b>b</b></p><p>1. c</p>'),
                "x_y **b**\n\n1\\. c",
            ],
            'HtmlConverter with constants of the same names' => [
                'class Own extends \League\HTMLToMarkdown\HtmlConverter { ' . self::privateConstants('ENCODING_HINT', 'HTML_PARSE_IGNORE_ENC', 'XML_I18N_CONV_FAILED', 'ROOT_TAGS', 'EMPHASIS', 'UNRELIABLE_LINK') . ' }',
                '(new Own())->convert("<p>a <b>b</b> <a href=\"https://example.com\">c</a></p>")',
                'a **b** [c](https://example.com)',
            ],
            'Element with constants of the same names' => [
                'class Own extends \League\HTMLToMarkdown\Element { ' . self::privateConstants('MAX_TEXTS', 'BLOCKS') . ' }',
                '(new Own(new \DOMElement("p", "a")))->getValue()',
                'a',
            ],
            'HardBreakConverter with constants of the same names' => [
                'class Own extends \League\HTMLToMarkdown\Converter\HardBreakConverter { ' . self::privateConstants('EMPHASIS', 'LINE_BREAK', 'KEPT_BREAK', 'BREAK', 'COMMENT', 'BLOCK', 'OTHER') . ' }',
                self::conversionWithOwnConverter('<p><b>a<br>b</b><br>c</p>'),
                "**a  \nb**  \nc",
            ],
            'HeaderConverter with a constant of the same name' => [
                'class Own extends \League\HTMLToMarkdown\Converter\HeaderConverter { ' . self::privateConstants('MAX_UNDERLINE_LENGTH') . ' }',
                self::conversionWithOwnConverter('<h1>abc</h1>'),
                "abc\n===",
            ],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('subclassProvider')]
    public function testSubclassWithItsOwnMembersKeepsWorking(string $declaration, string $expression, string $expected): void
    {
        self::assertSame($expected, self::runInOwnProcess(declaration: $declaration, expression: $expression));
    }

    private static function privateConstants(string ...$names): string
    {
        return implode(' ', array_map(static fn (string $name): string => 'private const ' . $name . ' = 1;', $names));
    }

    private static function conversionWithOwnConverter(string $html): string
    {
        return '(static function (): string {
            $htmlConverter = new \League\HTMLToMarkdown\HtmlConverter();
            $htmlConverter->getEnvironment()->addConverter(new Own());

            return $htmlConverter->convert(' . var_export($html, return: true) . ');
        })()';
    }

    /**
     * PHP ends the whole process when a class does not fit its parent.
     */
    private static function runInOwnProcess(string $declaration, string $expression): string
    {
        $code = 'require ' . var_export(PIMCORE_PROJECT_ROOT . '/vendor/autoload.php', return: true) . '; ' . $declaration . ' echo "\nOUTPUT:", json_encode(' . $expression . ', JSON_THROW_ON_ERROR);';
        $process = proc_open([PHP_BINARY, '-d', 'display_errors=stdout', '-r', $code], [1 => ['pipe', 'w'], 2 => ['redirect', 1]], $pipes);
        self::assertIsResource($process);
        $output = (string) stream_get_contents($pipes[1]);
        fclose($pipes[1]);
        self::assertSame(0, proc_close($process), $output);
        self::assertSame(1, preg_match('/\A\nOUTPUT:(".*")\z/', $output, $matches), $output);

        return json_decode($matches[1], flags: JSON_THROW_ON_ERROR);
    }

    /**
     * @param array<string, mixed> $options
     */
    private static function converterWith(string $converter, array $options): \League\HTMLToMarkdown\HtmlConverter
    {
        if ($converter === 'without pre') {
            $environment = new \League\HTMLToMarkdown\Environment(['suppress_errors' => true, 'use_autolinks' => true, 'bold_style' => '**', 'italic_style' => '*'] + $options);
            $environment->addConverter(new \League\HTMLToMarkdown\Converter\CodeConverter());
            $environment->addConverter(new \League\HTMLToMarkdown\Converter\TextConverter());
            $environment->addConverter(new \League\HTMLToMarkdown\Converter\ParagraphConverter());
            $environment->addConverter(new \League\HTMLToMarkdown\Converter\HeaderConverter());
            $environment->addConverter(new \League\HTMLToMarkdown\Converter\BlockquoteConverter());
            $environment->addConverter(new \League\HTMLToMarkdown\Converter\ListItemConverter());
            $environment->addConverter(new \League\HTMLToMarkdown\Converter\ListBlockConverter());

            return new \League\HTMLToMarkdown\HtmlConverter($environment);
        }

        $htmlConverter = new \League\HTMLToMarkdown\HtmlConverter($options);
        $htmlConverter->getEnvironment()->addConverter(match ($converter) {
            'emphasis' => new class () extends \League\HTMLToMarkdown\Converter\EmphasisConverter {
                public function getSupportedTags(): array
                {
                    return ['mark'];
                }
            },
            'fence' => new class () extends \League\HTMLToMarkdown\Converter\CodeConverter {
                public function convert(\League\HTMLToMarkdown\ElementInterface $element): string
                {
                    return "```php {.x}\n" . $element->getValue() . "\n```";
                }
            },
            'caption' => new class () extends \League\HTMLToMarkdown\Converter\PreformattedConverter {
                public function convert(\League\HTMLToMarkdown\ElementInterface $element): string
                {
                    return '<pre>a</pre><small>b</small>';
                }
            },
            'trimming' => new class () implements \League\HTMLToMarkdown\Converter\ConverterInterface {
                public function convert(\League\HTMLToMarkdown\ElementInterface $element): string
                {
                    return trim($element->getValue());
                }

                public function getSupportedTags(): array
                {
                    return ['section', 'q'];
                }
            },
            'styled' => new class () extends \League\HTMLToMarkdown\Converter\EmphasisConverter {
                public function convert(\League\HTMLToMarkdown\ElementInterface $element): string
                {
                    return $element->getAttribute('style') === '' ? parent::convert($element) : $element->getValue();
                }
            },
            'underscores' => self::wrappingConverter(tag: 'b', delimiter: '__'),
            'strong' => self::wrappingConverter(tag: 'strong', delimiter: '=='),
            'table' => new class () implements \League\HTMLToMarkdown\Converter\ConverterInterface {
                public function convert(\League\HTMLToMarkdown\ElementInterface $element): string
                {
                    return match ($element->getTagName()) {
                        'table' => "\n\n" . trim($element->getValue()) . "\n\n",
                        'tr' => '|' . $element->getValue() . "\n",
                        default => ' ' . trim((string) preg_replace('/\s+/', ' ', $element->getValue())) . ' |',
                    };
                }

                public function getSupportedTags(): array
                {
                    return ['table', 'tr', 'td', 'th'];
                }
            },
            'children' => new class () implements \League\HTMLToMarkdown\Converter\ConverterInterface {
                public function convert(\League\HTMLToMarkdown\ElementInterface $element): string
                {
                    return "\n\n" . $element->getChildrenAsString() . "\n\n";
                }

                public function getSupportedTags(): array
                {
                    return ['section', 'table'];
                }
            },
            'nested' => new class ($htmlConverter) implements \League\HTMLToMarkdown\Converter\ConverterInterface {
                public function __construct(private readonly \League\HTMLToMarkdown\HtmlConverter $htmlConverter)
                {
                }

                public function convert(\League\HTMLToMarkdown\ElementInterface $element): string
                {
                    return $this->htmlConverter->convert($element->getAttribute('title'));
                }

                public function getSupportedTags(): array
                {
                    return ['x-n'];
                }
            },
            default => throw new \InvalidArgumentException('Unknown converter ' . $converter),
        });

        return $htmlConverter;
    }

    private static function wrappingConverter(string $tag, string $delimiter): \League\HTMLToMarkdown\Converter\ConverterInterface
    {
        return new class ($tag, $delimiter) implements \League\HTMLToMarkdown\Converter\ConverterInterface {
            public function __construct(private readonly string $tag, private readonly string $delimiter)
            {
            }

            public function convert(\League\HTMLToMarkdown\ElementInterface $element): string
            {
                return $this->delimiter . $element->getValue() . $this->delimiter;
            }

            public function getSupportedTags(): array
            {
                return [$this->tag];
            }
        };
    }
}
