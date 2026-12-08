<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests;

#[\PHPUnit\Framework\Attributes\Group('PD-2026-010')]
final class ClassDocBlockTest extends \PHPUnit\Framework\TestCase
{
    private const CLASS_NAME = 'PdSecDocBlockClass';

    private const BREAKOUT = '**// echo 1; /*';

    private string $canary;

    private ?\Pimcore\Model\DataObject\ClassDefinition $written = null;

    protected function setUp(): void
    {
        $this->canary = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'PdSecDocBlockCanary' . bin2hex(random_bytes(6));
    }

    protected function tearDown(): void
    {
        @unlink($this->canary);
        $this->removeWrittenFiles();
    }

    /**
     * @return array<string, array{string}>
     */
    public static function payloadProvider(): array
    {
        return [
            'single pass leftover' => ['**//'],
            'comment end' => ['*/'],
            'star newline slash' => ["*\n/"],
        ];
    }

    /**
     * @return array<string, array{string, string, string|null}>
     */
    public static function generatorProvider(): array
    {
        return [
            'input class getter' => ['input', 'getGetterCode', 'class'],
            'input class setter' => ['input', 'getSetterCode', 'class'],
            'input brick getter' => ['input', 'getGetterCodeObjectbrick', 'brick'],
            'input brick setter' => ['input', 'getSetterCodeObjectbrick', 'brick'],
            'input field collection getter' => ['input', 'getGetterCodeFieldcollection', 'collection'],
            'input field collection setter' => ['input', 'getSetterCodeFieldcollection', 'collection'],
            'input localized getter' => ['input', 'getGetterCodeLocalizedfields', 'class'],
            'input localized setter' => ['input', 'getSetterCodeLocalizedfields', 'class'],
            'input filter' => ['input', 'getFilterCode', null],
            'calculated class getter' => ['calculated', 'getGetterCode', 'class'],
            'calculated localized getter' => ['calculated', 'getGetterCodeLocalizedfields', 'class'],
            'calculated brick getter' => ['calculated', 'getGetterCodeObjectbrick', 'brick'],
            'calculated field collection getter' => ['calculated', 'getGetterCodeFieldcollection', 'collection'],
            'table class getter' => ['table', 'getGetterCode', 'class'],
            'table brick getter' => ['table', 'getGetterCodeObjectbrick', 'brick'],
            'table field collection getter' => ['table', 'getGetterCodeFieldcollection', 'collection'],
            'table localized getter' => ['table', 'getGetterCodeLocalizedfields', 'class'],
            'classification store getter' => ['store', 'getGetterCode', 'class'],
            'relation class getter' => ['relation', 'getGetterCode', 'class'],
            'relation class setter' => ['relation', 'getSetterCode', 'class'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('generatorProvider')]
    public function testTitleCannotBreakOutOfAnyGeneratedDocBlock(string $kind, string $method, ?string $scope): void
    {
        $reference = $this->generate($kind, $method, $scope, 'x');
        $code = $this->generate($kind, $method, $scope, self::BREAKOUT);

        $this->assertSameCode($reference, $code);
        $this->assertDocBlocksWellFormed($code);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function legitimateTextProvider(): array
    {
        return [
            'url' => ['http://x'],
            'path' => ['a/b'],
            'fraction' => ['1/2'],
            'star' => ['*'],
            'plain' => ['Customer number'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('legitimateTextProvider')]
    public function testLegitimateTitleSurvivesInTheGetterDocBlock(string $title): void
    {
        $code = $this->generate('input', 'getGetterCode', 'class', $title);

        $this->assertStringContainsString('Get f - ' . $title . "\n", $code);
    }

    public function testCommentTerminatorInATitleIsEscapedNotRemoved(): void
    {
        $code = $this->generate('input', 'getGetterCode', 'class', 'a*/b');

        $this->assertStringContainsString('Get f - a*\\/b' . "\n", $code);
    }

    public function testLineBreaksInATitleStartNewDocBlockLines(): void
    {
        foreach (["first\r\nsecond", "first\rsecond", "first\nsecond"] as $title) {
            $code = $this->generate('input', 'getGetterCode', 'class', $title);

            $this->assertDocBlocksWellFormed($code);
            $this->assertStringContainsString('first', $code);
            $this->assertStringContainsString('second', $code);
            $this->assertStringNotContainsString("\r", $code);
        }
    }

    /**
     * @return array<string, array{string}>
     */
    public static function relationClassProvider(): array
    {
        return [
            'comment end with code' => ['PdSecTarget*/ echo 1; /*'],
            'newline' => ["PdSecTarget\n"],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('relationClassProvider')]
    public function testRelationAllowedClassCannotBreakOutOfTheReturnType(string $class): void
    {
        foreach (['getGetterCode', 'getSetterCode'] as $method) {
            $reference = $this->relation('PdSecTarget')->$method($this->classDefinition('x'));
            $code = $this->relation($class)->$method($this->classDefinition('x'));

            $this->assertSameCode($this->wrap($reference), $this->wrap($code));
            $this->assertDocBlocksWellFormed($this->wrap($code));
        }
    }

    public function testRelationAllowedClassKeepsAValidIdentifierInTheDocBlock(): void
    {
        $code = $this->relation('PdSecTarget')->getGetterCode($this->classDefinition('x'));

        $this->assertStringContainsString('\\Pimcore\\Model\\DataObject\\PdSecTarget', $code);
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('payloadProvider')]
    public function testClassDescriptionCannotBreakOutOfTheClassFileDocBlock(string $payload): void
    {
        $reference = $this->classBuilder()->buildClass($this->classDefinition('x', description: 'x'));
        $code = $this->classBuilder()->buildClass($this->classDefinition('x', description: $payload));

        $this->assertSameCode($reference, $code);
        $this->assertDocBlocksWellFormed($code);
    }

    public function testClassDescriptionKeepsLegitimateTextAndLineBreaks(): void
    {
        $code = $this->classBuilder()->buildClass($this->classDefinition('x', description: "see http://x\nsecond a/b line"));

        $this->assertStringContainsString(" * see http://x\n * second a/b line\n", $code);
    }

    public function testFieldTitleCannotBreakOutOfTheBrickClass(): void
    {
        $reference = $this->brickBuilder()->buildClass($this->brick('x'));
        $code = $this->brickBuilder()->buildClass($this->brick(self::BREAKOUT));

        $this->assertSameCode($reference, $code);
        $this->assertDocBlocksWellFormed($code);
    }

    public function testFieldTitleCannotBreakOutOfTheFieldCollectionClass(): void
    {
        $reference = $this->collectionBuilder()->buildClass($this->collection('x'));
        $code = $this->collectionBuilder()->buildClass($this->collection(self::BREAKOUT));

        $this->assertSameCode($reference, $code);
        $this->assertDocBlocksWellFormed($code);
    }

    public function testFieldTitleCannotBreakOutOfTheClassFile(): void
    {
        $reference = $this->classBuilder()->buildClass($this->classDefinition('x'));
        $code = $this->classBuilder()->buildClass($this->classDefinition(self::BREAKOUT));

        $this->assertSameCode($reference, $code);
        $this->assertDocBlocksWellFormed($code);
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('payloadProvider')]
    public function testClassDescriptionAndTitleCannotBreakOutOfTheDefinitionFile(string $payload): void
    {
        $reference = $this->definitionFileHead($this->classDefinition('x', description: 'x', classTitle: 'x'));
        $head = $this->definitionFileHead($this->classDefinition('x', description: $payload, classTitle: $payload));

        $this->assertSameCode($reference, $head);
        $this->assertDocBlocksWellFormed($head);
    }

    public function testDefinitionFileGenerationDoesNotExecuteTheDescription(): void
    {
        $payload = "*/ \\file_put_contents('" . $this->canary . "', 'x'); /*";

        $head = $this->definitionFileHead($this->classDefinition('x', description: $payload, classTitle: $payload));

        $this->assertSameCode($this->definitionFileHead($this->classDefinition('x', description: 'x', classTitle: 'x')), $head);
        $this->assertFileDoesNotExist($this->canary);
    }

    public function testDefinitionFileKeepsLegitimateTitleAndDescription(): void
    {
        $head = $this->definitionFileHead($this->classDefinition('x', description: "see http://x\nsecond line", classTitle: 'Orders a/b'));

        $this->assertStringContainsString("Title: Orders a/b\n", $head);
        $this->assertStringContainsString("see http://x\n * second line\n", $head);
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('payloadProvider')]
    public function testCustomLayoutDescriptionCannotBreakOutOfItsDocBlock(string $payload): void
    {
        $reference = $this->customLayoutDocBlock('x');
        $code = $this->customLayoutDocBlock($payload);

        $this->assertSameCode('<?php ' . $reference, '<?php ' . $code);
        $this->assertDocBlocksWellFormed('<?php ' . $code);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function selectOptionValueProvider(): array
    {
        return [
            'trailing backslash' => ['a\\'],
            'backslash then quote' => ['a\\\''],
            'quote' => ["a'b"],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('selectOptionValueProvider')]
    public function testSelectOptionValueStaysInsideItsStringLiteral(string $value): void
    {
        $config = (new \Pimcore\Model\DataObject\SelectOptions\Config())->setId('PdSecEnum');
        $config->setSelectOptions(new \Pimcore\Model\DataObject\SelectOptions\Data\SelectOption($value, 'label', 'OptionA'));
        $reference = (new \Pimcore\Model\DataObject\SelectOptions\Config())->setId('PdSecEnum');
        $reference->setSelectOptions(new \Pimcore\Model\DataObject\SelectOptions\Data\SelectOption('x', 'label', 'OptionA'));

        $builder = new \Pimcore\DataObject\ClassBuilder\SelectOptionsEnumBuilder();
        $code = $builder->buildEnum($config);

        $this->assertSameCodeIgnoringStrings($builder->buildEnum($reference), $code);
        $literals = $this->stringLiterals($code);
        $this->assertContains($value, $literals);
    }

    private function generate(string $kind, string $method, ?string $scope, string $title): string
    {
        $field = $this->field($kind, $title);
        $code = null === $scope ? $field->$method() : $field->$method($this->target($scope));

        return $this->wrap($code);
    }

    private function wrap(string $members): string
    {
        return '<?php class PdSecProbe {' . $members . '}';
    }

    private function field(string $kind, string $title): \Pimcore\Model\DataObject\ClassDefinition\Data
    {
        $field = match ($kind) {
            'input' => new \Pimcore\Model\DataObject\ClassDefinition\Data\Input(),
            'calculated' => new \Pimcore\Model\DataObject\ClassDefinition\Data\CalculatedValue(),
            'table' => new \Pimcore\Model\DataObject\ClassDefinition\Data\Table(),
            'store' => new \Pimcore\Model\DataObject\ClassDefinition\Data\Classificationstore(),
            'relation' => $this->relation('PdSecTarget'),
        };
        $field->setName('f');
        $field->setTitle($title);

        return $field;
    }

    private function relation(string $class): \Pimcore\Model\DataObject\ClassDefinition\Data\ManyToOneRelation
    {
        $field = new \Pimcore\Model\DataObject\ClassDefinition\Data\ManyToOneRelation();
        $field->setName('f');
        $field->setTitle('x');
        $field->setObjectsAllowed(true);
        $field->setClasses([['classes' => $class]]);

        return $field;
    }

    private function target(string $scope): \Pimcore\Model\DataObject\ClassDefinition|\Pimcore\Model\DataObject\Objectbrick\Definition|\Pimcore\Model\DataObject\Fieldcollection\Definition
    {
        return match ($scope) {
            'class' => $this->classDefinition('x'),
            'brick' => $this->brick('x'),
            'collection' => $this->collection('x'),
        };
    }

    private function classDefinition(string $fieldTitle, string $description = '', string $classTitle = ''): \Pimcore\Model\DataObject\ClassDefinition
    {
        $class = new \Pimcore\Model\DataObject\ClassDefinition();
        $class->setId('pdsecdocblock');
        $class->setName(self::CLASS_NAME);
        $class->setAllowInherit(true);
        $class->setDescription($description);
        $class->setTitle($classTitle);
        $class->setLayoutDefinitions((new \Pimcore\Model\DataObject\ClassDefinition\Layout\Panel())->setName('root')->setChildren([$this->field('input', $fieldTitle)]));

        return $class;
    }

    private function brick(string $fieldTitle): \Pimcore\Model\DataObject\Objectbrick\Definition
    {
        $brick = new \Pimcore\Model\DataObject\Objectbrick\Definition();
        $brick->setKey('PdSecDocBlockBrick');
        $brick->setLayoutDefinitions((new \Pimcore\Model\DataObject\ClassDefinition\Layout\Panel())->setName('root')->setChildren([$this->field('input', $fieldTitle)]));

        return $brick;
    }

    private function collection(string $fieldTitle): \Pimcore\Model\DataObject\Fieldcollection\Definition
    {
        $collection = new \Pimcore\Model\DataObject\Fieldcollection\Definition();
        $collection->setKey('PdSecDocBlockCollection');
        $collection->setLayoutDefinitions((new \Pimcore\Model\DataObject\ClassDefinition\Layout\Panel())->setName('root')->setChildren([$this->field('input', $fieldTitle)]));

        return $collection;
    }

    private function classBuilder(): \Pimcore\DataObject\ClassBuilder\ClassBuilderInterface
    {
        return new \Pimcore\DataObject\ClassBuilder\ClassBuilder(
            new \Pimcore\DataObject\ClassBuilder\FieldDefinitionDocBlockBuilder(),
            new \Pimcore\DataObject\ClassBuilder\FieldDefinitionPropertiesBuilder(),
            new \Pimcore\DataObject\ClassBuilder\FieldDefinitionBuilder(),
        );
    }

    private function brickBuilder(): \Pimcore\DataObject\ClassBuilder\ObjectBrickClassBuilderInterface
    {
        return new \Pimcore\DataObject\ClassBuilder\ObjectBrickClassBuilder(new \Pimcore\DataObject\ClassBuilder\FieldDefinitionDocBlockBuilder());
    }

    private function collectionBuilder(): \Pimcore\DataObject\ClassBuilder\FieldCollectionClassBuilderInterface
    {
        return new \Pimcore\DataObject\ClassBuilder\FieldCollectionClassBuilder(new \Pimcore\DataObject\ClassBuilder\FieldDefinitionDocBlockBuilder());
    }

    private function definitionFileHead(\Pimcore\Model\DataObject\ClassDefinition $class): string
    {
        $this->removeWrittenFiles();
        $this->written = $class;
        $class->generateClassFiles();

        $content = (string) file_get_contents($class->getDefinitionFile());
        $position = strpos($content, "\n\nreturn ");
        $this->assertNotFalse($position, 'The definition file has no return statement.');

        return substr($content, 0, $position);
    }

    private function removeWrittenFiles(): void
    {
        if (null === $this->written) {
            return;
        }

        foreach ([$this->written->getDefinitionFile(), $this->written->getPhpClassFile(), $this->written->getPhpListingClassFile()] as $file) {
            @unlink($file);
        }

        @rmdir(dirname($this->written->getPhpListingClassFile()));
        $this->written = null;
    }

    private function customLayoutDocBlock(string $description): string
    {
        $layout = new \Pimcore\Model\DataObject\ClassDefinition\CustomLayout();
        $layout->setDescription($description);

        return (string) (new \ReflectionMethod($layout, 'getInfoDocBlock'))->invoke($layout);
    }

    /**
     * @return list<array{string, string}|string>
     */
    private function significantTokens(string $code, bool $ignoreStrings = false): array
    {
        $tokens = [];

        foreach (token_get_all($code) as $token) {
            if (!is_array($token)) {
                $tokens[] = $token;

                continue;
            }

            if (in_array($token[0], [T_COMMENT, T_DOC_COMMENT, T_WHITESPACE], true)) {
                continue;
            }

            $tokens[] = [token_name($token[0]), $ignoreStrings && T_CONSTANT_ENCAPSED_STRING === $token[0] ? '' : $token[1]];
        }

        return $tokens;
    }

    private function assertSameCode(string $expected, string $actual): void
    {
        $this->assertSame($this->significantTokens($expected), $this->significantTokens($actual));
    }

    private function assertSameCodeIgnoringStrings(string $expected, string $actual): void
    {
        $this->assertSame($this->significantTokens($expected, true), $this->significantTokens($actual, true));
    }

    /**
     * @return list<string>
     */
    private function stringLiterals(string $code): array
    {
        $values = [];

        foreach (token_get_all($code) as $token) {
            if (is_array($token) && T_CONSTANT_ENCAPSED_STRING === $token[0] && str_starts_with($token[1], "'")) {
                $values[] = str_replace(['\\\\', "\\'"], ['\\', "'"], substr($token[1], 1, -1));
            }
        }

        return $values;
    }

    private function assertDocBlocksWellFormed(string $code): void
    {
        foreach (token_get_all($code) as $token) {
            if (!is_array($token) || T_DOC_COMMENT !== $token[0]) {
                continue;
            }

            $this->assertSame(1, substr_count($token[1], '*/'));

            foreach (array_slice((array) preg_split('/\r\n|\r|\n/', $token[1]), 1) as $line) {
                $this->assertStringStartsWith('*', ltrim($line));
            }
        }
    }
}
