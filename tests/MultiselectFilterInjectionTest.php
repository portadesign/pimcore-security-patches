<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests;

#[\PHPUnit\Framework\Attributes\Group('CVE-2023-47637')]
final class MultiselectFilterInjectionTest extends \PHPUnit\Framework\TestCase
{
    /**
     * @return array<string, array{string, string}>
     */
    public static function hostileValueProvider(): array
    {
        return [
            'equals with a quote breakout' => ['=', "red',(SELECT 1),'"],
            'like with a quote breakout' => ['LIKE', "red',(SELECT 1),'"],
            'equals with a like wildcard' => ['=', 'r%d'],
            'like with a like wildcard' => ['LIKE', 'r%d'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('hostileValueProvider')]
    public function testHostileValueMatchesNoRowAndDoesNotThrow(string $operator, string $value): void
    {
        $condition = $this->fieldDefinition()->getFilterCondition($value, $operator, []);

        $rows = \Pimcore\Db::get()->fetchFirstColumn('SELECT oo_id FROM object_query_CAR WHERE ' . $condition);

        $this->assertSame([], $rows);
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function plainValueProvider(): array
    {
        return [
            'equals matches the whole option' => ['=', '%,red,%'],
            'like matches a part of an option' => ['LIKE', '%,%red%,%'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('plainValueProvider')]
    public function testControlPlainValueMatchesTheSameRowsAsTheUnescapedPattern(string $operator, string $pattern): void
    {
        $condition = $this->fieldDefinition()->getFilterCondition('red', $operator, []);

        $rows = \Pimcore\Db::get()->fetchFirstColumn('SELECT oo_id FROM object_query_CAR WHERE ' . $condition);
        $expected = \Pimcore\Db::get()->fetchFirstColumn('SELECT oo_id FROM object_query_CAR WHERE color LIKE ?', [$pattern]);

        $this->assertNotEmpty($expected);
        $this->assertSame($expected, $rows);
    }

    private function fieldDefinition(): \Pimcore\Model\DataObject\ClassDefinition\Data\Multiselect
    {
        $field = \Pimcore\Model\DataObject\ClassDefinition::getById('CAR')->getFieldDefinition('color');

        $this->assertInstanceOf(\Pimcore\Model\DataObject\ClassDefinition\Data\Multiselect::class, $field);

        return $field;
    }
}
