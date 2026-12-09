<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests;

#[\PHPUnit\Framework\Attributes\Group('PD-2026-007')]
final class ClassificationStoreGridSortTest extends \PHPUnit\Framework\TestCase
{
    public function testControlRealClassificationStoreSortLoadsRows(): void
    {
        $available = (int) \Pimcore\Db::get()->fetchOne('SELECT COUNT(*) FROM object_query_AP');

        $this->assertGreaterThan(0, $available);
        $this->assertCount(min(5, $available), $this->load('~classificationstore~technicalAttributes~1-1'));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function invalidSortProvider(): array
    {
        return [
            'tail with a space after a real field name' => ['~classificationstore~technicalAttributes_x y~1-1'],
            'tail that is not a field name' => ['~classificationstore~technicalAttributes_zz~1-1'],
            'unknown field' => ['~classificationstore~nosuchfield~1-1'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('invalidSortProvider')]
    public function testInvalidClassificationStoreSortIsRejectedBeforeAnyQuery(string $property): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('Invalid classification store sort.');

        $this->load($property);
    }

    public function testFilterOnUnknownClassificationStoreFieldIsIgnored(): void
    {
        $available = (int) \Pimcore\Db::get()->fetchOne('SELECT COUNT(*) FROM object_query_AP');
        $filter = json_encode([['property' => '~classificationstore~nosuchfield~1-1', 'type' => 'string', 'operator' => 'like', 'value' => 'x']], JSON_THROW_ON_ERROR);

        $this->assertGreaterThan(0, $available);
        $this->assertCount(min(5, $available), $this->load('id', $filter));
    }

    /**
     * @return array<string, array{array<string, mixed>, list<string>, list<string>}>
     */
    public static function featureJoinProvider(): array
    {
        $join = ['fieldname' => 'technicalAttributes', 'groupId' => 1, 'keyId' => 1, 'language' => 'default'];
        $alias = '`cskey_technicalAttributes_1_1`';
        $selected = [$alias . '.value AS ' . $alias, $alias . '.groupId=1 and', $alias . '.keyId=1 and'];

        return [
            'plain join' => [$join, [...$selected, "language = 'default'"], []],
            'group id with trailing text is cast' => [['groupId' => '1 x'] + $join, $selected, ['1 x']],
            'key id with trailing text is cast' => [['keyId' => '1 x'] + $join, $selected, ['1 x']],
            'language with a quote is quoted' => [['language' => "de'"] + $join, [...$selected, "language = 'de\\''"], []],
            'field name that is not a string is skipped' => [['fieldname' => ['technicalAttributes']] + $join, [], ['cskey_', 'object_classificationstore_data_']],
            'field name that is no classification store field is skipped' => [['fieldname' => 'nosuchfield'] + $join, [], ['cskey_', 'object_classificationstore_data_']],
        ];
    }

    /**
     * @param array<string, mixed> $featureJoin
     * @param list<string> $expected
     * @param list<string> $forbidden
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('featureJoinProvider')]
    public function testFeatureJoinsAreCastQuotedAndRestrictedToClassificationStoreFields(array $featureJoin, array $expected, array $forbidden): void
    {
        $class = \Pimcore\Model\DataObject\ClassDefinition::getById('AP');
        $this->assertInstanceOf(\Pimcore\Model\DataObject\ClassDefinition::class, $class);
        $list = new \Pimcore\Model\DataObject\AccessoryPart\Listing();

        (new \Pimcore\Bundle\AdminBundle\Helper\GridHelperService())->addGridFeatureJoins($list, [$featureJoin], $class, []);
        $sql = $list->getDao()->getQueryBuilder()->getSQL();

        foreach ($expected as $fragment) {
            $this->assertStringContainsString($fragment, $sql);
        }

        foreach ($forbidden as $fragment) {
            $this->assertStringNotContainsString($fragment, $sql);
        }
    }

    /**
     * @return list<\Pimcore\Model\DataObject\Concrete>
     */
    private function load(string $property, ?string $filter = null): array
    {
        $admin = \Pimcore\Model\User::getByName('admin');
        $this->assertInstanceOf(\Pimcore\Model\User::class, $admin);

        $list = (new \Pimcore\Bundle\AdminBundle\Helper\GridHelperService())->prepareListingForGrid(
            array_filter([
                'folderId' => 1,
                'classId' => 'AP',
                'start' => 0,
                'limit' => 5,
                'sort' => json_encode([['property' => $property, 'direction' => 'ASC']], JSON_THROW_ON_ERROR),
                'filter' => $filter,
            ], static fn (mixed $value): bool => null !== $value),
            'en',
            $admin,
        );

        return $list->load();
    }
}
