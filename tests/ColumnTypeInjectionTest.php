<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests;

#[\PHPUnit\Framework\Attributes\Group('CVE-2026-55634')]
final class ColumnTypeInjectionTest extends \PHPUnit\Framework\TestCase
{
    private const CLASS_NAME = 'PdSecColumnTypeHost';

    private const INJECTED = 'pd_injected';

    private const PAYLOAD = 'bigint(20) NULL, ADD COLUMN `pd_injected` int';

    protected function setUp(): void
    {
        $this->removeClass();
    }

    protected function tearDown(): void
    {
        $this->removeClass();
    }

    /**
     * @return array<string, array{array<string, mixed>}>
     */
    public static function payloadProvider(): array
    {
        return [
            'date' => [['fieldtype' => 'date', 'columnType' => self::PAYLOAD]],
            'datetime' => [['fieldtype' => 'datetime', 'columnType' => self::PAYLOAD]],
            'date range, one type for both columns' => [['fieldtype' => 'dateRange', 'columnType' => self::PAYLOAD]],
            'date range, one column' => [['fieldtype' => 'dateRange', 'columnType' => ['start_date' => 'bigint(20)', 'end_date' => self::PAYLOAD]]],
            'default expression' => [['fieldtype' => 'date', 'columnType' => 'bigint(20) DEFAULT (sleep(1))']],
            'trailing comment' => [['fieldtype' => 'date', 'columnType' => 'bigint(20) -- x']],
        ];
    }

    /**
     * @param array<string, mixed> $field
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('payloadProvider')]
    public function testColumnTypeCannotCarryDdl(array $field): void
    {
        try {
            $this->saveClass([$field + ['name' => 'field']]);
            $this->fail('The class was saved with a column type that carries DDL.');
        } catch (\InvalidArgumentException) {
        }

        $this->assertSame(0, (int) \Pimcore\Db::get()->fetchOne('SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND COLUMN_NAME = ?', [self::INJECTED]));
    }

    public function testControlBuiltInColumnTypesAreStored(): void
    {
        $id = $this->saveClass([
            ['fieldtype' => 'input', 'name' => 'short', 'columnLength' => 50],
            ['fieldtype' => 'numeric', 'name' => 'price', 'decimalSize' => 10, 'decimalPrecision' => 2],
            ['fieldtype' => 'numeric', 'name' => 'amount'],
            ['fieldtype' => 'checkbox', 'name' => 'flag'],
            ['fieldtype' => 'booleanSelect', 'name' => 'choice'],
            ['fieldtype' => 'wysiwyg', 'name' => 'body'],
            ['fieldtype' => 'geopoint', 'name' => 'place'],
            ['fieldtype' => 'date', 'name' => 'day', 'columnType' => 'date'],
            ['fieldtype' => 'date', 'name' => 'stamp', 'columnType' => ' bigint(20) DEFAULT -1 '],
            ['fieldtype' => 'rgbaColor', 'name' => 'color'],
            ['fieldtype' => 'manyToOneRelation', 'name' => 'target'],
        ])->getId();

        $types = array_column(\Pimcore\Db::get()->fetchAllAssociative('SELECT COLUMN_NAME, COLUMN_TYPE FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ?', ['object_store_' . $id]), 'COLUMN_TYPE', 'COLUMN_NAME');
        $queryTypes = array_column(\Pimcore\Db::get()->fetchAllAssociative('SELECT COLUMN_NAME, COLUMN_TYPE FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ?', ['object_query_' . $id]), 'COLUMN_TYPE', 'COLUMN_NAME');

        $this->assertSame(
            [
                'short' => 'varchar(50)',
                'price' => 'decimal(10,2)',
                'amount' => 'double',
                'flag' => 'tinyint(1)',
                'choice' => 'tinyint(1)',
                'body' => 'longtext',
                'place__longitude' => 'double',
                'place__latitude' => 'double',
                'day' => 'date',
                'stamp' => 'bigint(20)',
                'color__rgb' => 'varchar(6)',
                'color__a' => 'varchar(2)',
            ],
            array_intersect_key($types, array_flip(['short', 'price', 'amount', 'flag', 'choice', 'body', 'place__longitude', 'place__latitude', 'day', 'stamp', 'color__rgb', 'color__a'])),
        );
        $this->assertSame("enum('document','asset','object')", $queryTypes['target__type'] ?? null);
    }

    /**
     * @param list<array<string, mixed>> $fields
     */
    private function saveClass(array $fields): \Pimcore\Model\DataObject\ClassDefinition
    {
        $children = [];

        foreach ($fields as $field) {
            $children[] = \Pimcore\Model\DataObject\ClassDefinition\Service::generateLayoutTreeFromArray($field + ['datatype' => 'data', 'title' => $field['name']], true);
        }

        $class = new \Pimcore\Model\DataObject\ClassDefinition();
        $class->setName(self::CLASS_NAME);
        $class->setUserOwner(0);
        $class->setLayoutDefinitions((new \Pimcore\Model\DataObject\ClassDefinition\Layout\Panel())->setName('root')->setChildren($children));
        $class->save();

        return $class;
    }

    private function removeClass(): void
    {
        $db = \Pimcore\Db::get();
        $id = $db->fetchOne('SELECT id FROM classes WHERE name = ?', [self::CLASS_NAME]);

        if (false === $id) {
            return;
        }

        try {
            \Pimcore\Model\DataObject\ClassDefinition::getById((string) $id, true)?->delete();
        } catch (\Throwable) {
        }

        $db->executeStatement('DROP VIEW IF EXISTS ' . $db->quoteIdentifier('object_' . $id));

        foreach (['object_query_', 'object_store_', 'object_relations_'] as $prefix) {
            $db->executeStatement('DROP TABLE IF EXISTS ' . $db->quoteIdentifier($prefix . $id));
            (new \Pimcore\Model\DataObject\ClassDefinition())->getDao()->resetValidTableColumnsCache($prefix . $id);
        }

        $db->delete('classes', ['id' => $id]);
        \Pimcore\Cache\RuntimeCache::set('class_' . $id, null);
        @unlink(PIMCORE_CLASS_DEFINITION_DIRECTORY . '/definition_' . self::CLASS_NAME . '.php');
        @unlink(PIMCORE_CLASS_DIRECTORY . '/DataObject/' . self::CLASS_NAME . '.php');
    }
}
