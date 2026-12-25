<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests;

#[\PHPUnit\Framework\Attributes\Group('CVE-2026-55634')]
final class InheritedStructuredTableKeyTest extends \PHPUnit\Framework\TestCase
{
    private const CLASS_NAME = 'PdSecInheritedKeyHost';

    private const PARENT = 'pd-sec-inherit-parent';

    private const CHILD = 'pd-sec-inherit-child';

    protected function setUp(): void
    {
        $this->removeObjects();
        $this->removeClass();
    }

    protected function tearDown(): void
    {
        $this->removeObjects();
        $this->removeClass();
    }

    public function testKeyWithABacktickIsOneColumnWhenAChildInheritsTheValue(): void
    {
        $this->assertSame('v', $this->inheritedValue('x`,(select 1 from pd_no_such_table) `x'));
    }

    public function testControlChildInheritsTheValueOfAStructuredTable(): void
    {
        $this->assertSame('v', $this->inheritedValue('row'));
    }

    private function inheritedValue(string $row): mixed
    {
        $db = \Pimcore\Db::get();
        $input = new \Pimcore\Model\DataObject\ClassDefinition\Data\Input();
        $input->setName('f__x');
        $id = $this->saveClass([$input])->getId();
        $parent = $this->createObject(self::PARENT, 1);
        $child = $this->createObject(self::CHILD, (int) $parent->getId());
        $table = $this->structuredTable($row);
        $this->saveClass([$input, $table]);
        $column = $this->quote('f__' . $row . '#c');

        foreach (['object_store_', 'object_query_'] as $prefix) {
            $db->executeStatement('UPDATE ' . $this->quote($prefix . $id) . ' SET ' . $column . ' = ? WHERE oo_id = ?', ['v', $parent->getId()]);
        }

        $helper = new \Pimcore\Model\DataObject\Concrete\Dao\InheritanceHelper((string) $id);
        $helper->addFieldToCheck('f__' . $row . '#c', $table);
        $helper->doUpdate((int) $parent->getId());

        return $db->fetchOne('SELECT ' . $column . ' FROM ' . $this->quote('object_query_' . $id) . ' WHERE oo_id = ?', [$child->getId()]);
    }

    private function quote(string $name): string
    {
        return \Pimcore\Db::get()->getDatabasePlatform()->quoteSingleIdentifier($name);
    }

    private function structuredTable(string $row): \Pimcore\Model\DataObject\ClassDefinition\Data\StructuredTable
    {
        $table = new \Pimcore\Model\DataObject\ClassDefinition\Data\StructuredTable();
        $table->setName('f');
        $table->setRows([['position' => 1, 'key' => $row, 'label' => 'Row']]);
        $table->setCols([['position' => 1, 'key' => 'c', 'label' => 'Column', 'type' => 'text']]);

        return $table;
    }

    /**
     * @param list<\Pimcore\Model\DataObject\ClassDefinition\Data> $fields
     */
    private function saveClass(array $fields): \Pimcore\Model\DataObject\ClassDefinition
    {
        $class = \Pimcore\Model\DataObject\ClassDefinition::getByName(self::CLASS_NAME) ?? new \Pimcore\Model\DataObject\ClassDefinition();
        $class->setName(self::CLASS_NAME);
        $class->setUserOwner(0);
        $class->setAllowInherit(true);
        $class->setLayoutDefinitions((new \Pimcore\Model\DataObject\ClassDefinition\Layout\Panel())->setName('root')->setChildren($fields));
        $class->save();

        return $class;
    }

    private function createObject(string $key, int $parentId): \Pimcore\Model\DataObject\Concrete
    {
        $class = '\\Pimcore\\Model\\DataObject\\' . self::CLASS_NAME;
        $object = new $class();
        $object->setParentId($parentId);
        $object->setKey($key);
        $object->setPublished(true);
        $object->save();

        return $object;
    }

    private function removeObjects(): void
    {
        foreach (['/' . self::PARENT . '/' . self::CHILD, '/' . self::PARENT] as $path) {
            try {
                \Pimcore\Model\DataObject::getByPath($path, ['force' => true])?->delete();
            } catch (\Throwable) {
            }
        }

        \Pimcore\Db::get()->executeStatement('DELETE FROM objects WHERE o_key IN (?, ?)', [self::PARENT, self::CHILD]);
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

        $db->executeStatement('DROP VIEW IF EXISTS ' . $this->quote('object_' . $id));

        foreach (['object_query_', 'object_store_', 'object_relations_'] as $prefix) {
            $db->executeStatement('DROP TABLE IF EXISTS ' . $this->quote($prefix . $id));
            (new \Pimcore\Model\DataObject\ClassDefinition())->getDao()->resetValidTableColumnsCache($prefix . $id);
        }

        $db->delete('classes', ['id' => $id]);
        \Pimcore\Cache\RuntimeCache::set('class_' . $id, null);
        @unlink(PIMCORE_CLASS_DEFINITION_DIRECTORY . '/definition_' . self::CLASS_NAME . '.php');
        @unlink(PIMCORE_CLASS_DIRECTORY . '/DataObject/' . self::CLASS_NAME . '.php');
    }
}
