<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests;

#[\PHPUnit\Framework\Attributes\Group('CVE-2026-55634')]
final class StructuredTableColumnNameTest extends \PHPUnit\Framework\TestCase
{
    private const CLASS_NAME = 'PdSecStructuredHost';

    private const INJECTED = 'pd_injected';

    private const DDL_PAYLOAD = 'x` double, add column `pd_injected';

    private ?\Pimcore\Config\LocationAwareConfigRepository $originalRepository = null;

    protected function setUp(): void
    {
        $this->removeClass();
    }

    protected function tearDown(): void
    {
        $this->removeClass();
        $this->restoreLanguages();
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function payloadProvider(): array
    {
        return [
            'column key' => ['r', self::DDL_PAYLOAD],
            'row key' => [self::DDL_PAYLOAD, 'c'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('payloadProvider')]
    public function testKeyIsStoredAsOneColumnNameInTheObjectTables(string $row, string $column): void
    {
        $id = $this->saveClass([$this->structuredTable($row, $column)])->getId();

        foreach (['object_store_' . $id, 'object_query_' . $id] as $table) {
            $columns = $this->columns($table);
            $this->assertNotContains(self::INJECTED, $columns);
            $this->assertContains('t__' . $row . '#' . $column, $columns);
        }
    }

    public function testColumnWithABacktickIsDroppedAsOneColumn(): void
    {
        $id = $this->saveClass([$this->structuredTable('r', self::DDL_PAYLOAD)])->getId();
        $this->assertContains('t__r#' . self::DDL_PAYLOAD, $this->columns('object_store_' . $id));

        $this->saveClass([]);

        $this->assertNotContains('t__r#' . self::DDL_PAYLOAD, $this->columns('object_store_' . $id));
    }

    public function testKeyIsOneColumnOfTheLocalizedView(): void
    {
        $key = 'x", 1 as "' . self::INJECTED;
        $id = $this->saveClass([$this->localized($this->structuredTable('r', $key))])->getId();

        $columns = $this->columns('object_localized_' . $id . '_en');

        $this->assertNotContains(self::INJECTED, $columns);
        $this->assertContains('t__r#' . $key, $columns);
    }

    public function testKeyIsOneColumnOfTheLocalizedViewWithAFallbackLanguage(): void
    {
        $this->useLanguageFallback();
        $this->assertSame(['en'], \Pimcore\Tool::getFallbackLanguagesFor('de'));
        $id = $this->saveClass([$this->localized($this->structuredTable('r', self::DDL_PAYLOAD))])->getId();

        $this->assertContains('t__r#' . self::DDL_PAYLOAD, $this->columns('object_localized_' . $id . '_de'));
    }

    public function testControlFreeTextKeysKeepTheirColumns(): void
    {
        $id = $this->saveClass([
            $this->structuredTable('first row', 'größe-1'),
            $this->localized($this->structuredTable('first row', 'größe-1', 'l')),
        ])->getId();

        $this->assertContains('t__first row#größe-1', $this->columns('object_store_' . $id));
        $this->assertContains('l__first row#größe-1', $this->columns('object_localized_' . $id . '_en'));
    }

    private function structuredTable(string $row, string $column, string $name = 't'): \Pimcore\Model\DataObject\ClassDefinition\Data\StructuredTable
    {
        $table = new \Pimcore\Model\DataObject\ClassDefinition\Data\StructuredTable();
        $table->setName($name);
        $table->setRows([['position' => 1, 'key' => $row, 'label' => 'Row']]);
        $table->setCols([['position' => 1, 'key' => $column, 'label' => 'Column', 'type' => 'text']]);

        return $table;
    }

    private function localized(\Pimcore\Model\DataObject\ClassDefinition\Data $field): \Pimcore\Model\DataObject\ClassDefinition\Data\Localizedfields
    {
        $localized = new \Pimcore\Model\DataObject\ClassDefinition\Data\Localizedfields();
        $localized->setName('localizedfields');
        $localized->setChildren([$field]);

        return $localized;
    }

    /**
     * @param list<\Pimcore\Model\DataObject\ClassDefinition\Data> $fields
     */
    private function saveClass(array $fields): \Pimcore\Model\DataObject\ClassDefinition
    {
        $class = \Pimcore\Model\DataObject\ClassDefinition::getByName(self::CLASS_NAME) ?? new \Pimcore\Model\DataObject\ClassDefinition();
        $class->setName(self::CLASS_NAME);
        $class->setUserOwner(0);
        $class->setLayoutDefinitions((new \Pimcore\Model\DataObject\ClassDefinition\Layout\Panel())->setName('root')->setChildren($fields));
        $class->save();

        return $class;
    }

    /**
     * @return list<string>
     */
    private function columns(string $table): array
    {
        return \Pimcore\Db::get()->fetchFirstColumn('SELECT COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ?', [$table]);
    }

    private function useLanguageFallback(): void
    {
        $settings = \Pimcore\SystemSettingsConfig::get();
        $settings['general']['valid_languages'] = ['en', 'de'];
        $settings['general']['fallback_languages'] = ['de' => 'en'];

        $property = new \ReflectionProperty(\Pimcore\SystemSettingsConfig::class, 'locationAwareConfigRepository');
        $this->originalRepository = $property->getValue();
        $property->setValue(null, new \Pimcore\Config\LocationAwareConfigRepository(
            containerConfig: ['system_settings' => $settings],
            settingsStoreScope: null,
            storageConfig: ['read_target' => ['type' => 'symfony-config'], 'write_target' => ['type' => 'disabled']],
        ));
        $this->resetValidLanguages();
    }

    private function restoreLanguages(): void
    {
        if (null === $this->originalRepository) {
            return;
        }

        (new \ReflectionProperty(\Pimcore\SystemSettingsConfig::class, 'locationAwareConfigRepository'))->setValue(null, $this->originalRepository);
        $this->originalRepository = null;
        $this->resetValidLanguages();
    }

    private function resetValidLanguages(): void
    {
        (new \ReflectionProperty(\Pimcore\Tool::class, 'validLanguages'))->setValue(null, []);
    }

    private function removeClass(): void
    {
        \Pimcore\Model\DataObject\ClassDefinition::getByName(self::CLASS_NAME)?->delete();
    }
}
