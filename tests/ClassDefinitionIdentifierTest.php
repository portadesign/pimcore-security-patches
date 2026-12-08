<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests;

#[\PHPUnit\Framework\Attributes\Group('CVE-2026-55072')]
final class ClassDefinitionIdentifierTest extends \PHPUnit\Framework\TestCase
{
    private \Closure $persistenceSentinel;

    /**
     * @var array<string, string>
     */
    private array $storedFixtures = [];

    protected function setUp(): void
    {
        $this->persistenceSentinel = static function (): never {
            throw new \RuntimeException('persistence reached');
        };

        $dispatcher = \Pimcore::getEventDispatcher();
        $dispatcher->addListener(\Pimcore\Event\DataObjectClassDefinitionEvents::PRE_ADD, $this->persistenceSentinel);
        $dispatcher->addListener(\Pimcore\Event\DataObjectClassDefinitionEvents::PRE_UPDATE, $this->persistenceSentinel);
    }

    protected function tearDown(): void
    {
        $dispatcher = \Pimcore::getEventDispatcher();
        $dispatcher->removeListener(\Pimcore\Event\DataObjectClassDefinitionEvents::PRE_ADD, $this->persistenceSentinel);
        $dispatcher->removeListener(\Pimcore\Event\DataObjectClassDefinitionEvents::PRE_UPDATE, $this->persistenceSentinel);

        foreach ($this->storedFixtures as $id => $name) {
            \Pimcore\Db::get()->executeStatement('DELETE FROM `classes` WHERE `name` = ?', [$name]);
            @unlink(PIMCORE_CLASS_DEFINITION_DIRECTORY . '/definition_' . $name . '.php');
            \Pimcore\Cache\RuntimeCache::set('class_' . $id, null);
        }

        $this->storedFixtures = [];
    }

    /**
     * @return array<string, array{string}>
     */
    public static function invalidIdProvider(): array
    {
        return [
            'embedded newline' => ["valid\nmalicious"],
            'trailing newline' => ["valid\n"],
            'sql payload from advisory' => ['1 UNION SELECT password FROM users-- '],
            'dash' => ['a-b'],
            'backtick' => ['a`b'],
        ];
    }

    /**
     * @return array<string, array{string}>
     */
    public static function invalidNameProvider(): array
    {
        return [
            'trailing newline' => ["ValidName\n"],
            'leading digit' => ['1Name'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('invalidIdProvider')]
    public function testSaveRejectsInvalidId(string $id): void
    {
        $class = $this->newClass(id: $id, name: 'ValidName');

        $this->expectExceptionObject(new \Exception(sprintf('Invalid ID `%s` for class definition ValidName', $id)));

        $class->save(saveDefinitionFile: false);
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('invalidNameProvider')]
    public function testSaveRejectsInvalidName(string $name): void
    {
        $class = $this->newClass(id: 'ValidId1', name: $name);

        $this->expectExceptionObject(new \Exception(sprintf('Invalid name for class definition: %s', $name)));

        $class->save(saveDefinitionFile: false);
    }

    public function testSaveAcceptsValidIdAndName(): void
    {
        $class = $this->newClass(id: 'ValidId_1', name: 'ValidName_1');

        $this->expectExceptionObject(new \RuntimeException('persistence reached'));

        $class->save(saveDefinitionFile: false);
    }

    public function testBlockLoadQuotesClassIdInTableName(): void
    {
        $object = new \Pimcore\Model\DataObject\Concrete();
        $object->setId(1);
        $object->setClassId("x UNION SELECT 'a:0:{}'#");

        $block = new \Pimcore\Model\DataObject\ClassDefinition\Data\Block();
        $block->setName('oo_id');

        $this->expectException(\Doctrine\DBAL\Exception\TableNotFoundException::class);

        $block->load($object);
    }

    /**
     * @return array<string, array{\Closure(\Pimcore\Model\DataObject\Concrete): array{object: object, params: array<string, mixed>}}>
     */
    public static function blockLoadBranchProvider(): array
    {
        return [
            'object brick store' => [static fn (\Pimcore\Model\DataObject\Concrete $owner): array => [
                'object' => new class($owner) extends \Pimcore\Model\DataObject\Objectbrick\Data\AbstractData {
                },
                'params' => ['context' => ['object' => $owner, 'containerKey' => 'B', 'brickField' => 'f', 'fieldname' => 'bricks']],
            ]],
            'field collection store' => [static fn (\Pimcore\Model\DataObject\Concrete $owner): array => [
                'object' => new class() extends \Pimcore\Model\DataObject\Fieldcollection\Data\AbstractData {
                },
                'params' => ['context' => ['object' => $owner, 'containerKey' => 'C', 'fieldname' => 'collection', 'index' => 0]],
            ]],
            'localized data' => [static fn (\Pimcore\Model\DataObject\Concrete $owner): array => [
                'object' => new \Pimcore\Model\DataObject\Localizedfield(),
                'params' => ['language' => 'en', 'context' => ['object' => $owner]],
            ]],
            'localized data of field collection' => [static fn (\Pimcore\Model\DataObject\Concrete $owner): array => [
                'object' => new \Pimcore\Model\DataObject\Localizedfield(),
                'params' => ['language' => 'en', 'context' => ['object' => $owner, 'containerType' => 'fieldcollection', 'containerKey' => 'C', 'fieldname' => 'collection', 'index' => 0]],
            ]],
            'localized data of object brick' => [static fn (\Pimcore\Model\DataObject\Concrete $owner): array => [
                'object' => new \Pimcore\Model\DataObject\Localizedfield(),
                'params' => ['language' => 'en', 'context' => ['object' => $owner, 'containerType' => 'objectbrick', 'containerKey' => 'B', 'fieldname' => 'bricks']],
            ]],
        ];
    }

    /**
     * @param \Closure(\Pimcore\Model\DataObject\Concrete): array{object: \Pimcore\Model\DataObject\Localizedfield|\Pimcore\Model\DataObject\Objectbrick\Data\AbstractData|\Pimcore\Model\DataObject\Fieldcollection\Data\AbstractData, params: array<string, mixed>} $branch
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('blockLoadBranchProvider')]
    public function testBlockLoadQuotesClassIdInTableNameOfEveryContainer(\Closure $branch): void
    {
        $owner = new \Pimcore\Model\DataObject\Concrete();
        $owner->setId(1);
        $owner->setClassId('x UNION SELECT 1#');
        ['object' => $object, 'params' => $params] = $branch($owner);

        $block = new \Pimcore\Model\DataObject\ClassDefinition\Data\Block();
        $block->setName('f');

        try {
            $block->load($object, $params);
            $this->fail('The query for a non-existing table did not fail.');
        } catch (\Doctrine\DBAL\Exception\TableNotFoundException $e) {
            $this->assertStringContainsString('x UNION SELECT 1#', $e->getPrevious()?->getMessage() ?? '');
        }
    }

    /**
     * @return array<string, array{string}>
     */
    public static function storedInvalidIdProvider(): array
    {
        return [
            'sql fragment' => ['97531 OR 1'],
            'trailing newline' => ["97531\n"],
            'backtick' => ['97531`'],
            'leading underscore' => ['_97531'],
            'dash' => ['97-531'],
        ];
    }

    /**
     * @return array<string, array{string}>
     */
    public static function storedValidIdProvider(): array
    {
        return [
            'digit' => ['97531'],
            'upper case' => ['PDSECCAR'],
            'underscore' => ['pdsec_product_1'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('storedInvalidIdProvider')]
    public function testGetByIdIgnoresAStoredInvalidId(string $id): void
    {
        $this->storeFixture($id);

        $this->assertNull(\Pimcore\Model\DataObject\ClassDefinition::getById($id));
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('storedInvalidIdProvider')]
    public function testGetByIdIgnoreCaseIgnoresAStoredInvalidId(string $id): void
    {
        $this->storeFixture($id);

        $this->assertNull(\Pimcore\Model\DataObject\ClassDefinition::getByIdIgnoreCase($id));
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('storedValidIdProvider')]
    public function testGetByIdLoadsAStoredValidId(string $id): void
    {
        $name = $this->storeFixture($id);

        $class = \Pimcore\Model\DataObject\ClassDefinition::getById($id);

        $this->assertInstanceOf(\Pimcore\Model\DataObject\ClassDefinition::class, $class);
        $this->assertSame($name, $class->getName());
        $this->assertSame($id, $class->getId());
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('storedValidIdProvider')]
    public function testGetByIdIgnoreCaseLoadsAStoredValidId(string $id): void
    {
        $name = $this->storeFixture($id);

        $class = \Pimcore\Model\DataObject\ClassDefinition::getByIdIgnoreCase(strtolower($id));

        $this->assertInstanceOf(\Pimcore\Model\DataObject\ClassDefinition::class, $class);
        $this->assertSame($name, $class->getName());
    }

    private function storeFixture(string $id): string
    {
        $db = \Pimcore\Db::get();

        $name = 'PdSecIdFixture' . substr(md5($id), 0, 8);
        $db->executeStatement('INSERT INTO `classes` (`id`, `name`) VALUES (?, ?)', [$id, $name]);
        $this->storedFixtures[$id] = $name;
        file_put_contents(
            PIMCORE_CLASS_DEFINITION_DIRECTORY . '/definition_' . $name . '.php',
            "<?php\n\nreturn \\Pimcore\\Model\\DataObject\\ClassDefinition::__set_state(['name' => '" . $name . "']);\n",
        );

        return $name;
    }

    private function newClass(string $id, string $name): \Pimcore\Model\DataObject\ClassDefinition
    {
        $class = new \Pimcore\Model\DataObject\ClassDefinition();
        $class->setId($id);
        $class->setName($name);

        return $class;
    }
}
