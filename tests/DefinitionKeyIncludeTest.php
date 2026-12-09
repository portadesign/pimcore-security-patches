<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests;

#[\PHPUnit\Framework\Attributes\Group('CVE-2026-115890')]
final class DefinitionKeyIncludeTest extends \PHPUnit\Framework\TestCase
{
    private const CANARY = 'PdSecIncludeCanary';

    private const CONTROL = 'PdSecNoSuchDefinition';

    private const VALID_KEY = 'PdSecKey2b';

    private const UNDERSCORE_KEY = 'PdSecKey_2b';

    private const NEWLINE_KEY = 'PdSecNewlineKey';

    private const HOST_CLASS = 'PdSecKeyHost';

    private const DIRECTORIES = [
        'objectbricks' => \Pimcore\Model\DataObject\Objectbrick\Definition::class,
        'fieldcollections' => \Pimcore\Model\DataObject\Fieldcollection\Definition::class,
    ];

    public static function setUpBeforeClass(): void
    {
        self::removeFixtures();

        try {
            $brick = new \Pimcore\Model\DataObject\Objectbrick\Definition();
            $brick->setKey(self::VALID_KEY);
            $brick->setLayoutDefinitions((new \Pimcore\Model\DataObject\ClassDefinition\Layout\Panel())->setName('layout'));
            $brick->save();

            $collection = new \Pimcore\Model\DataObject\Fieldcollection\Definition();
            $collection->setKey(self::VALID_KEY);
            $collection->setLayoutDefinitions((new \Pimcore\Model\DataObject\ClassDefinition\Layout\Panel())->setName('layout'));
            $collection->save();

            $class = new \Pimcore\Model\DataObject\ClassDefinition();
            $class->setName(self::HOST_CLASS);
            $class->setUserOwner(0);
            $class->setLayoutDefinitions((new \Pimcore\Model\DataObject\ClassDefinition\Layout\Panel())->setName('root'));
            $class->save();

            file_put_contents(self::canaryFile(), self::canarySource());

            foreach (self::DIRECTORIES as $directory => $definitionClass) {
                file_put_contents(
                    PIMCORE_CLASS_DEFINITION_DIRECTORY . '/' . $directory . '/' . self::NEWLINE_KEY . "\n.php",
                    self::canarySource(),
                );

                $definition = new $definitionClass();
                $definition->setKey(self::UNDERSCORE_KEY);
                file_put_contents(
                    PIMCORE_CLASS_DEFINITION_DIRECTORY . '/' . $directory . '/' . self::UNDERSCORE_KEY . '.php',
                    "<?php\n\nreturn " . var_export($definition, true) . ";\n",
                );
            }
    
        } catch (\Throwable $exception) {
            self::removeFixtures();

            throw $exception;
        }
    }

    public static function tearDownAfterClass(): void
    {
        self::removeFixtures();
    }

    protected function setUp(): void
    {
        \Portadesign\PimcoreSecurityPatches\Tests\Support\IncludeCanary::$count = 0;
    }

    protected function tearDown(): void
    {
        foreach (['../' . self::CANARY, '../../classes/' . self::CANARY, self::NEWLINE_KEY . "\n"] as $key) {
            \Pimcore\Cache\RuntimeCache::set('objectbrick_' . $key, null);
            \Pimcore\Cache\RuntimeCache::set('fieldcollection_' . $key, null);
        }
    }

    /**
     * @return array<string, array{string}>
     */
    public static function refusedKeyProvider(): array
    {
        return [
            'one level up' => ['../' . self::CANARY],
            'back and forth' => ['../../classes/' . self::CANARY],
            'valid key with a trailing newline, file exists' => [self::NEWLINE_KEY . "\n"],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('refusedKeyProvider')]
    public function testBrickGetByKeyRefusesTheKeyLikeAnUnknownOne(string $key): void
    {
        $control = $this->outcome(static fn (): mixed => \Pimcore\Model\DataObject\Objectbrick\Definition::getByKey(self::CONTROL));
        \Portadesign\PimcoreSecurityPatches\Tests\Support\IncludeCanary::$count = 0;

        try {
            $outcome = $this->outcome(static fn (): mixed => \Pimcore\Model\DataObject\Objectbrick\Definition::getByKey($key));
        } finally {
            $included = \Portadesign\PimcoreSecurityPatches\Tests\Support\IncludeCanary::$count;
        }

        $this->assertSame(0, $included);
        $this->assertSame($control, $outcome);
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('refusedKeyProvider')]
    public function testFieldCollectionGetByKeyRefusesTheKeyLikeAnUnknownOne(string $key): void
    {
        $control = $this->outcome(static fn (): mixed => \Pimcore\Model\DataObject\Fieldcollection\Definition::getByKey(self::CONTROL));
        \Portadesign\PimcoreSecurityPatches\Tests\Support\IncludeCanary::$count = 0;

        try {
            $outcome = $this->outcome(static fn (): mixed => \Pimcore\Model\DataObject\Fieldcollection\Definition::getByKey($key));
        } finally {
            $included = \Portadesign\PimcoreSecurityPatches\Tests\Support\IncludeCanary::$count;
        }

        $this->assertSame(0, $included);
        $this->assertSame($control, $outcome);
    }

    /**
     * @return array<string, array{mixed}>
     */
    public static function nonStringKeyProvider(): array
    {
        return [
            'integer zero' => [0],
            'array' => [['x']],
            'null' => [null],
            'empty string' => [''],
            'true' => [true],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('nonStringKeyProvider')]
    public function testBrickGetByKeyAnswersNullForAKeyThatIsNotAString(mixed $key): void
    {
        $this->assertSame(['returned', null], $this->outcome(static fn (): mixed => \Pimcore\Model\DataObject\Objectbrick\Definition::getByKey($key)));
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('nonStringKeyProvider')]
    public function testFieldCollectionGetByKeyAnswersNullForAKeyThatIsNotAString(mixed $key): void
    {
        $this->assertSame(['returned', null], $this->outcome(static fn (): mixed => \Pimcore\Model\DataObject\Fieldcollection\Definition::getByKey($key)));
    }

    public function testBrickAndCollectionGetByKeyStillLoadASavedDefinition(): void
    {
        $brick = \Pimcore\Model\DataObject\Objectbrick\Definition::getByKey(self::VALID_KEY);
        $collection = \Pimcore\Model\DataObject\Fieldcollection\Definition::getByKey(self::VALID_KEY);

        $this->assertInstanceOf(\Pimcore\Model\DataObject\Objectbrick\Definition::class, $brick);
        $this->assertSame(self::VALID_KEY, $brick->getKey());
        $this->assertInstanceOf(\Pimcore\Model\DataObject\Fieldcollection\Definition::class, $collection);
        $this->assertSame(self::VALID_KEY, $collection->getKey());
    }

    public function testBrickAndCollectionGetByKeyStillLoadAHandWrittenDefinitionWithAnUnderscore(): void
    {
        $brick = \Pimcore\Model\DataObject\Objectbrick\Definition::getByKey(self::UNDERSCORE_KEY);
        $collection = \Pimcore\Model\DataObject\Fieldcollection\Definition::getByKey(self::UNDERSCORE_KEY);

        $this->assertInstanceOf(\Pimcore\Model\DataObject\Objectbrick\Definition::class, $brick);
        $this->assertSame(self::UNDERSCORE_KEY, $brick->getKey());
        $this->assertInstanceOf(\Pimcore\Model\DataObject\Fieldcollection\Definition::class, $collection);
        $this->assertSame(self::UNDERSCORE_KEY, $collection->getKey());
    }

    public function testGridFeatureAndSlugFilterDoesNotIncludeAFile(): void
    {
        $this->assertGridCallIncludesNothing(fn (\Pimcore\Model\DataObject\ClassDefinition $class): mixed => $this->service()->getFeatureAndSlugFilters($this->filterJson('../' . self::CANARY), $class, 'en'));
    }

    public function testGridFilterConditionDoesNotIncludeAFile(): void
    {
        $this->assertGridCallIncludesNothing(fn (\Pimcore\Model\DataObject\ClassDefinition $class): mixed => $this->service()->getFilterCondition($this->filterJson('../' . self::CANARY), $class));
    }

    public function testGridFilterConditionDoesNotIncludeAFileForAClassAllowingTheKey(): void
    {
        $brickKey = '../' . self::CANARY;
        $field = new \Pimcore\Model\DataObject\ClassDefinition\Data\Objectbricks();
        $field->setName('bricks');
        $field->setAllowedTypes([$brickKey]);
        $class = new \Pimcore\Model\DataObject\ClassDefinition();
        $class->setName('PdSecGridBricks');
        $class->setLayoutDefinitions((new \Pimcore\Model\DataObject\ClassDefinition\Layout\Panel())->setName('root')->setChildren([$field]));

        $message = '';

        try {
            $this->service()->getFilterCondition($this->filterJson($brickKey), $class);
        } catch (\Throwable $exception) {
            $message = $exception->getMessage();
        } finally {
            $included = \Portadesign\PimcoreSecurityPatches\Tests\Support\IncludeCanary::$count;
        }

        $this->assertSame(0, $included);
        $this->assertStringNotContainsString(PIMCORE_CLASS_DEFINITION_DIRECTORY, $message);
    }

    public function testGridFieldsRequestDoesNotIncludeAFile(): void
    {
        $this->assertGridCallIncludesNothing(fn (\Pimcore\Model\DataObject\ClassDefinition $class): mixed => $this->service()->prepareListingForGrid([
            'folderId' => 1,
            'classId' => $class->getId(),
            'fields' => ['../' . self::CANARY . '~f'],
        ], 'en', $this->admin()));
    }

    private function assertGridCallIncludesNothing(\Closure $call): void
    {
        $message = '';

        try {
            $call($this->hostClass());
        } catch (\Throwable $exception) {
            $message = $exception->getMessage();
        } finally {
            $included = \Portadesign\PimcoreSecurityPatches\Tests\Support\IncludeCanary::$count;
        }

        $this->assertSame(0, $included);
        $this->assertStringNotContainsString(PIMCORE_CLASS_DEFINITION_DIRECTORY, $message);
    }

    private function filterJson(string $brickKey): string
    {
        return json_encode([['property' => $brickKey . '~f', 'type' => 'string', 'operator' => 'like', 'value' => 'x']], JSON_THROW_ON_ERROR);
    }

    private function service(): \Pimcore\Bundle\AdminBundle\Helper\GridHelperService
    {
        return new \Pimcore\Bundle\AdminBundle\Helper\GridHelperService();
    }

    private function admin(): \Pimcore\Model\User
    {
        $user = new \Pimcore\Model\User();
        $user->setAdmin(true);

        return $user;
    }

    private function hostClass(): \Pimcore\Model\DataObject\ClassDefinition
    {
        $class = \Pimcore\Model\DataObject\ClassDefinition::getByName(self::HOST_CLASS);
        \assert($class instanceof \Pimcore\Model\DataObject\ClassDefinition);

        return $class;
    }

    /**
     * @return array{string, mixed}
     */
    private function outcome(\Closure $call): array
    {
        try {
            return ['returned', $call()];
        } catch (\Throwable $exception) {
            return ['thrown', $exception::class];
        }
    }

    private static function canaryFile(): string
    {
        return PIMCORE_CLASS_DEFINITION_DIRECTORY . '/' . self::CANARY . '.php';
    }

    private static function canarySource(): string
    {
        return "<?php\n\n\\Portadesign\\PimcoreSecurityPatches\\Tests\\Support\\IncludeCanary::\$count++;\n\nreturn null;\n";
    }

    private static function removeFixtures(): void
    {
        @unlink(self::canaryFile());

        foreach (array_keys(self::DIRECTORIES) as $directory) {
            @unlink(PIMCORE_CLASS_DEFINITION_DIRECTORY . '/' . $directory . '/' . self::NEWLINE_KEY . "\n.php");
            @unlink(PIMCORE_CLASS_DEFINITION_DIRECTORY . '/' . $directory . '/' . self::UNDERSCORE_KEY . '.php');
        }

        \Pimcore\Cache\RuntimeCache::set('objectbrick_' . self::UNDERSCORE_KEY, null);
        \Pimcore\Cache\RuntimeCache::set('fieldcollection_' . self::UNDERSCORE_KEY, null);

        $classId = \Pimcore\Db::get()->fetchOne('SELECT `id` FROM `classes` WHERE `name` = ?', [self::HOST_CLASS]);

        if (false !== $classId) {
            $class = \Pimcore\Model\DataObject\ClassDefinition::getById((string) $classId, true);

            if ($class instanceof \Pimcore\Model\DataObject\ClassDefinition) {
                $class->delete();
            }

            \Pimcore\Cache\RuntimeCache::set('class_' . $classId, null);

            $name = self::HOST_CLASS;
            \PHPUnit\Framework\Assert::assertFileDoesNotExist(PIMCORE_CLASS_DEFINITION_DIRECTORY . '/definition_' . $name . '.php');
            \PHPUnit\Framework\Assert::assertFileDoesNotExist(PIMCORE_CLASS_DIRECTORY . '/DataObject/' . $name . '.php');
            \PHPUnit\Framework\Assert::assertDirectoryDoesNotExist(PIMCORE_CLASS_DIRECTORY . '/DataObject/' . $name);
            \PHPUnit\Framework\Assert::assertFalse(\Pimcore\Db::get()->fetchOne('SELECT `id` FROM `classes` WHERE `name` = ?', [$name]));
        } else {
            @unlink(PIMCORE_CLASS_DEFINITION_DIRECTORY . '/definition_' . self::HOST_CLASS . '.php');
        }


        $brick = \Pimcore\Model\DataObject\Objectbrick\Definition::getByKey(self::VALID_KEY);

        if ($brick instanceof \Pimcore\Model\DataObject\Objectbrick\Definition) {
            $brick->delete();
        }

        $collection = \Pimcore\Model\DataObject\Fieldcollection\Definition::getByKey(self::VALID_KEY);

        if ($collection instanceof \Pimcore\Model\DataObject\Fieldcollection\Definition) {
            $collection->delete();
        }
    }
}
