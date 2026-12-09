<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests;

#[\PHPUnit\Framework\Attributes\Group('CVE-2026-115890')]
final class FieldCollectionJoinTest extends \PHPUnit\Framework\TestCase
{
    private const COLLECTION = 'PdSecJoinCollection';

    private const CLASS_NAME = 'PdSecJoinHost';

    private const BRICK = 'PdSecJoinBrick';

    private const LOCALIZED_BRICK = 'PdSecJoinLocalizedBrick';

    private const CASE_FIXTURE = 'PdSecJoinCaseDefinition';

    private const DASH_FIXTURE = 'PdSec-JoinDashDefinition';

    private const DIGIT_FIXTURE = '1PdSecJoinDigitDefinition';

    private const UNDERSCORE_FIXTURE = 'PdSecJoin_Underscore';

    private const CANARY = 'PdSecIncludeCanary';

    public static function setUpBeforeClass(): void
    {
        self::removeFixtures();

        try {
            $definition = new \Pimcore\Model\DataObject\Fieldcollection\Definition();
            $definition->setKey(self::COLLECTION);
            $definition->setLayoutDefinitions((new \Pimcore\Model\DataObject\ClassDefinition\Layout\Panel())->setName('layout'));
            $definition->save();

            $brick = new \Pimcore\Model\DataObject\Objectbrick\Definition();
            $brick->setKey(self::BRICK);
            $brick->setLayoutDefinitions((new \Pimcore\Model\DataObject\ClassDefinition\Layout\Panel())->setName('layout'));
            $brick->save();

            $localizedBrick = new \Pimcore\Model\DataObject\Objectbrick\Definition();
            $localizedBrick->setKey(self::LOCALIZED_BRICK);
            $localizedFields = new \Pimcore\Model\DataObject\ClassDefinition\Data\Localizedfields();
            $localizedFields->setName('localizedfields');
            $localizedFields->setChildren([(new \Pimcore\Model\DataObject\ClassDefinition\Data\Input())->setName('label')]);
            $localizedBrick->setLayoutDefinitions((new \Pimcore\Model\DataObject\ClassDefinition\Layout\Panel())->setName('layout')->setChildren([$localizedFields]));
            $localizedBrick->save();

            $class = new \Pimcore\Model\DataObject\ClassDefinition();
            $class->setName(self::CLASS_NAME);
            $class->setUserOwner(0);
            $field = new \Pimcore\Model\DataObject\ClassDefinition\Data\Fieldcollections();
            $field->setName('items');
            $field->setAllowedTypes([self::COLLECTION]);
            $class->setLayoutDefinitions((new \Pimcore\Model\DataObject\ClassDefinition\Layout\Panel())->setName('root')->setChildren([$field]));
            $class->save();

            foreach (['objectbricks' => \Pimcore\Model\DataObject\Objectbrick\Definition::class, 'fieldcollections' => \Pimcore\Model\DataObject\Fieldcollection\Definition::class] as $directory => $definitionClass) {
                self::writeDefinitionFile($directory, $definitionClass, self::CASE_FIXTURE, strtolower(self::CASE_FIXTURE));
                self::writeDefinitionFile($directory, $definitionClass, self::DASH_FIXTURE, self::DASH_FIXTURE);
                self::writeDefinitionFile($directory, $definitionClass, self::DIGIT_FIXTURE, self::DIGIT_FIXTURE);
                self::writeDefinitionFile($directory, $definitionClass, self::UNDERSCORE_FIXTURE, self::UNDERSCORE_FIXTURE);
            }

            file_put_contents(
                self::canaryFile(),
                "<?php\n\n\\Portadesign\\PimcoreSecurityPatches\\Tests\\Support\\IncludeCanary::\$count++;\n\nreturn null;\n",
            );
        } catch (\Throwable $exception) {
            self::removeFixtures();

            throw $exception;
        }
    }

    protected function setUp(): void
    {
        \Portadesign\PimcoreSecurityPatches\Tests\Support\IncludeCanary::$count = 0;
    }

    public static function tearDownAfterClass(): void
    {
        self::removeFixtures();
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function fieldnameProvider(): array
    {
        return [
            'quote breakout with always-true condition' => ['" OR 1=1 OR "', "'\\\" OR 1=1 OR \\\"'"],
            'trailing backslash' => ['\\', "'\\\\'"],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('fieldnameProvider')]
    public function testFieldnameIsQuotedAsStringLiteral(string $fieldname, string $expected): void
    {
        $sql = $this->joinSql($fieldname);
        $db = \Pimcore\Db::get();
        $alias = $db->quoteIdentifier(self::COLLECTION . '~' . $fieldname);

        $this->assertStringContainsString($alias . '.fieldname = ' . $expected, $sql);
    }

    public function testPlainFieldnameStillJoinsOnFieldname(): void
    {
        $sql = $this->joinSql('items');

        $this->assertMatchesRegularExpression('/`' . self::COLLECTION . '~items`\.fieldname = [\'"]items[\'"]/', $sql);
        $this->assertStringContainsString('`' . self::COLLECTION . '~items`.o_id = ', $sql);
    }

    public function testJoinWithoutFieldnameHasNoFieldnameCondition(): void
    {
        $sql = $this->joinSql(null);

        $this->assertStringNotContainsString('.fieldname', $sql);
        $this->assertStringContainsString('`' . self::COLLECTION . '`.o_id = ', $sql);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function invalidTypeProvider(): array
    {
        return [
            'backtick breakout' => ['x` JOIN users'],
            'trailing newline' => [self::COLLECTION . "\n"],
            'stored key differs in case' => [self::CASE_FIXTURE],
            'definition file named against the pattern' => [self::DASH_FIXTURE],
            'definition file starting with a digit' => [self::DIGIT_FIXTURE],
            'path traversal to an existing definition' => ['../fieldcollections/' . self::COLLECTION],
            'unknown key' => ['PdSecUnknownCollection'],
            'zero' => ['0'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('invalidTypeProvider')]
    public function testAddFieldCollectionRejectsAnInvalidType(string $type): void
    {
        $listing = new \Pimcore\Model\DataObject\PdSecJoinHost\Listing();

        try {
            $listing->addFieldCollection($type);
            $this->fail('An invalid field collection type was accepted.');
        } catch (\InvalidArgumentException) {
            $this->assertSame([], $listing->getFieldCollections());
        }
    }

    public function testSetFieldCollectionsRejectsAnInvalidType(): void
    {
        $listing = new \Pimcore\Model\DataObject\PdSecJoinHost\Listing();

        $this->expectException(\InvalidArgumentException::class);

        $listing->setFieldCollections([['type' => self::COLLECTION . "\n", 'fieldname' => null]]);
    }

    public function testSetFieldCollectionsAcceptsAValidType(): void
    {
        $listing = new \Pimcore\Model\DataObject\PdSecJoinHost\Listing();
        $listing->setFieldCollections([['type' => self::COLLECTION, 'fieldname' => 'items']]);

        $this->assertSame([['type' => self::COLLECTION, 'fieldname' => 'items']], $listing->getFieldCollections());
    }

    public function testJoinQuotesTheCollectionTable(): void
    {
        $classId = \Pimcore\Model\DataObject\ClassDefinition::getByName(self::CLASS_NAME)?->getId();

        $sql = $this->joinSql('items');

        $this->assertStringContainsString('`object_collection_' . self::COLLECTION . '_' . $classId . '`', $sql);
    }

    public function testLocalizedBrickTableIsQuoted(): void
    {
        $classId = \Pimcore\Model\DataObject\ClassDefinition::getByName(self::CLASS_NAME)?->getId();
        $listing = new \Pimcore\Model\DataObject\PdSecJoinHost\Listing();
        $listing->setLocale('en');
        $listing->addObjectbrick(self::LOCALIZED_BRICK);

        $sql = $this->builtSql($listing);

        $this->assertStringContainsString('`object_brick_localized_query_' . self::LOCALIZED_BRICK . '_' . $classId . '_en`', $sql);
    }

    public function testValidBrickKeyIsJoinedWithQuotedTable(): void
    {
        $classId = \Pimcore\Model\DataObject\ClassDefinition::getByName(self::CLASS_NAME)?->getId();
        $listing = new \Pimcore\Model\DataObject\PdSecJoinHost\Listing();
        $listing->addObjectbrick(self::BRICK);

        $sql = $this->builtSql($listing);

        $this->assertStringContainsString('`object_brick_query_' . self::BRICK . '_' . $classId . '`', $sql);
        $this->assertStringContainsString('`' . self::BRICK . '`.o_id = ', $sql);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function invalidBrickRequestProvider(): array
    {
        return [
            'path to an included canary' => ['../' . self::CANARY],
            'trailing newline' => [self::BRICK . "\n"],
            'zero' => ['0'],
            'stored key differs in case' => [self::CASE_FIXTURE],
            'definition file named against the pattern' => [self::DASH_FIXTURE],
            'definition file starting with a digit' => [self::DIGIT_FIXTURE],
            'unknown key' => ['PdSecUnknownBrick'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('invalidBrickRequestProvider')]
    public function testAddObjectbrickRejectsAnInvalidKeyWithoutIncludingAFile(string $key): void
    {
        $listing = new \Pimcore\Model\DataObject\PdSecJoinHost\Listing();

        try {
            $listing->addObjectbrick($key);
            $this->fail('An invalid object brick key was accepted.');
        } catch (\InvalidArgumentException) {
            $this->assertSame([], $listing->getObjectbricks());
            $this->assertSame(0, \Portadesign\PimcoreSecurityPatches\Tests\Support\IncludeCanary::$count);
        }
    }

    public function testSetObjectbricksRejectsAnArrayEntry(): void
    {
        $listing = new \Pimcore\Model\DataObject\PdSecJoinHost\Listing();

        $this->expectException(\InvalidArgumentException::class);

        $listing->setObjectbricks([['../' . self::CANARY]]);
    }

    public function testSetObjectbricksKeepsALegitimateKey(): void
    {
        $listing = new \Pimcore\Model\DataObject\PdSecJoinHost\Listing();
        $listing->setObjectbricks([self::BRICK]);

        $this->assertSame([self::BRICK], $listing->getObjectbricks());
    }

    /**
     * @return array<string, array{mixed}>
     */
    public static function typeThatIsNotAStringProvider(): array
    {
        return [
            'integer zero' => [0],
            'array' => [['x']],
            'true' => [true],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('typeThatIsNotAStringProvider')]
    public function testAddObjectbrickRejectsAKeyThatIsNotAString(mixed $key): void
    {
        $listing = new \Pimcore\Model\DataObject\PdSecJoinHost\Listing();

        $this->expectException(\InvalidArgumentException::class);

        $listing->addObjectbrick($key);
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('typeThatIsNotAStringProvider')]
    public function testAddFieldCollectionRejectsATypeThatIsNotAString(mixed $type): void
    {
        $listing = new \Pimcore\Model\DataObject\PdSecJoinHost\Listing();

        $this->expectException(\InvalidArgumentException::class);

        $listing->addFieldCollection($type);
    }

    /**
     * @return array<string, array{mixed}>
     */
    public static function emptyTypeProvider(): array
    {
        return [
            'null' => [null],
            'empty string' => [''],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('emptyTypeProvider')]
    public function testAddObjectbrickKeepsTheNoKeyGivenException(mixed $key): void
    {
        $this->expectException(\Exception::class);
        $this->expectExceptionMessage('No objectbrick given');

        (new \Pimcore\Model\DataObject\PdSecJoinHost\Listing())->addObjectbrick($key);
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('emptyTypeProvider')]
    public function testAddFieldCollectionKeepsTheNoTypeGivenException(mixed $type): void
    {
        $this->expectException(\Exception::class);
        $this->expectExceptionMessage('No fieldcollectiontype given');

        (new \Pimcore\Model\DataObject\PdSecJoinHost\Listing())->addFieldCollection($type);
    }

    public function testHandWrittenDefinitionsWithAnUnderscoreAreAccepted(): void
    {
        $listing = new \Pimcore\Model\DataObject\PdSecJoinHost\Listing();
        $listing->addObjectbrick(self::UNDERSCORE_FIXTURE);
        $listing->addFieldCollection(self::UNDERSCORE_FIXTURE);

        $this->assertSame([self::UNDERSCORE_FIXTURE], $listing->getObjectbricks());
        $this->assertSame([['type' => self::UNDERSCORE_FIXTURE, 'fieldname' => null]], $listing->getFieldCollections());
    }

    public function testSetObjectbricksRejectsAKeyThatLooselyEqualsAListedBrick(): void
    {
        $listing = new \Pimcore\Model\DataObject\PdSecJoinHost\Listing();
        $listing->addObjectbrick(self::BRICK);

        try {
            $listing->setObjectbricks([self::BRICK, true]);
            $this->fail('A boolean entry was accepted.');
        } catch (\InvalidArgumentException) {
            $this->assertSame([self::BRICK], $listing->getObjectbricks());
        }
    }

    /**
     * @return array<string, array{string}>
     */
    public static function daoOnlyBrickProvider(): array
    {
        return [
            'path to an existing definition' => ['../objectbricks/' . self::BRICK],
            'stored key differs in case' => [self::CASE_FIXTURE],
            'definition file named against the pattern' => [self::DASH_FIXTURE],
            'definition file starting with a digit' => [self::DIGIT_FIXTURE],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('daoOnlyBrickProvider')]
    public function testListingDaoSkipsABrickKeyThatTheListingDidNotValidate(string $key): void
    {
        $listing = new \Pimcore\Model\DataObject\PdSecJoinHost\Listing();
        (new \ReflectionProperty(\Pimcore\Model\DataObject\Listing\Concrete::class, 'objectBrickConfigs'))->setValue($listing, [$key]);

        $this->assertStringNotContainsString('object_brick_query_', $this->builtSql($listing));
    }

    public function testGridRequestWithABrickPathDoesNotIncludeAFile(): void
    {
        foreach (['../' . self::CANARY . '~f', '../fieldcollections/' . self::COLLECTION . '~f'] as $field) {
            try {
                $this->gridListing([$field]);
                $this->fail('The grid accepted the brick field ' . $field);
            } catch (\InvalidArgumentException) {
                $this->assertSame(0, \Portadesign\PimcoreSecurityPatches\Tests\Support\IncludeCanary::$count);
            }
        }
    }

    public function testGridRequestWithALegitimateBrickJoinsIt(): void
    {
        $sql = $this->gridListing([self::BRICK . '~f'])->getDao()->getQueryBuilder()->getSQL();

        $this->assertStringContainsString('object_brick_query_' . self::BRICK . '_', $sql);
    }

    /**
     * @param list<string> $fields
     */
    private function gridListing(array $fields): \Pimcore\Model\DataObject\Listing\Concrete
    {
        $class = \Pimcore\Model\DataObject\ClassDefinition::getByName(self::CLASS_NAME);
        \assert($class instanceof \Pimcore\Model\DataObject\ClassDefinition);
        $admin = new \Pimcore\Model\User();
        $admin->setAdmin(true);

        return (new \Pimcore\Bundle\AdminBundle\Helper\GridHelperService())
            ->prepareListingForGrid(['folderId' => 1, 'classId' => $class->getId(), 'fields' => $fields], 'en', $admin);
    }

    private static function canaryFile(): string
    {
        return PIMCORE_CLASS_DEFINITION_DIRECTORY . '/' . self::CANARY . '.php';
    }

    /**
     * @param class-string<\Pimcore\Model\DataObject\Objectbrick\Definition|\Pimcore\Model\DataObject\Fieldcollection\Definition> $definitionClass
     */
    private static function writeDefinitionFile(string $directory, string $definitionClass, string $fileKey, string $storedKey): void
    {
        $definition = new $definitionClass();
        $definition->setKey($storedKey);

        file_put_contents(
            PIMCORE_CLASS_DEFINITION_DIRECTORY . '/' . $directory . '/' . $fileKey . '.php',
            "<?php\n\nreturn " . var_export($definition, true) . ";\n",
        );
    }

    private function builtSql(\Pimcore\Model\DataObject\Listing\Concrete $listing): string
    {
        $dao = $listing->getDao();
        \assert($dao instanceof \Pimcore\Model\DataObject\Listing\Concrete\Dao);

        $queryBuilder = \Pimcore\Db::get()->createQueryBuilder();
        $queryBuilder->select('1')->from($dao->getTableName());
        (new \ReflectionMethod($dao, 'applyJoins'))->invoke($dao, $queryBuilder);

        return $queryBuilder->getSQL();
    }

    private function joinSql(?string $fieldname): string
    {
        $listing = new \Pimcore\Model\DataObject\PdSecJoinHost\Listing();
        $listing->addFieldCollection(self::COLLECTION, $fieldname);
        $dao = $listing->getDao();
        \assert($dao instanceof \Pimcore\Model\DataObject\Listing\Concrete\Dao);

        $queryBuilder = \Pimcore\Db::get()->createQueryBuilder();
        $queryBuilder->select('1')->from($dao->getTableName());
        (new \ReflectionMethod($dao, 'applyJoins'))->invoke($dao, $queryBuilder);

        return $queryBuilder->getSQL();
    }

    private static function removeFixtures(): void
    {
        @unlink(self::canaryFile());

        foreach (['objectbricks', 'fieldcollections'] as $directory) {
            foreach ([self::CASE_FIXTURE, self::DASH_FIXTURE, self::DIGIT_FIXTURE, self::UNDERSCORE_FIXTURE] as $key) {
                \Pimcore\Cache\RuntimeCache::set($directory === 'objectbricks' ? 'objectbrick_' . $key : 'fieldcollection_' . $key, null);
                @unlink(PIMCORE_CLASS_DEFINITION_DIRECTORY . '/' . $directory . '/' . $key . '.php');
            }
        }

        $classId = \Pimcore\Db::get()->fetchOne('SELECT `id` FROM `classes` WHERE `name` = ?', [self::CLASS_NAME]);

        if (false !== $classId) {
            $class = \Pimcore\Model\DataObject\ClassDefinition::getById((string) $classId, true);

            if ($class instanceof \Pimcore\Model\DataObject\ClassDefinition) {
                $class->delete();
            }

            \Pimcore\Cache\RuntimeCache::set('class_' . $classId, null);

            $name = self::CLASS_NAME;
            \PHPUnit\Framework\Assert::assertFileDoesNotExist(PIMCORE_CLASS_DEFINITION_DIRECTORY . '/definition_' . $name . '.php');
            \PHPUnit\Framework\Assert::assertFileDoesNotExist(PIMCORE_CLASS_DIRECTORY . '/DataObject/' . $name . '.php');
            \PHPUnit\Framework\Assert::assertDirectoryDoesNotExist(PIMCORE_CLASS_DIRECTORY . '/DataObject/' . $name);
            \PHPUnit\Framework\Assert::assertFalse(\Pimcore\Db::get()->fetchOne('SELECT `id` FROM `classes` WHERE `name` = ?', [$name]));
        } else {
            @unlink(PIMCORE_CLASS_DEFINITION_DIRECTORY . '/definition_' . self::CLASS_NAME . '.php');
        }


        $brick = \Pimcore\Model\DataObject\Objectbrick\Definition::getByKey(self::BRICK);

        if ($brick instanceof \Pimcore\Model\DataObject\Objectbrick\Definition) {
            $brick->delete();
        }

        $localizedBrick = \Pimcore\Model\DataObject\Objectbrick\Definition::getByKey(self::LOCALIZED_BRICK);

        if ($localizedBrick instanceof \Pimcore\Model\DataObject\Objectbrick\Definition) {
            $localizedBrick->delete();
        }

        $definition = \Pimcore\Model\DataObject\Fieldcollection\Definition::getByKey(self::COLLECTION);

        if ($definition instanceof \Pimcore\Model\DataObject\Fieldcollection\Definition) {
            $definition->delete();
        }
    }
}
