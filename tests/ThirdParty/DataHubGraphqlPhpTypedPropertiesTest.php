<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests\ThirdParty;

#[\PHPUnit\Framework\Attributes\Group('PD-2026-017')]
final class DataHubGraphqlPhpTypedPropertiesTest extends \PHPUnit\Framework\TestCase
{
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\DataHubGraphqlProbe;

    protected function setUp(): void
    {
        if (!class_exists(\Pimcore\Bundle\DataHubBundle\PimcoreDataHubBundle::class) || !class_exists(\GraphQL\Type\Definition\UnionType::class)) {
            self::markTestSkipped('pimcore/data-hub or webonyx/graphql-php is not installed.');
        }

        if ((new \ReflectionProperty(\GraphQL\Type\Definition\UnionType::class, 'types'))->isPrivate()) {
            self::markTestSkipped('webonyx/graphql-php below 15.52 keeps UnionType::$types private.');
        }
    }

    /**
     * @return array<string, array{class-string}>
     */
    public static function graphqlTypeProvider(): array
    {
        return [
            'DocumentType' => [\Pimcore\Bundle\DataHubBundle\GraphQL\DocumentType\DocumentType::class],
            'DocumentTreeType' => [\Pimcore\Bundle\DataHubBundle\GraphQL\DocumentType\DocumentTreeType::class],
            'FieldcollectionType' => [\Pimcore\Bundle\DataHubBundle\GraphQL\DataObjectType\FieldcollectionType::class],
            'PimcoreObjectType' => [\Pimcore\Bundle\DataHubBundle\GraphQL\DataObjectType\PimcoreObjectType::class],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('graphqlTypeProvider')]
    public function testTypeClassCompilesAgainstTypedGraphqlPhpProperties(string $class): void
    {
        self::assertSame(['loaded' => true], $this->probe(scenario: 'load:' . $class));
    }

    public function testObjectTypeBuildsItsFieldMapLazilyFromAnUninitializedProperty(): void
    {
        self::assertSame(['first' => ['id'], 'second' => ['id'], 'found' => 'id'], $this->probe(scenario: 'object-fields'));
    }
}
