<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests;

#[\PHPUnit\Framework\Attributes\Group('CVE-2026-11407')]
#[\PHPUnit\Framework\Attributes\Group('CVE-2026-115894')]
final class TwigSandboxFieldGetterTest extends \PHPUnit\Framework\TestCase
{
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\HostResidueGuard;
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\LocalizedObjectFixture;

    private const HEADING = 'pd-sec-heading';

    private \Pimcore\Templating\TwigDefaultDelegatingEngine $engine;

    private \Pimcore\Model\DataObject\Folder $folder;

    private \Pimcore\Model\DataObject\Concrete $object;

    private \Pimcore\Model\DataObject\Concrete $other;

    private \Pimcore\Model\DataObject\Concrete $child;

    public static function setUpBeforeClass(): void
    {
        self::createLocalizedClass();
    }

    protected function setUp(): void
    {
        $engine = \Pimcore::getContainer()->get('pimcore.templating.engine.delegating');
        \assert($engine instanceof \Pimcore\Templating\TwigDefaultDelegatingEngine);
        $this->engine = $engine;
        $this->folder = $this->createObjectFolder('pd-sec-getter-' . bin2hex(random_bytes(4)));
        $this->object = $this->createObject('object', $this->folder);
        $this->other = $this->createObject('other-' . bin2hex(random_bytes(4)), $this->folder);
        $this->child = $this->createObject('child', $this->object);
    }

    protected function tearDown(): void
    {
        $this->engine->disableSandboxExtensionFromTwigEnvironment();
        $this->folder->delete();
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function loaderProvider(): array
    {
        return [
            'static loader by id' => ['ById', 'id'],
            'static loader by path' => ['ByPath', 'path'],
            'static loader behind the o_ prefix' => ['o_ById', 'id'],
            'method of the dao' => ['RelationIds', 'field'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('loaderProvider')]
    public function testFieldGetterOfAnObjectReachesNoLoaderFromTheSandbox(string $name, string $argument): void
    {
        $value = match ($argument) {
            'id' => (string) $this->other->getId(),
            'path' => $this->other->getRealFullPath(),
            default => 'relation',
        };

        $this->assertRefused('{{ object.get("' . $name . '", "' . $value . '") is null ? "null" : "value" }}');
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function parentLoaderProvider(): array
    {
        return [
            'static loader by id' => ['ById', 'id'],
            'static loader by path' => ['ByPath', 'path'],
            'protected static getter of the model factory' => ['ModelFactory', 'none'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('parentLoaderProvider')]
    public function testInheritedValueOfAnObjectReachesNoLoaderFromTheSandbox(string $name, string $argument): void
    {
        $value = match ($argument) {
            'id' => (string) $this->other->getId(),
            'path' => $this->other->getRealFullPath(),
            default => '',
        };

        $this->assertRefused('{{ child.getValueFromParent("' . $name . '", "' . $value . '") is null ? "null" : "value" }}');
    }

    /**
     * @return array<string, array{string}>
     */
    public static function hiddenMethodProvider(): array
    {
        return [
            'static method' => ['PdSecStatic'],
            'protected method' => ['PdSecHidden'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('hiddenMethodProvider')]
    public function testInheritedValueOfABrickCallsOnlyPublicInstanceMethods(string $name): void
    {
        $brick = $this->inheritingBrick();

        $this->expectException(\BadMethodCallException::class);

        $brick->getValueFromParent($name);
    }

    public function testControlInheritedValueOfABrickCallsItsGetters(): void
    {
        $this->assertSame('field', $this->inheritingBrick()->getValueFromParent('PdSecField'));
    }

    public function testModelFactoryIsBlockedInTheSandbox(): void
    {
        $this->expectException(\Twig\Sandbox\SecurityError::class);

        $this->render('{{ factory.build("Pimcore\\\\Model\\\\Asset") is null ? "null" : "value" }}');
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function containerMethodProvider(): array
    {
        $rows = [];

        foreach (['field collection item', 'object brick item', 'object brick container'] as $kind) {
            $rows[$kind . ', static method'] = [$kind, 'PdSecStatic'];
            $rows[$kind . ', protected method'] = [$kind, 'PdSecHidden'];
        }

        return $rows;
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('containerMethodProvider')]
    public function testFieldGetterOfAContainerCallsOnlyPublicInstanceMethods(string $kind, string $name): void
    {
        $container = $this->container($kind);

        $this->expectException(\BadMethodCallException::class);

        $container->get($name);
    }

    public function testControlFieldGetterReadsFieldsInTheSandbox(): void
    {
        $this->assertSame(
            'object|object|' . self::HEADING . '|object',
            $this->render('{{ object.get("key") }}|{{ object.get("o_key") }}|{{ object.get("heading", "en") }}|{{ child.getValueFromParent("Key") }}'),
        );
    }

    /**
     * @return array<string, array{string}>
     */
    public static function containerProvider(): array
    {
        return [
            'field collection item' => ['field collection item'],
            'object brick item' => ['object brick item'],
            'object brick container' => ['object brick container'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('containerProvider')]
    public function testControlFieldGetterOfAContainerCallsItsGetters(string $kind): void
    {
        $this->assertSame('field', $this->container($kind)->get('PdSecField'));
    }

    private function render(string $template): string
    {
        return $this->engine->getTwigEnvironment(true)->createTemplate($template)->render([
            'object' => $this->object,
            'child' => $this->child,
            'factory' => \Pimcore::getContainer()->get('pimcore.model.factory'),
        ]);
    }

    private function assertRefused(string $template): void
    {
        try {
            $rendered = $this->render($template);
        } catch (\Twig\Error\RuntimeError $error) {
            $this->assertInstanceOf(\BadMethodCallException::class, $error->getPrevious());

            return;
        }

        $this->fail('The sandbox rendered "' . $rendered . '" for ' . $template);
    }

    private function inheritingBrick(): \Pimcore\Model\DataObject\Objectbrick\Data\AbstractData
    {
        $parentBrick = new class($this->object) extends \Pimcore\Model\DataObject\Objectbrick\Data\AbstractData {
            use \Portadesign\PimcoreSecurityPatches\Tests\Support\FieldGetterProbe;
        };
        $parent = new class() extends \Pimcore\Model\DataObject\Concrete {
            public ?object $pdSecBrick = null;

            public function getPdSecBricks(): object
            {
                return new class($this->pdSecBrick) {
                    public function __construct(private ?object $brick)
                    {
                    }

                    public function getPdSecBrick(): ?object
                    {
                        return $this->brick;
                    }
                };
            }
        };
        $parent->pdSecBrick = $parentBrick;
        $owner = new class() extends \Pimcore\Model\DataObject\Concrete {
            public ?\Pimcore\Model\DataObject\Concrete $pdSecParent = null;

            public function getClass(): \Pimcore\Model\DataObject\ClassDefinition
            {
                $class = new \Pimcore\Model\DataObject\ClassDefinition();
                $class->setAllowInherit(true);

                return $class;
            }

            public function getNextParentForInheritance(): ?\Pimcore\Model\DataObject\Concrete
            {
                return $this->pdSecParent;
            }
        };
        $owner->pdSecParent = $parent;
        $brick = new class($owner) extends \Pimcore\Model\DataObject\Objectbrick\Data\AbstractData {
            public function getType(): string
            {
                return 'pdSecBrick';
            }
        };
        $brick->setFieldname('pdSecBricks');

        return $brick;
    }

    private function container(string $kind): \Pimcore\Model\DataObject\Fieldcollection\Data\AbstractData|\Pimcore\Model\DataObject\Objectbrick\Data\AbstractData|\Pimcore\Model\DataObject\Objectbrick
    {
        return match ($kind) {
            'field collection item' => new class() extends \Pimcore\Model\DataObject\Fieldcollection\Data\AbstractData {
                use \Portadesign\PimcoreSecurityPatches\Tests\Support\FieldGetterProbe;
            },
            'object brick item' => new class($this->object) extends \Pimcore\Model\DataObject\Objectbrick\Data\AbstractData {
                use \Portadesign\PimcoreSecurityPatches\Tests\Support\FieldGetterProbe;
            },
            'object brick container' => new class($this->object, '') extends \Pimcore\Model\DataObject\Objectbrick {
                use \Portadesign\PimcoreSecurityPatches\Tests\Support\FieldGetterProbe;
            },
        };
    }

    private function createObject(string $key, \Pimcore\Model\DataObject\AbstractObject $parent): \Pimcore\Model\DataObject\Concrete
    {
        $class = '\\Pimcore\\Model\\DataObject\\' . self::localizedClassName();
        $object = new $class();
        $object->setParent($parent);
        $object->setKey($key);
        $object->setHeading(self::HEADING, 'en');
        $object->save();

        return $object;
    }
}
