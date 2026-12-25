<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests;

#[\PHPUnit\Framework\Attributes\Group('CVE-2026-11407')]
#[\PHPUnit\Framework\Attributes\Group('CVE-2026-115894')]
final class TwigSandboxSqlDescriptorTest extends \PHPUnit\Framework\TestCase
{
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\DetachedMessageBus;
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\LocalizedObjectFixture;

    private const MARKER = 1000000;

    private const SLUG = '/pd-sec-descriptor-slug';

    private \Pimcore\Templating\TwigDefaultDelegatingEngine $engine;

    private \Pimcore\Model\DataObject\Folder $folder;

    private \Pimcore\Model\DataObject\Concrete $object;

    public static function setUpBeforeClass(): void
    {
        self::createLocalizedClass();
    }

    protected function setUp(): void
    {
        $engine = \Pimcore::getContainer()->get('pimcore.templating.engine.delegating');
        \assert($engine instanceof \Pimcore\Templating\TwigDefaultDelegatingEngine);
        $this->engine = $engine;
        $this->detachCoreMessageBus();
        $this->folder = $this->createObjectFolder('pd-sec-descriptor-' . bin2hex(random_bytes(4)));
        $class = '\\Pimcore\\Model\\DataObject\\' . self::OBJECT_CLASS;
        $this->object = new $class();
        $this->object->setParent($this->folder);
        $this->object->setKey('object');
        $this->object->save();
        \Pimcore\Db::get()->insert('object_url_slugs', [
            'objectId' => $this->object->getId(),
            'classId' => $this->object->getClassId(),
            'fieldname' => 'slug',
            'ownertype' => 'object',
            'ownername' => '',
            'position' => '0',
            'slug' => self::SLUG,
            'siteId' => 0,
        ]);
        \Pimcore\Db::get()->insert('object_relations_' . $this->object->getClassId(), [
            'src_id' => $this->object->getId(),
            'dest_id' => $this->folder->getId(),
            'type' => 'object',
            'fieldname' => 'relation',
            '`index`' => 1,
            'ownertype' => 'object',
            'ownername' => '',
            'position' => '0',
        ]);
    }

    protected function tearDown(): void
    {
        $this->engine->disableSandboxExtensionFromTwigEnvironment();
        \Pimcore\Db::get()->delete('object_url_slugs', ['objectId' => $this->object->getId()]);
        \Pimcore\Db::get()->delete('object_relations_' . $this->object->getClassId(), ['src_id' => $this->object->getId()]);
        $this->folder->delete();
        $this->reattachCoreMessageBus();
    }

    public function testSlugDescriptorKeyCannotCarrySql(): void
    {
        $columns = count(\Pimcore\Db::get()->fetchAllAssociative('SHOW COLUMNS FROM object_url_slugs'));
        $select = implode(',', array_fill(0, $columns, '(SELECT COUNT(*)+' . self::MARKER . ' FROM users)'));

        $this->assertNoUserCount("{{ object.retrieveSlugData({'1=0 UNION SELECT " . $select . " -- ': 1})[0].classId }}");
    }

    public function testSlugDescriptorKeyOfALikeConditionCannotCarrySql(): void
    {
        $columns = count(\Pimcore\Db::get()->fetchAllAssociative('SHOW COLUMNS FROM object_url_slugs'));
        $select = implode(',', array_fill(0, $columns, '(SELECT COUNT(*)+' . self::MARKER . ' FROM users)'));

        $this->assertNoUserCount("{{ object.retrieveSlugData({'1=0 UNION SELECT " . $select . " -- ': 'x%'})[0].classId }}");
    }

    public function testRemoteClassIdOfRelationDataCannotCarrySql(): void
    {
        $classId = $this->object->getClassId();
        $count = '(SELECT COUNT(*)+' . self::MARKER . ' AS n FROM users)';
        $payload = $classId . ' r WHERE 1=0 UNION SELECT s.n, s.n, s.n, s.n, s.n, s.n, s.n FROM ' . $count . ' s, objects o, assets a, documents d, object_relations_' . $classId;

        $this->assertNoUserCount('{{ object.getRelationData("relation", true, "' . $payload . '")[0].id }}');
    }

    public function testControlSlugDataIsFoundByExactAndLikeDescriptor(): void
    {
        $this->assertSame([self::SLUG], array_column($this->object->retrieveSlugData(['fieldname' => 'slug', 'ownertype' => 'object']), 'slug'));
        $this->assertSame([self::SLUG], array_column($this->object->retrieveSlugData(['slug' => '/pd-sec-descriptor%']), 'slug'));
        $this->assertSame([], $this->object->retrieveSlugData(['fieldname' => 'other']));
    }

    public function testControlRelationDataIsFoundWithAndWithoutTheClassId(): void
    {
        $folderId = $this->folder->getId();

        $this->assertEquals([$folderId], array_column($this->object->getRelationData('relation', true, null), 'id'));
        $this->assertEquals([$folderId], array_column($this->object->getRelationData('relation', true, $this->object->getClassId()), 'id'));
    }

    private function assertNoUserCount(string $template): void
    {
        $marker = (string) (self::MARKER + (int) \Pimcore\Db::get()->fetchOne('SELECT COUNT(*) FROM users'));

        try {
            $rendered = $this->engine->getTwigEnvironment(true)->createTemplate($template)->render(['object' => $this->object]);
        } catch (\Twig\Error\RuntimeError $error) {
            $rendered = '';
            $this->assertInstanceOf(\Doctrine\DBAL\Exception::class, $error->getPrevious());
        }

        $this->assertStringNotContainsString($marker, $rendered);
    }
}
