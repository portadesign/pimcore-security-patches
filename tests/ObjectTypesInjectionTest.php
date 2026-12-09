<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests;

#[\PHPUnit\Framework\Attributes\Group('CVE-2026-11407')]
final class ObjectTypesInjectionTest extends \PHPUnit\Framework\TestCase
{
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\P3SandboxRendering;
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\HostResidueGuard;

    private const PARENT_KEY = 'pd-sec-p3-objecttypes';

    private const PAYLOAD = "object') OR 1=1 OR o_type IN ('x";

    protected function setUp(): void
    {
        $this->deleteFixture();
        $parent = $this->createFolder(self::PARENT_KEY, 1);
        foreach (['child-a', 'child-b', 'empty'] as $key) {
            $this->createFolder($key, $parent->getId());
        }
    }

    protected function tearDown(): void
    {
        $this->disableSandbox();
        $this->deleteFixture();
    }

    public function testHasChildrenIgnoresInjectedObjectTypes(): void
    {
        $this->assertFalse($this->folder('empty')->hasChildren([self::PAYLOAD]));
    }

    public function testHasSiblingsIgnoresInjectedObjectTypes(): void
    {
        $this->assertFalse($this->folder('child-a')->hasSiblings([self::PAYLOAD]));
    }

    public function testChildAmountIgnoresInjectedObjectTypes(): void
    {
        $this->assertSame(0, $this->folder('empty')->getDao()->getChildAmount([self::PAYLOAD]));
    }

    public function testListingObjectTypesIgnoreInjection(): void
    {
        $listing = new \Pimcore\Model\DataObject\Listing();
        $listing->setCondition('o_parentId = ?', [$this->folder(self::PARENT_KEY)->getId()]);
        $listing->setObjectTypes([self::PAYLOAD]);

        $this->assertSame([], $this->keysOf($listing->load()));
    }

    public function testControlValidObjectTypesStillFilter(): void
    {
        $parent = $this->folder(self::PARENT_KEY);

        $this->assertSame(
            [
                'folder' => ['child-a', 'child-b', 'empty'],
                'folder plus an injected type' => ['child-a', 'child-b', 'empty'],
                'object' => [],
                'has folder children' => true,
                'has object children' => false,
                'folder siblings of child-a' => ['child-b', 'empty'],
                'child amount folder' => 3,
                'child amount object' => 0,
            ],
            [
                'folder' => $this->keysOf($parent->getChildren(['folder'])),
                'folder plus an injected type' => $this->keysOf($this->folder(self::PARENT_KEY)->getChildren(['folder', self::PAYLOAD])),
                'object' => $this->keysOf($this->folder(self::PARENT_KEY)->getChildren(['object'])),
                'has folder children' => $this->folder(self::PARENT_KEY)->hasChildren(['folder']),
                'has object children' => $this->folder(self::PARENT_KEY)->hasChildren(['object']),
                'folder siblings of child-a' => $this->keysOf($this->folder('child-a')->getSiblings(['folder'])),
                'child amount folder' => $this->folder(self::PARENT_KEY)->getDao()->getChildAmount(['folder']),
                'child amount object' => $this->folder(self::PARENT_KEY)->getDao()->getChildAmount(['object']),
            ],
        );
    }

    public function testObjectAndVariantTypesSelectOnlyTheirOwnRows(): void
    {
        $folder = $this->folder(self::PARENT_KEY);
        $object = $this->createAccessoryPart('obj-a', $folder->getId(), \Pimcore\Model\DataObject::OBJECT_TYPE_OBJECT);
        $this->createAccessoryPart('obj-b', $folder->getId(), \Pimcore\Model\DataObject::OBJECT_TYPE_OBJECT);
        foreach (['var-1', 'var-2'] as $key) {
            $this->createAccessoryPart($key, $object->getId(), \Pimcore\Model\DataObject::OBJECT_TYPE_VARIANT);
        }
        $listing = new \Pimcore\Model\DataObject\Listing();
        $listing->setCondition('o_parentId = ?', [$object->getId()]);
        $listing->setObjectTypes(['variant']);

        $this->assertSame(
            [
                'objects below folder' => ['obj-a', 'obj-b'],
                'folder has objects' => true,
                'object has object sibling' => true,
                'object amount below folder' => 2,
                'variants of object' => ['var-1', 'var-2'],
                'objects below object' => [],
                'objects and variants below object' => ['var-1', 'var-2'],
                'has variants' => true,
                'has objects below object' => false,
                'variant has variant sibling' => true,
                'variant has object sibling' => false,
                'variant amount' => 2,
                'object amount' => 0,
                'listing of variants' => ['var-1', 'var-2'],
            ],
            [
                'objects below folder' => $this->keysOf($this->folder(self::PARENT_KEY)->getChildren(['object'])),
                'folder has objects' => $this->folder(self::PARENT_KEY)->hasChildren(['object']),
                'object has object sibling' => $this->part('obj-a')->hasSiblings(['object']),
                'object amount below folder' => $this->folder(self::PARENT_KEY)->getDao()->getChildAmount(['object']),
                'variants of object' => $this->keysOf($this->part('obj-a')->getChildren(['variant'])),
                'objects below object' => $this->keysOf($this->part('obj-a')->getChildren(['object'])),
                'objects and variants below object' => $this->keysOf($this->part('obj-a')->getChildren(['object', 'variant'])),
                'has variants' => $this->part('obj-a')->hasChildren(['variant']),
                'has objects below object' => $this->part('obj-a')->hasChildren(['object']),
                'variant has variant sibling' => $this->part('obj-a/var-1')->hasSiblings(['variant']),
                'variant has object sibling' => $this->part('obj-a/var-1')->hasSiblings(['object']),
                'variant amount' => $this->part('obj-a')->getDao()->getChildAmount(['variant']),
                'object amount' => $this->part('obj-a')->getDao()->getChildAmount(['object']),
                'listing of variants' => $this->keysOf($listing->load()),
            ],
        );
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function sandboxedCallProvider(): array
    {
        return [
            'children' => ["{% set found = folder.getChildren(types) %}{{ found ? 'rows' : 'none' }}", self::PARENT_KEY],
            'siblings' => ["{% set found = folder.getSiblings(types) %}{{ found ? 'rows' : 'none' }}", 'child-a'],
            'has children' => ["{{ folder.hasChildren(types) ? 'rows' : 'none' }}", self::PARENT_KEY],
            'has siblings' => ["{{ folder.hasSiblings(types) ? 'rows' : 'none' }}", 'child-a'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('sandboxedCallProvider')]
    public function testControlSandboxedTemplateStillSeesRowsForValidObjectTypes(string $template, string $validKey): void
    {
        $rendered = $this->renderSandboxed($template, ['folder' => $this->folder($validKey), 'types' => ['folder']]);

        $this->assertSame('rows', $rendered);
    }

    private function folder(string $key): \Pimcore\Model\DataObject\Folder
    {
        $path = self::PARENT_KEY === $key ? '/' . self::PARENT_KEY : '/' . self::PARENT_KEY . '/' . $key;
        $folder = \Pimcore\Model\DataObject\Folder::getByPath($path, ['force' => true]);
        $this->assertInstanceOf(\Pimcore\Model\DataObject\Folder::class, $folder, 'fixture folder ' . $path);

        return $folder;
    }

    private function part(string $relativePath): \Pimcore\Model\DataObject\AccessoryPart
    {
        $part = \Pimcore\Model\DataObject\AccessoryPart::getByPath('/' . self::PARENT_KEY . '/' . $relativePath, ['force' => true]);
        $this->assertInstanceOf(\Pimcore\Model\DataObject\AccessoryPart::class, $part, 'fixture part ' . $relativePath);

        return $part;
    }

    private function createAccessoryPart(string $key, int $parentId, string $type): \Pimcore\Model\DataObject\AccessoryPart
    {
        $part = new \Pimcore\Model\DataObject\AccessoryPart();
        $part->setKey($key);
        $part->setParentId($parentId);
        $part->setType($type);
        $part->setPublished(true);
        $part->setUserOwner(1);
        $part->setUserModification(1);
        $part->save();

        return $part;
    }

    private function createFolder(string $key, int $parentId): \Pimcore\Model\DataObject\Folder
    {
        $folder = new \Pimcore\Model\DataObject\Folder();
        $folder->setKey($key);
        $folder->setParentId($parentId);
        $folder->setUserOwner(1);
        $folder->setUserModification(1);
        $folder->save();

        return $folder;
    }

    /**
     * @param list<\Pimcore\Model\DataObject\AbstractObject> $objects
     *
     * @return list<string>
     */
    private function keysOf(array $objects): array
    {
        $keys = array_map(static fn (\Pimcore\Model\DataObject\AbstractObject $object): string => $object->getKey(), $objects);
        sort($keys);

        return $keys;
    }

    private function deleteFixture(): void
    {
        $ids = \Pimcore\Db::get()->fetchFirstColumn(
            'SELECT o_id FROM objects WHERE o_path LIKE ? OR (o_path = ? AND o_key = ?) ORDER BY LENGTH(o_path) DESC',
            ['/' . self::PARENT_KEY . '/%', '/', self::PARENT_KEY],
        );
        foreach ($ids as $id) {
            \Pimcore\Model\DataObject::getById((int) $id, ['force' => true])?->delete();
        }
    }
}
