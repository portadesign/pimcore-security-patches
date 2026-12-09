<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests;

#[\PHPUnit\Framework\Attributes\Group('CVE-2026-11407')]
final class ObjectTypesSelectionTest extends \PHPUnit\Framework\TestCase
{
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\LocalizedObjectFixture;

    private const FOLDER_KEY = 'pd-sec-objecttypes';

    protected function setUp(): void
    {
        self::createLocalizedClass();
        $this->deleteObjectFolderByKey(self::FOLDER_KEY);
        $folder = $this->createObjectFolder(self::FOLDER_KEY);
        $object = $this->createPart('obj-a', $folder->getId(), \Pimcore\Model\DataObject::OBJECT_TYPE_OBJECT);
        $this->createPart('obj-b', $folder->getId(), \Pimcore\Model\DataObject::OBJECT_TYPE_OBJECT);
        $this->createPart('var-1', $object->getId(), \Pimcore\Model\DataObject::OBJECT_TYPE_VARIANT);
        $this->createPart('var-2', $object->getId(), \Pimcore\Model\DataObject::OBJECT_TYPE_VARIANT);
    }

    protected function tearDown(): void
    {
        $this->deleteObjectFolderByKey(self::FOLDER_KEY);
    }

    public function testObjectAndVariantTypesSelectOnlyTheirOwnRows(): void
    {
        $folder = $this->part('');
        $object = $this->part('obj-a');
        $variant = $this->part('obj-a/var-1');
        $listing = new \Pimcore\Model\DataObject\Listing();
        $listing->setCondition('parentId = ?', [$object->getId()]);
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
                'objects below folder' => $this->keysOf($folder->getChildren(['object'])),
                'folder has objects' => $folder->hasChildren(['object']),
                'object has object sibling' => $object->hasSiblings(['object']),
                'object amount below folder' => $folder->getDao()->getChildAmount(['object']),
                'variants of object' => $this->keysOf($object->getChildren(['variant'])),
                'objects below object' => $this->keysOf($object->getChildren(['object'])),
                'objects and variants below object' => $this->keysOf($object->getChildren(['object', 'variant'])),
                'has variants' => $object->hasChildren(['variant']),
                'has objects below object' => $object->hasChildren(['object']),
                'variant has variant sibling' => $variant->hasSiblings(['variant']),
                'variant has object sibling' => $variant->hasSiblings(['object']),
                'variant amount' => $object->getDao()->getChildAmount(['variant']),
                'object amount' => $object->getDao()->getChildAmount(['object']),
                'listing of variants' => $this->keysOf($listing->load()),
            ],
        );
    }

    /**
     * @param iterable<\Pimcore\Model\DataObject> $objects
     *
     * @return list<string>
     */
    private function keysOf(iterable $objects): array
    {
        $keys = [];
        foreach ($objects as $object) {
            $keys[] = $object->getKey();
        }
        sort($keys);

        return $keys;
    }

    private function part(string $relativePath): \Pimcore\Model\DataObject
    {
        $part = \Pimcore\Model\DataObject::getByPath('/' . self::FOLDER_KEY . ('' === $relativePath ? '' : '/' . $relativePath), ['force' => true]);
        $this->assertInstanceOf(\Pimcore\Model\DataObject::class, $part, 'fixture ' . $relativePath);

        return $part;
    }

    private function createPart(string $key, int $parentId, string $type): \Pimcore\Model\DataObject\Concrete
    {
        $class = '\\Pimcore\\Model\\DataObject\\' . self::OBJECT_CLASS;
        $part = new $class();
        $part->setKey($key);
        $part->setParentId($parentId);
        $part->setType($type);
        $part->setPublished(true);
        $part->setUserOwner(1);
        $part->setUserModification(1);
        $part->save();

        return $part;
    }
}
