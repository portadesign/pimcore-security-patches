<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests\Support;

trait LocalizedObjectFixture
{
    protected static function localizedClassName(): string
    {
        return 'PdSecLocalizedHost';
    }

    protected static function localizedOwnerMarker(): string
    {
        return 'pimcore-security-patches test fixture, safe to delete';
    }

    protected static function createLocalizedClass(): void
    {
        if (defined('PD_SEC_LOCALIZED_CLASS_SHUTDOWN')) {
            return;
        }

        define('PD_SEC_LOCALIZED_CLASS_SHUTDOWN', true);
        self::removeLocalizedClass();

        $input = new \Pimcore\Model\DataObject\ClassDefinition\Data\Input();
        $input->setName('heading');
        $localized = new \Pimcore\Model\DataObject\ClassDefinition\Data\Localizedfields();
        $localized->setName('localizedfields');
        $localized->setChildren([$input]);

        $class = new \Pimcore\Model\DataObject\ClassDefinition();
        $class->setName(self::localizedClassName());
        $class->setDescription(self::localizedOwnerMarker());
        $class->setUserOwner(0);
        $class->setLayoutDefinitions((new \Pimcore\Model\DataObject\ClassDefinition\Layout\Panel())->setName('root')->setChildren([$localized]));
        $class->save();

        \Pimcore\Cache\RuntimeCache::set('class_' . $class->getId(), null);
        $loaded = \Pimcore\Model\DataObject\ClassDefinition::getById((string) $class->getId(), true);
        $localizedDefinition = $loaded?->getFieldDefinition('localizedfields');

        if (!$localizedDefinition instanceof \Pimcore\Model\DataObject\ClassDefinition\Data\Localizedfields || null === $localizedDefinition->getFieldDefinition('heading')) {
            self::removeLocalizedClass();

            throw new \RuntimeException(sprintf('Class id %s of %s does not resolve to its own definition with a localized "heading" field', $class->getId(), self::localizedClassName()));
        }

        register_shutdown_function(static function (): void {
            try {
                self::removeLocalizedClass();
            } catch (\Throwable $e) {
                fwrite(STDERR, 'Removing ' . self::localizedClassName() . ' failed: ' . $e->getMessage() . "\n");
            }
        });
    }

    protected static function removeLocalizedClass(): void
    {
        $class = \Pimcore\Model\DataObject\ClassDefinition::getByName(self::localizedClassName());

        if ($class instanceof \Pimcore\Model\DataObject\ClassDefinition && self::localizedOwnerMarker() !== $class->getDescription()) {
            throw new \RuntimeException(sprintf('The host has a class named %s that this test suite did not create (description marker missing); not deleting it. Remove or rename it and rerun.', self::localizedClassName()));
        }

        try {
            if ($class instanceof \Pimcore\Model\DataObject\ClassDefinition) {
                $class->delete();
            }
        } finally {
            \Pimcore\Cache\RuntimeCache::set('class_' . ($class?->getId() ?? ''), null);
            $name = self::localizedClassName();
            @unlink(PIMCORE_CLASS_DEFINITION_DIRECTORY . '/definition_' . $name . '.php');
            @unlink(PIMCORE_CLASS_DIRECTORY . '/DataObject/' . $name . '.php');
            (new \Symfony\Component\Filesystem\Filesystem())->remove(PIMCORE_CLASS_DIRECTORY . '/DataObject/' . $name);
        }
    }

    protected function createObjectFolder(string $key): \Pimcore\Model\DataObject\Folder
    {
        $folder = new \Pimcore\Model\DataObject\Folder();
        $folder->setParentId(1);
        $folder->setKey($key);
        $folder->save();

        return $folder;
    }

    protected function createLocalizedObject(\Pimcore\Model\DataObject\Folder $folder, string $key, string $english, string $german, bool $published = true): \Pimcore\Model\DataObject\Concrete
    {
        $class = '\\Pimcore\\Model\\DataObject\\' . self::localizedClassName();
        $object = new $class();
        $object->setParentId($folder->getId());
        $object->setKey($key);
        $object->setPublished($published);
        $object->setHeading($english, 'en');
        $object->setHeading($german, 'de');
        $object->save();

        return $object;
    }

    protected function deleteObjectFolderByKey(string $key): void
    {
        $folder = \Pimcore\Model\DataObject::getByPath('/' . $key);

        if ($folder instanceof \Pimcore\Model\DataObject) {
            $folder->delete();
        }
    }

    protected function objectWorkspace(\Pimcore\Model\DataObject $element, string $rights = 'view,list', ?string $lView = null, ?string $lEdit = null): \Pimcore\Model\User\Workspace\DataObject
    {
        $workspace = new \Pimcore\Model\User\Workspace\DataObject();
        $workspace->setCid($element->getId());
        $workspace->setCpath($element->getRealFullPath());
        foreach (explode(',', $rights) as $right) {
            $workspace->{'set' . ucfirst($right)}(true);
        }
        $workspace->setLView($lView);
        $workspace->setLEdit($lEdit);

        return $workspace;
    }
}
