<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests\Support;

trait AssetFolderFixture
{
    protected function createAssetFolder(int $parentId, string $filename): \Pimcore\Model\Asset\Folder
    {
        $folder = new \Pimcore\Model\Asset\Folder();
        $folder->setParentId($parentId);
        $folder->setFilename($filename);
        $folder->save(['versionNote' => __METHOD__ . ':' . __LINE__]);

        return $folder;
    }

    protected function deleteAssetByPath(string $path): void
    {
        $asset = \Pimcore\Model\Asset::getByPath($path);

        if ($asset instanceof \Pimcore\Model\Asset) {
            $asset->delete();
        }
    }

    protected static function purgeAssetTree(string $name): void
    {
        $listing = new \Pimcore\Model\Asset\Listing();
        $listing->setCondition(
            '`path` = :root OR `path` LIKE :tree OR (`path` = :top AND `filename` = :name)',
            ['root' => '/' . $name . '/', 'tree' => '/' . $name . '/%', 'top' => '/', 'name' => $name],
        );
        $assets = [];
        foreach ($listing->load() as $asset) {
            $assets[$asset->getId()] = strlen($asset->getRealFullPath());
        }
        arsort($assets);

        foreach (array_keys($assets) as $assetId) {
            \Pimcore\Model\Asset::getById($assetId, ['force' => true])?->delete();
        }
    }
}
