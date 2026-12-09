<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests\Support;

trait TempFileWatch
{
    /**
     * @return list<string>
     */
    protected function exportFilesUnderTemp(): array
    {
        $files = [];
        $root = PIMCORE_SYSTEM_TEMP_DIRECTORY;
        $filter = new \RecursiveCallbackFilterIterator(
            new \RecursiveDirectoryIterator($root, \FilesystemIterator::SKIP_DOTS),
            static fn (\SplFileInfo $entry): bool => !($entry->isDir() && str_starts_with($entry->getFilename(), 'sp-')),
        );
        foreach (new \RecursiveIteratorIterator($filter) as $entry) {
            if ($entry->isFile() && 1 === preg_match('/\.(xliff|html)$/', $entry->getFilename())) {
                $files[] = $entry->getPathname();
            }
        }

        foreach (['xliff', 'html'] as $extension) {
            foreach (glob(dirname($root) . '/*.' . $extension) ?: [] as $outside) {
                $files[] = $outside;
            }
        }

        return $files;
    }

    /**
     * @param list<string> $before
     *
     * @return list<string>
     */
    protected function removeNewExportFiles(array $before): array
    {
        $created = array_values(array_diff($this->exportFilesUnderTemp(), $before));
        array_map('unlink', $created);

        return $created;
    }
}
