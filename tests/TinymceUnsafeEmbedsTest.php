<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests;

#[\PHPUnit\Framework\Attributes\Group('PKSA-8cp9-pysj-5xkk')]
final class TinymceUnsafeEmbedsTest extends \PHPUnit\Framework\TestCase
{
    public function testShippedTinymceIsAtLeastTheFirstVersionThatConvertsUnsafeEmbeds(): void
    {
        $versions = [];

        foreach (glob($this->bundlePath() . '/public/build/tinymce/*.js') ?: [] as $file) {
            if (1 === preg_match('/majorVersion:"(\d+)",minorVersion:"([\d.]+)"/', (string) file_get_contents($file), $matches)) {
                $versions[] = $matches[1] . '.' . $matches[2];
            }
        }

        $this->assertCount(1, $versions, 'exactly one TinyMCE build declares its version');
        $this->assertTrue(
            version_compare($versions[0], '6.8.1', '>='),
            'TinyMCE ' . $versions[0] . ' predates 6.8.1',
        );
    }

    public function testEditorConfigurationEnablesConvertUnsafeEmbeds(): void
    {
        $editor = (string) file_get_contents($this->bundlePath() . '/public/js/editor.js');

        $this->assertMatchesRegularExpression('/^\s*convert_unsafe_embeds:\s*true,?\s*$/m', $editor);
    }

    private function bundlePath(): string
    {
        $path = \Composer\InstalledVersions::getInstallPath('pimcore/pimcore');
        $this->assertIsString($path);

        return $path . '/bundles/TinymceBundle';
    }
}
