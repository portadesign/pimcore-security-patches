<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests\Support;

trait RegionalLanguage
{
    private ?array $originalValidLanguages = null;

    protected function addValidLanguage(string $language): void
    {
        $property = new \ReflectionProperty(\Pimcore\Tool::class, 'validLanguages');
        $this->originalValidLanguages ??= $property->getValue();
        $property->setValue(null, [...\Pimcore\Tool::getValidLanguages(), $language]);
    }

    protected function restoreValidLanguages(): void
    {
        if (null === $this->originalValidLanguages) {
            return;
        }

        (new \ReflectionProperty(\Pimcore\Tool::class, 'validLanguages'))->setValue(null, $this->originalValidLanguages);
        $this->originalValidLanguages = null;
    }
}
