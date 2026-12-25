<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests\Support;

trait FieldGetterProbe
{
    public static function getPdSecStatic(): string
    {
        return 'static';
    }

    public function getPdSecField(): string
    {
        return 'field';
    }

    protected function getPdSecHidden(): string
    {
        return 'hidden';
    }
}
