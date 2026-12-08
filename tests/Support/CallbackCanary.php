<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests\Support;

final class CallbackCanary
{
    /**
     * @var list<mixed>
     */
    private static array $calls = [];

    public static function record(mixed $attributes = []): mixed
    {
        self::$calls[] = $attributes;

        return $attributes;
    }

    public function __invoke(mixed $attributes = []): mixed
    {
        return self::record($attributes);
    }

    /**
     * @return list<mixed>
     */
    public static function calls(): array
    {
        return self::$calls;
    }

    public static function reset(): void
    {
        self::$calls = [];
    }
}
