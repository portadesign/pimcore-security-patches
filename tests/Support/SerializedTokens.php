<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests\Support;

final class SerializedTokens
{
    public static function string(string $value): string
    {
        return 's:' . strlen($value) . ':"' . $value . '";';
    }

    public static function escapedString(string $value): string
    {
        $escaped = '';
        foreach (str_split($value) as $character) {
            $escaped .= '\\' . bin2hex($character);
        }

        return 'S:' . strlen($value) . ':"' . $escaped . '";';
    }

    public static function withProperty(string $serializedObject, string $name, string $valueToken): string
    {
        $count = 0;
        $withCount = (string) preg_replace_callback(
            '/^(O:\d+:"[^"]+":)(\d+)(:\{)/',
            static function (array $match) use (&$count): string {
                $count = (int) $match[2] + 1;

                return $match[1] . $count . $match[3];
            },
            $serializedObject,
        );

        if (0 === $count) {
            throw new \LogicException('Not a serialized object: ' . $serializedObject);
        }

        return substr($withCount, 0, -1) . self::string($name) . $valueToken . '}';
    }
}
