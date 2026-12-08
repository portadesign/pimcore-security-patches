<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests\Support;

final class IncompleteClassFinder
{
    /**
     * @return list<string>
     */
    public static function paths(mixed $value): array
    {
        $found = [];
        self::walk($value, '$', $found, new \SplObjectStorage());

        return $found;
    }

    public static function assertNoneSurvives(mixed $value): void
    {
        \PHPUnit\Framework\Assert::assertSame([], self::paths($value), '__PHP_Incomplete_Class reached the model.');

        DeserializationCanary::reset();
        $revived = unserialize(serialize($value));
        unset($revived);
        gc_collect_cycles();

        \PHPUnit\Framework\Assert::assertSame(0, DeserializationCanary::$executions, 'Serialising the result and reading it back without an allowlist ran a foreign class.');
    }

    /**
     * @param list<string> $found
     * @param \SplObjectStorage<object, null> $seen
     */
    private static function walk(mixed $value, string $path, array &$found, \SplObjectStorage $seen): void
    {
        if (is_array($value)) {
            foreach ($value as $key => $item) {
                self::walk($item, $path . '[' . $key . ']', $found, $seen);
            }

            return;
        }

        if (!is_object($value)) {
            return;
        }

        if ($value instanceof \__PHP_Incomplete_Class) {
            $found[] = $path;

            return;
        }

        if ($value instanceof \Pimcore\Model\Element\ElementInterface || $seen->contains($value)) {
            return;
        }

        $seen->attach($value);

        foreach ((array) $value as $name => $property) {
            self::walk($property, $path . '->' . str_replace("\0", '~', (string) $name), $found, $seen);
        }
    }
}
