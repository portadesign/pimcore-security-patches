<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests\Unit\Carbon;

abstract class CarbonTreeTestCase extends \PHPUnit\Framework\TestCase
{
    protected const RATIO_LIMIT = 8.0;

    private const RUNNER = <<<'PHP'
<?php

declare(strict_types=1);

[, $autoload, $tree, $mode, $payloadFile, $resultFile] = $argv;

require $autoload;

spl_autoload_register(static function (string $class) use ($tree): void {
    if (!str_starts_with($class, 'Carbon\\')) {
        return;
    }

    $file = $tree . '/src/' . str_replace('\\', '/', $class) . '.php';
    if (is_file($file)) {
        require $file;
    }
}, throw: true, prepend: true);

set_error_handler(static function (int $severity, string $message, string $file, int $line): bool {
    if (!($severity & (E_WARNING | E_NOTICE | E_USER_WARNING | E_USER_NOTICE))) {
        return false;
    }

    throw new \ErrorException(message: $message, severity: $severity, filename: $file, line: $line);
});

$payload = unserialize(data: (string) file_get_contents($payloadFile), options: ['allowed_classes' => false]);

$date = static fn (array $row): \Carbon\Carbon => \Carbon\Carbon::parse($row['date'], 'UTC')->locale($row['locale']);

$describeInterval = static fn (\Carbon\CarbonInterval $i): array => [$i->y, $i->m, $i->d, $i->h, $i->i, $i->s, $i->f, $i->invert, $i->spec()];

$run = static fn (array $row): mixed => match ($row['kind']) {
    'isoFormat' => $date($row)->isoFormat(...$row['args']),
    'translatedFormat' => $date($row)->translatedFormat(...$row['args']),
    'fromString' => $describeInterval(\Carbon\CarbonInterval::fromString(...$row['args'])),
    'parseFromLocale' => $describeInterval(\Carbon\CarbonInterval::parseFromLocale(...$row['args'])),
};

$measure = static function (callable $call): float {
    $call();
    $best = INF;
    for ($sample = 0; $sample < 5; ++$sample) {
        $repetitions = 0;
        $start = hrtime(as_number: true);
        do {
            $call();
            ++$repetitions;
            $elapsed = hrtime(as_number: true) - $start;
        } while ($elapsed < 25_000_000);
        $best = min($best, $elapsed / $repetitions);
    }

    return $best / 1e9;
};

$result = [];
if ('corpus' === $mode) {
    foreach ($payload as $id => $row) {
        try {
            $result[$id] = ['ok' => $run($row)];
        } catch (\Throwable $e) {
            $result[$id] = ['error' => [$e::class, $e->getMessage()]];
        }
    }
} else {
    foreach ($payload as $id => $row) {
        $timings = [];
        foreach (['small' => $row['n'], 'large' => $row['n'] * 4] as $label => $size) {
            $input = $row['prefix'] . str_repeat($row['unit'], $size) . $row['suffix'];
            $call = static fn (): mixed => $run(['args' => [$input, ...$row['extra']]] + $row);
            $timings[$label] = $measure($call);
        }
        $result[$id] = $timings;
    }
}

file_put_contents($resultFile, serialize([
    'loadedFrom' => (new \ReflectionClass(\Carbon\CarbonInterval::class))->getFileName(),
    'data' => $result,
]));
PHP;

    /** @var array<string, string> */
    private static array $trees = [];

    private static ?string $workDir = null;

    protected static function pristineTree(): string
    {
        return self::$trees['pristine'] ??= self::copyCarbon(name: 'pristine');
    }

    protected static function patchedTree(string ...$patches): string
    {
        $key = 'patched-' . implode('+', $patches);
        if (isset(self::$trees[$key])) {
            return self::$trees[$key];
        }

        $tree = self::copyCarbon(name: 'patched-' . substr(string: md5($key), offset: 0, length: 8));
        foreach ($patches as $patch) {
            $file = dirname(__DIR__, 3) . '/patches/' . $patch;
            self::assertFileExists($file);
            $apply = new \Symfony\Component\Process\Process(
                command: ['git', 'apply', '--whitespace=nowarn', $file],
                cwd: $tree,
                env: ['GIT_CEILING_DIRECTORIES' => dirname($tree)],
            );
            $apply->run();
            self::assertSame(0, $apply->getExitCode(), 'git apply ' . $patch . ': ' . $apply->getErrorOutput() . $apply->getOutput());
        }

        return self::$trees[$key] = $tree;
    }

    /**
     * @param array<string, array<string, mixed>> $payload
     *
     * @return array<string, mixed>
     */
    protected static function runChild(string $tree, string $mode, array $payload): array
    {
        $dir = self::workDir();
        $id = bin2hex(random_bytes(4));
        $runner = $dir . '/runner.php';
        $payloadFile = $dir . '/payload-' . $id . '.ser';
        $resultFile = $dir . '/result-' . $id . '.ser';
        file_put_contents($runner, self::RUNNER);
        file_put_contents($payloadFile, serialize($payload));

        $process = new \Symfony\Component\Process\Process(
            command: [
                PHP_BINARY,
                '-d', 'display_errors=0',
                '-d', 'error_reporting=0',
                '-d', 'log_errors=0',
                '-d', 'memory_limit=-1',
                $runner,
                dirname(__DIR__, 3) . '/vendor/autoload.php',
                $tree,
                $mode,
                $payloadFile,
                $resultFile,
            ],
            timeout: 600,
        );
        $process->run();

        self::assertFileExists($resultFile, 'child exit ' . $process->getExitCode() . ': ' . substr(string: $process->getOutput(), offset: -2000));

        $result = unserialize(data: (string) file_get_contents($resultFile), options: ['allowed_classes' => false]);
        self::assertIsArray($result);
        self::assertStringStartsWith((string) realpath($tree), (string) $result['loadedFrom']);

        return $result['data'];
    }

    /**
     * @param array{kind: string, prefix: string, unit: string, suffix: string, n: int, extra: list<mixed>, locale: string, date: string} $row
     */
    protected static function growthRatio(string $tree, array $row): float
    {
        $timings = self::runChild($tree, 'time', ['row' => $row])['row'];

        return $timings['large'] / $timings['small'];
    }

    /**
     * @return array{kind: string, prefix: string, unit: string, suffix: string, n: int, extra: list<mixed>, locale: string, date: string}
     */
    protected static function row(string $kind, string $unit, int $n, string $prefix = '', string $suffix = '', string $locale = 'en'): array
    {
        return [
            'kind' => $kind,
            'prefix' => $prefix,
            'unit' => $unit,
            'suffix' => $suffix,
            'n' => $n,
            'extra' => 'parseFromLocale' === $kind ? [$locale] : [],
            'locale' => $locale,
            'date' => '2020-01-01 12:34:56',
        ];
    }

    /**
     * @param list<string> $dates
     * @param list<string> $locales
     * @param list<array{0: string, 1: list<mixed>}> $calls
     *
     * @return array<string, array<string, mixed>>
     */
    protected static function dateCorpus(string $kind, array $dates, array $locales, array $calls): array
    {
        $corpus = [];
        foreach ($dates as $date) {
            foreach ($locales as $locale) {
                foreach ($calls as [$label, $args]) {
                    $corpus[$kind . '|' . $date . '|' . $locale . '|' . $label] = [
                        'kind' => $kind,
                        'date' => $date,
                        'locale' => $locale,
                        'args' => $args,
                    ];
                }
            }
        }

        return $corpus;
    }

    private static function copyCarbon(string $name): string
    {
        $source = dirname(__DIR__, 3) . '/vendor/nesbot/carbon';
        self::assertDirectoryExists($source);

        $target = self::workDir() . '/' . $name;
        mkdir(directory: $target, permissions: 0o700, recursive: true);
        $copy = new \Symfony\Component\Process\Process(command: ['cp', '-R', $source . '/.', $target]);
        $copy->run();
        self::assertSame(0, $copy->getExitCode(), $copy->getErrorOutput());

        return $target;
    }

    private static function workDir(): string
    {
        if (null !== self::$workDir) {
            return self::$workDir;
        }

        $dir = sys_get_temp_dir() . '/carbon-patch-' . bin2hex(random_bytes(6));
        mkdir(directory: $dir, permissions: 0o700, recursive: true);
        register_shutdown_function(static function () use ($dir): void {
            (new \Symfony\Component\Process\Process(command: ['rm', '-rf', $dir]))->run();
        });

        return self::$workDir = $dir;
    }
}
