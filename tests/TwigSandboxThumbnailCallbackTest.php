<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests;

#[\PHPUnit\Framework\Attributes\Group('PD-2026-011')]
final class TwigSandboxThumbnailCallbackTest extends \PHPUnit\Framework\TestCase
{
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\HostResidueGuard;

    private const THUMBNAIL_PREFIX = 'pd_sec_thumb_';

    private const PIXEL = 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==';

    private \Pimcore\Templating\TwigDefaultDelegatingEngine $engine;

    private \Pimcore\Model\Asset\Image $image;

    private string $thumbnailName;

    private \Twig\Sandbox\SecurityPolicyInterface $policy;

    /**
     * @var list<string>
     */
    private array $originalFilters;

    protected function setUp(): void
    {
        \Portadesign\PimcoreSecurityPatches\Tests\Support\CallbackCanary::reset();

        $engine = \Pimcore::getContainer()->get('pimcore.templating.engine.delegating');
        \assert($engine instanceof \Pimcore\Templating\TwigDefaultDelegatingEngine);
        $this->engine = $engine;

        $policy = $this->engine->getTwigEnvironment()->getExtension(\Twig\Extension\SandboxExtension::class)->getSecurityPolicy();
        \assert($policy instanceof \Pimcore\Twig\Sandbox\SecurityPolicy);
        $this->policy = $policy;
        $this->originalFilters = \Pimcore::getContainer()->getParameter('pimcore.templating.twig.sandbox_security_policy.filters');

        $this->removeFixtures();

        $suffix = bin2hex(random_bytes(4));
        $this->thumbnailName = self::THUMBNAIL_PREFIX . $suffix;

        $image = \Pimcore\Model\Asset::create(1, [
            'filename' => 'pd_sec_thumb_' . $suffix . '.png',
            'data' => (string) base64_decode(self::PIXEL),
        ]);
        \assert($image instanceof \Pimcore\Model\Asset\Image);
        $this->image = $image;

        $config = new \Pimcore\Model\Asset\Image\Thumbnail\Config();
        $config->setName($this->thumbnailName);
        $config->setItems([['method' => 'scaleByWidth', 'arguments' => ['width' => 10]]]);
        $config->save();
    }

    protected function tearDown(): void
    {
        $this->engine->disableSandboxExtensionFromTwigEnvironment();
        $this->policy->setAllowedFilters($this->originalFilters);
        \Portadesign\PimcoreSecurityPatches\Tests\Support\CallbackCanary::reset();

        $this->removeFixtures();
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function sinkKeyProvider(): array
    {
        $sinks = [
            'function' => "{{ pimcore_image_thumbnail_html(pimcore_asset(@ID@), 'THUMB', @OPTS@) }}",
            'filter' => "{{ pimcore_asset(@ID@)|pimcore_image_thumbnail_html('THUMB', @OPTS@) }}",
            'getImageTag on named getThumbnail' => "{{ pimcore_asset(@ID@).getThumbnail('THUMB').getImageTag(@OPTS@) }}",
        ];
        $callable = str_replace('\\', '\\\\', \Portadesign\PimcoreSecurityPatches\Tests\Support\CallbackCanary::class) . '::record';

        $rows = [];

        foreach ([
            ['function', 'imgCallback'],
            ['function', 'pictureCallback'],
            ['function', 'sourceCallback'],
            ['function', 'IMGCALLBACK'],
            ['filter', 'imgCallback'],
            ['getImageTag on named getThumbnail', 'imgCallback'],
        ] as [$sinkName, $key]) {
            $rows[$sinkName . ', ' . $key] = [$sinks[$sinkName], "{'" . $key . "': '" . $callable . "'}"];
        }

        return $rows;
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('sinkKeyProvider')]
    public function testCallbackOptionIsRejectedInTheSandboxAndNeverInvoked(string $sink, string $options): void
    {
        $this->allowThumbnailFilters();

        try {
            $this->render($this->template($sink, $options));
            $this->fail('A thumbnail callback option was rendered inside the sandbox.');
        } catch (\Twig\Sandbox\SecurityError) {
        }

        $this->assertSame([], \Portadesign\PimcoreSecurityPatches\Tests\Support\CallbackCanary::calls());
    }

    /**
     * @return array<string, array{string}>
     */
    public static function callableFormProvider(): array
    {
        $class = str_replace('\\', '\\\\', \Portadesign\PimcoreSecurityPatches\Tests\Support\CallbackCanary::class);

        return [
            'static method string' => ["'" . $class . "::record'"],
            'class and method array' => ["['" . $class . "', 'record']"],
            'invokable object from the context' => ['canary'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('callableFormProvider')]
    public function testEveryCallableFormIsRejectedAndNeverInvoked(string $callable): void
    {
        $template = "{{ pimcore_image_thumbnail_html(pimcore_asset(@ID@), 'THUMB', {'imgCallback': " . $callable . ", 'sourceCallback': " . $callable . ", 'pictureCallback': " . $callable . '}) }}';

        try {
            $this->render($this->template($template, ''), ['canary' => new \Portadesign\PimcoreSecurityPatches\Tests\Support\CallbackCanary()]);
            $this->fail('A thumbnail callback option was rendered inside the sandbox.');
        } catch (\Twig\Sandbox\SecurityError) {
        }

        $this->assertSame([], \Portadesign\PimcoreSecurityPatches\Tests\Support\CallbackCanary::calls());
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('callbackKeyProvider')]
    public function testBuiltInFunctionCallbackIsRejectedWithoutOutput(string $key): void
    {
        $this->expectOutputString('');

        try {
            $this->render($this->template("{{ pimcore_image_thumbnail_html(pimcore_asset(@ID@), 'THUMB', {'" . $key . "': 'print_r'}) }}", ''));
            $this->fail('print_r was accepted as a thumbnail callback inside the sandbox.');
        } catch (\Twig\Sandbox\SecurityError) {
        }
    }

    /**
     * @return array<string, array{string}>
     */
    public static function callbackKeyProvider(): array
    {
        return [
            'imgCallback' => ['imgCallback'],
            'pictureCallback' => ['pictureCallback'],
            'sourceCallback' => ['sourceCallback'],
        ];
    }

    public function testArrowFunctionCallbackIsRejected(): void
    {
        $this->expectException(\Twig\Sandbox\SecurityError::class);

        $this->render($this->template("{{ pimcore_image_thumbnail_html(pimcore_asset(@ID@), 'THUMB', {'imgCallback': (a) => a}) }}", ''));
    }

    public function testCallbackOptionInAMailSubjectIsRejectedAndNeverInvoked(): void
    {
        $callable = str_replace('\\', '\\\\', \Portadesign\PimcoreSecurityPatches\Tests\Support\CallbackCanary::class) . '::record';
        $mail = new \Pimcore\Mail();
        $mail->subject($this->template("{{ pimcore_image_thumbnail_html(pimcore_asset(@ID@), 'THUMB', {'imgCallback': '" . $callable . "'}) }}", ''));

        try {
            $mail->getSubjectRendered();
            $this->fail('A thumbnail callback option was rendered in a mail subject.');
        } catch (\Exception $e) {
            $this->assertStringStartsWith('Failed rendering the subject: ', $e->getMessage());
        }

        $this->assertSame([], \Portadesign\PimcoreSecurityPatches\Tests\Support\CallbackCanary::calls());
    }

    public function testThumbnailWithoutCallbacksStillRenders(): void
    {
        $this->allowThumbnailFilters();

        $rendered = $this->render($this->template("{{ pimcore_image_thumbnail_html(pimcore_asset(@ID@), 'THUMB', {'imgAttributes': {'class': 'pd'}}) }}|{{ pimcore_asset(@ID@)|pimcore_image_thumbnail_html('THUMB', {'imgAttributes': {'class': 'pd'}}) }}", ''));

        [$function, $filter] = explode('|', $rendered);
        $this->assertStringContainsString('<picture', $function);
        $this->assertStringContainsString('class="pd"', $function);
        $this->assertStringContainsString('<picture', $filter);
        $this->assertStringContainsString('class="pd"', $filter);
    }

    public function testNullCallbackOptionStillRendersInTheSandbox(): void
    {
        $rendered = $this->render($this->template("{{ pimcore_image_thumbnail_html(pimcore_asset(@ID@), 'THUMB', {'imgCallback': null, 'imgAttributes': {'class': 'pd'}}) }}", ''));

        $this->assertStringContainsString('<picture', $rendered);
        $this->assertStringContainsString('class="pd"', $rendered);
    }

    public function testOptionContainingCallbackButNotEndingInItStillRendersInTheSandbox(): void
    {
        $rendered = $this->render($this->template("{{ pimcore_image_thumbnail_html(pimcore_asset(@ID@), 'THUMB', {'callbackNote': 'x', 'imgAttributes': {'class': 'pd'}}) }}", ''));

        $this->assertStringContainsString('class="pd"', $rendered);
    }

    public function testThumbnailWithoutCallbacksStillRendersInAMailSubject(): void
    {
        $mail = new \Pimcore\Mail();
        $mail->subject($this->template("{{ pimcore_image_thumbnail_html(pimcore_asset(@ID@), 'THUMB', {'imgAttributes': {'class': 'pd'}}) }}", ''));

        $this->assertStringContainsString('class="pd"', $mail->getSubjectRendered());
    }

    public function testCallbacksStillRunOutsideTheSandbox(): void
    {
        $this->assertFalse($this->engine->isSandboxEnabled());

        $thumbnail = $this->image->getThumbnail($this->thumbnailName);
        \assert($thumbnail instanceof \Pimcore\Model\Asset\Image\Thumbnail);
        $html = $thumbnail->getHtml([
            'imgCallback' => static fn (array $attributes): array => $attributes + ['data-pd-img' => '1'],
            'sourceCallback' => static fn (array $attributes): array => $attributes + ['data-pd-source' => '1'],
            'pictureCallback' => static fn (array $attributes): array => $attributes + ['data-pd-picture' => '1'],
        ]);

        $this->assertStringContainsString('data-pd-img="1"', $html);
        $this->assertStringContainsString('data-pd-source="1"', $html);
        $this->assertStringContainsString('data-pd-picture="1"', $html);
    }

    /**
     * @return array<string, array{callable(): mixed}>
     */
    public static function nonArrayOptionsProvider(): array
    {
        $callable = \Portadesign\PimcoreSecurityPatches\Tests\Support\CallbackCanary::class . '::record';

        return [
            'array object carrying a callback key' => [static fn (): \ArrayObject => new \ArrayObject(['imgCallback' => $callable])],
            'array object carrying a picture callback key' => [static fn (): \ArrayObject => new \ArrayObject(['pictureCallback' => $callable])],
            'string' => [static fn (): string => 'imgCallback'],
            'harmless array object' => [static fn (): \ArrayObject => new \ArrayObject(['imgAttributes' => ['class' => 'pd']])],
        ];
    }

    /**
     * @param callable(): mixed $options
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('nonArrayOptionsProvider')]
    public function testNonArrayOptionsAreRejectedInTheSandboxAndNeverInvoked(callable $options): void
    {
        try {
            $this->render($this->template("{{ pimcore_asset(@ID@).getThumbnail('THUMB').getHtml(options) }}", ''), ['options' => $options()]);
            $this->fail('Non-array thumbnail options were rendered inside the sandbox.');
        } catch (\Twig\Sandbox\SecurityError $error) {
            $this->assertStringStartsWith('Thumbnail options must be an array in templates', $error->getMessage());
        }

        $this->assertSame([], \Portadesign\PimcoreSecurityPatches\Tests\Support\CallbackCanary::calls());
    }

    public function testArrayOptionsStillRenderThroughGetHtmlInTheSandbox(): void
    {
        $rendered = $this->render($this->template("{{ pimcore_asset(@ID@).getThumbnail('THUMB').getHtml(options) }}", ''), ['options' => ['imgAttributes' => ['class' => 'pd']]]);

        $this->assertStringContainsString('class=&quot;pd&quot;', $rendered);
    }

    public function testNonArrayOptionsBehaveAsBeforeOutsideTheSandbox(): void
    {
        $this->assertFalse($this->engine->isSandboxEnabled());

        $thumbnail = $this->image->getThumbnail($this->thumbnailName);
        \assert($thumbnail instanceof \Pimcore\Model\Asset\Image\Thumbnail);

        $this->expectException(\TypeError::class);

        $thumbnail->getHtml(new \ArrayObject(['imgAttributes' => ['class' => 'pd']]));
    }

    private function allowThumbnailFilters(): void
    {
        $this->policy->setAllowedFilters(array_merge($this->originalFilters, ['pimcore_image_thumbnail_html', 'pimcore_image_thumbnail']));
    }

    private function template(string $pattern, string $options): string
    {
        return str_replace(['@ID@', '@OPTS@', 'THUMB'], [(string) $this->image->getId(), $options, $this->thumbnailName], $pattern);
    }

    /**
     * @param array<string, mixed> $context
     */
    private function render(string $template, array $context = []): string
    {
        $twig = $this->engine->getTwigEnvironment(true);

        return $twig->createTemplate($template)->render($context);
    }

    private function removeFixtures(): void
    {
        $listing = new \Pimcore\Model\Asset\Listing();
        $listing->setCondition('`filename` LIKE ?', ['pd\_sec\_thumb\_%']);

        foreach ($listing->load() as $asset) {
            $asset->delete();
        }

        $configs = new \Pimcore\Model\Asset\Image\Thumbnail\Config\Listing();

        foreach ($configs->load() as $config) {
            if (str_starts_with($config->getName(), self::THUMBNAIL_PREFIX)) {
                $config->delete();
            }
        }
    }
}
