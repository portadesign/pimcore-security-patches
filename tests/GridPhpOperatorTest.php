<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests;

#[\PHPUnit\Framework\Attributes\Group('CVE-2026-45162')]
final class GridPhpOperatorTest extends \PHPUnit\Framework\TestCase
{
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\CarbonGadgetPayloads;
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\RejectedSerializedPayloads;

    private bool $requestPushed = false;

    protected function setUp(): void
    {
        \Portadesign\PimcoreSecurityPatches\Tests\Support\DeserializationCanary::reset();
    }

    protected function tearDown(): void
    {
        if ($this->requestPushed) {
            \Pimcore::getContainer()->get('request_stack')->pop();
            $this->requestPushed = false;
        }

        \Portadesign\PimcoreSecurityPatches\Tests\Support\DeserializationCanary::reset();
    }

    /**
     * @return array<string, array{string}>
     */
    public static function rejectedValueProvider(): array
    {
        $payloads = self::rejectedSerializedPayloadProvider();
        $gadgets = self::carbonGadgetPayloadProvider();

        return [
            'bare stdClass' => $payloads['bare stdClass'],
            'enum case' => $payloads['enum case'],
            'escaped string token hiding an object' => $payloads['escaped string token hiding an object'],
            'carbon gadget: carbon' => $gadgets['carbon'],
        ];
    }

    /**
     * @return array<string, array{string}>
     */
    public static function proxyRejectedValueProvider(): array
    {
        return ['bare stdClass' => self::rejectedSerializedPayloadProvider()['bare stdClass']];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('rejectedValueProvider')]
    public function testServiceNeverInstantiatesObjectFromChildValue(string $payload): void
    {
        try {
            $value = $this->operatorValue($payload);
        } finally {
            $this->assertSame(0, $this->canaryExecutions(), 'The PHP grid operator instantiated an object from request-supplied text.');
        }

        $this->assertNull($value);
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('rejectedValueProvider')]
    public function testRejectedValueIsLiveForPlainUnserialize(string $payload): void
    {
        try {
            $decoded = @unserialize($payload, ['allowed_classes' => true]);
            $live = false !== $decoded;
        } catch (\Throwable) {
            $live = true;
        }
        unset($decoded);
        gc_collect_cycles();

        $this->assertTrue($live, 'The row is malformed: plain unserialize() refuses it.');
    }

    /**
     * @return array<string, array{string, mixed}>
     */
    public static function plainValueProvider(): array
    {
        return [
            'false' => ['b:0;', false],
            'string' => ['s:3:"abc";', 'abc'],
            'array' => ['a:1:{i:0;s:1:"x";}', ['x']],
            'text holding object syntax' => [serialize('O:4:"Evil":0:{}'), 'O:4:"Evil":0:{}'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('plainValueProvider')]
    public function testServiceStillDecodesPlainValues(string $payload, mixed $expected): void
    {
        $this->assertSame($expected, $this->operatorValue($payload));
    }

    public function testServiceYieldsNullForArrayChildValue(): void
    {
        $config = $this->phpOperatorConfig([
            $this->textConfig('a'),
            $this->textConfig('b'),
        ], class: 'Merge');

        $this->assertNull($this->labeledValue($config));
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('proxyRejectedValueProvider')]
    public function testGridProxyPathNeverInstantiatesObjectFromPreparedColumn(string $payload): void
    {
        $key = $this->prepareColumn($this->phpOperatorConfig([$this->textConfig($payload)]));

        try {
            $value = $this->cellValue($key);
        } finally {
            $this->assertSame(0, $this->canaryExecutions(), 'The grid proxy path instantiated an object from request-supplied text.');
        }

        $this->assertNull($value);
    }

    public function testGridProxyPathStillDecodesPlainValue(): void
    {
        $key = $this->prepareColumn($this->phpOperatorConfig([$this->textConfig('s:3:"abc";')]));

        $this->assertSame('abc', $this->cellValue($key));
    }

    private function operatorValue(string $text): mixed
    {
        return $this->labeledValue($this->phpOperatorConfig([$this->textConfig($text)]));
    }

    private function labeledValue(\stdClass $config): mixed
    {
        $service = \Pimcore::getContainer()->get(\Pimcore\DataObject\GridColumnConfig\Service::class);
        $operators = $service->buildOutputDataConfig([$config]);

        return $operators[0]->getLabeledValue(new \Pimcore\Model\DataObject\Folder())->value;
    }

    /**
     * @param list<\stdClass> $children
     */
    private function phpOperatorConfig(array $children, string $class = 'PHP'): \stdClass
    {
        if ('PHP' === $class) {
            return (object) ['type' => 'operator', 'class' => 'PHP', 'label' => 'pd-sec', 'mode' => 'u', 'childs' => $children];
        }

        return (object) [
            'type' => 'operator',
            'class' => 'PHP',
            'label' => 'pd-sec',
            'mode' => 'u',
            'childs' => [(object) ['type' => 'operator', 'class' => $class, 'label' => 'pd-sec-inner', 'childs' => $children]],
        ];
    }

    private function textConfig(string $text): \stdClass
    {
        return (object) ['type' => 'operator', 'class' => 'Text', 'label' => 'pd-sec-text', 'textValue' => $text, 'childs' => []];
    }

    private function prepareColumn(\stdClass $attributes): string
    {
        $session = new \Symfony\Component\HttpFoundation\Session\Session(new \Symfony\Component\HttpFoundation\Session\Storage\MockArraySessionStorage());
        $bag = new \Symfony\Component\HttpFoundation\Session\Attribute\AttributeBag('pd_sec_gridconfig');
        $bag->setName('pimcore_gridconfig');
        $session->registerBag($bag);

        $postRequest = new \Symfony\Component\HttpFoundation\Request(request: [
            'columns' => json_encode([['isOperator' => true, 'attributes' => $attributes]], JSON_THROW_ON_ERROR),
        ]);
        $postRequest->setSession($session);
        \Pimcore::getContainer()->get('request_stack')->push($postRequest);
        $this->requestPushed = true;

        $controller = \Pimcore::getContainer()->get(\Pimcore\Bundle\AdminBundle\Controller\Admin\DataObject\DataObjectHelperController::class);
        $response = $controller->prepareHelperColumnConfigs($postRequest);
        $columns = json_decode((string) $response->getContent(), true, flags: JSON_THROW_ON_ERROR)['columns'];

        return $columns[0]['key'];
    }

    private function cellValue(string $key): mixed
    {
        $definitions = \Pimcore\Model\DataObject\Service::getHelperDefinitions();

        return \Pimcore\Model\DataObject\Service::calculateCellValue(new \Pimcore\Model\DataObject\Folder(), $definitions, $key);
    }

    private function canaryExecutions(): int
    {
        return \Portadesign\PimcoreSecurityPatches\Tests\Support\DeserializationCanary::$executions;
    }
}
