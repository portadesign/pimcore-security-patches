<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests;

#[\PHPUnit\Framework\Attributes\Group('CVE-2026-45162')]
final class UnserializeEcommerceTest extends \PHPUnit\Framework\TestCase
{
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\CarbonGadgetPayloads;

    /**
     * @var list<\Closure>
     */
    private array $cleanups = [];

    protected function setUp(): void
    {
        $this->resetCanary();
    }

    protected function tearDown(): void
    {
        foreach (array_reverse($this->cleanups) as $cleanup) {
            $cleanup();
        }
        $this->cleanups = [];
        $this->resetCanary();
    }

    /**
     * @return array<string, array{string}>
     */
    public static function ruleObjectKeyProvider(): array
    {
        return [
            'condition' => ['condition'],
            'actions' => ['actions'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('ruleObjectKeyProvider')]
    public function testPricingRuleLeavesRuleUnchangedForTopLevelForeignObject(string $key): void
    {
        $rule = new \Pimcore\Bundle\EcommerceFrameworkBundle\PricingManager\Rule();

        $rule->setValue($key, $this->serialized(fn (): mixed => $this->canary()));

        $this->assertSame(
            ['canaryExecutions' => 0, 'condition' => null, 'actions' => []],
            ['canaryExecutions' => $this->canaryExecutions(), 'condition' => $rule->getCondition(), 'actions' => $rule->getActions()],
        );
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('ruleObjectKeyProvider')]
    public function testPricingRuleDoesNotInstantiateForeignObjectNestedInList(string $key): void
    {
        $rule = new \Pimcore\Bundle\EcommerceFrameworkBundle\PricingManager\Rule();

        $rule->setValue($key, $this->serialized(fn (): mixed => [$this->canary()]));

        $this->assertSame(0, $this->canaryExecutions(), 'Magic methods of a foreign class ran in PricingManager\\Rule::setValue().');
        $this->assertSame([null, []], [$rule->getCondition(), $rule->getActions()]);
    }

    public function testPricingRuleLeavesRuleUnchangedForForeignObjectNestedInBracket(): void
    {
        $rule = new \Pimcore\Bundle\EcommerceFrameworkBundle\PricingManager\Rule();
        $bracket = new \Pimcore\Bundle\EcommerceFrameworkBundle\PricingManager\Condition\Bracket();
        $conditions = new \ReflectionProperty($bracket, 'conditions');
        $conditions->setValue($bracket, [$this->canary()]);

        $rule->setValue('condition', $this->serialized(fn (): mixed => $bracket));

        $this->assertSame(0, $this->canaryExecutions(), 'Magic methods of a foreign class ran in PricingManager\\Rule::setValue().');
        $this->assertNull($rule->getCondition());
    }

    public function testPricingRuleLeavesRuleUnchangedForForeignObjectBesideProjectCondition(): void
    {
        $rule = new \Pimcore\Bundle\EcommerceFrameworkBundle\PricingManager\Rule();
        $bracket = new \Pimcore\Bundle\EcommerceFrameworkBundle\PricingManager\Condition\Bracket();
        $bracket->addCondition(new \Portadesign\PimcoreSecurityPatches\Tests\Support\P2ProjectCondition(), \Pimcore\Bundle\EcommerceFrameworkBundle\PricingManager\Condition\BracketInterface::OPERATOR_AND);
        $bracket->addCondition(new \Pimcore\Bundle\EcommerceFrameworkBundle\PricingManager\Condition\CartAmount(), \Pimcore\Bundle\EcommerceFrameworkBundle\PricingManager\Condition\BracketInterface::OPERATOR_AND);
        $payload = \Portadesign\PimcoreSecurityPatches\Tests\Support\SerializedTokens::withProperty(serialize($bracket), 'gadget', $this->serialized(fn (): mixed => new \stdClass()));

        $rule->setValue('condition', $payload);

        $this->assertNull($rule->getCondition());
    }

    public function testPricingRuleLeavesRuleUnchangedForEscapedStringToken(): void
    {
        $rule = new \Pimcore\Bundle\EcommerceFrameworkBundle\PricingManager\Rule();

        $rule->setValue('actions', 'a:1:{i:0;' . \Portadesign\PimcoreSecurityPatches\Tests\Support\SerializedTokens::escapedString('plain') . '}');

        $this->assertSame([], $rule->getActions());
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('carbonGadgetSampleProvider')]
    public function testPricingRuleNeverRunsCarbonGadgetInsideDateRange(string $payload): void
    {
        $rule = new \Pimcore\Bundle\EcommerceFrameworkBundle\PricingManager\Rule();
        $bracket = new \Pimcore\Bundle\EcommerceFrameworkBundle\PricingManager\Condition\Bracket();
        $bracket->addCondition(new \Pimcore\Bundle\EcommerceFrameworkBundle\PricingManager\Condition\DateRange(), \Pimcore\Bundle\EcommerceFrameworkBundle\PricingManager\Condition\BracketInterface::OPERATOR_AND);
        $serialized = \Portadesign\PimcoreSecurityPatches\Tests\Support\SerializedTokens::withProperty(serialize($bracket), 'gadget', $payload);
        $this->resetCanary();

        try {
            $rule->setValue('condition', $serialized);
        } finally {
            $this->assertSame(0, $this->canaryExecutions(), 'A Carbon payload in a pricing rule ran a foreign class.');
        }

        $this->assertNull($rule->getCondition());
    }

    /**
     * @return array<string, array{int, bool}>
     */
    public static function bracketDepthProvider(): array
    {
        return [
            'one hundred nested brackets' => [100, true],
            'six hundred nested brackets' => [600, false],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('bracketDepthProvider')]
    public function testPricingRuleLoadsNestedBracketsOnlyBelowTheDepthCap(int $levels, bool $loads): void
    {
        $bracket = new \Pimcore\Bundle\EcommerceFrameworkBundle\PricingManager\Condition\Bracket();
        for ($level = 1; $level < $levels; $level++) {
            $outer = new \Pimcore\Bundle\EcommerceFrameworkBundle\PricingManager\Condition\Bracket();
            $outer->addCondition($bracket, \Pimcore\Bundle\EcommerceFrameworkBundle\PricingManager\Condition\BracketInterface::OPERATOR_AND);
            $bracket = $outer;
        }
        $payload = serialize($bracket);
        $rule = new \Pimcore\Bundle\EcommerceFrameworkBundle\PricingManager\Rule();

        $rule->setValue('condition', $payload);

        $this->assertSame($loads, null !== $rule->getCondition());
        $this->assertSame($loads ? [\Pimcore\Bundle\EcommerceFrameworkBundle\PricingManager\Condition\Bracket::class] : null, \Pimcore\Tool\Serialize::getClassNames($payload));
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('localizedRuleKeyProvider')]
    public function testPricingRuleLeavesLocalizedValueUnchangedForForeignObject(string $key): void
    {
        $rule = new \Pimcore\Bundle\EcommerceFrameworkBundle\PricingManager\Rule();
        $initial = (new \ReflectionProperty($rule, $key))->getValue($rule);

        $rule->setValue($key, $this->serialized(fn (): mixed => ['en' => 'kept?', 'cs' => new \stdClass()]));

        $this->assertSame($initial, (new \ReflectionProperty($rule, $key))->getValue($rule));
        $this->assertNull($rule->getLabel('en'));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function localizedRuleKeyProvider(): array
    {
        return [
            'label' => ['label'],
            'description' => ['description'],
        ];
    }

    public function testControlPricingRuleRestoresBracketWithDateRangeAndProjectCondition(): void
    {
        $bracket = new \Pimcore\Bundle\EcommerceFrameworkBundle\PricingManager\Condition\Bracket();
        $amount = new \Pimcore\Bundle\EcommerceFrameworkBundle\PricingManager\Condition\CartAmount();
        $amount->setLimit(100);
        $range = new \Pimcore\Bundle\EcommerceFrameworkBundle\PricingManager\Condition\DateRange();
        $range->setStarting(new \DateTime('2024-01-01 10:00:00', new \DateTimeZone('Europe/Prague')));
        $range->setEnding(new \DateTime('2024-07-01 10:00:00', new \DateTimeZone('Europe/Prague')));
        $project = new \Portadesign\PimcoreSecurityPatches\Tests\Support\P2ProjectCondition();
        $project->setLimit(7);
        $bracket->addCondition($amount, \Pimcore\Bundle\EcommerceFrameworkBundle\PricingManager\Condition\BracketInterface::OPERATOR_AND);
        $bracket->addCondition($range, \Pimcore\Bundle\EcommerceFrameworkBundle\PricingManager\Condition\BracketInterface::OPERATOR_AND);
        $bracket->addCondition($project, \Pimcore\Bundle\EcommerceFrameworkBundle\PricingManager\Condition\BracketInterface::OPERATOR_AND);
        $rule = new \Pimcore\Bundle\EcommerceFrameworkBundle\PricingManager\Rule();

        $rule->setValue('condition', serialize($bracket));

        $this->assertEquals($bracket, $rule->getCondition());
        $restored = $rule->getCondition()->getConditionsByType(\Portadesign\PimcoreSecurityPatches\Tests\Support\P2ProjectCondition::class);
        $this->assertCount(1, $restored);
        $dateRange = $rule->getCondition()->getConditionsByType(\Pimcore\Bundle\EcommerceFrameworkBundle\PricingManager\Condition\DateRange::class)[0];
        $this->assertSame(
            ['2024-01-01T10:00:00+01:00', 'Europe/Prague', '2024-07-01T10:00:00+02:00', 'Europe/Prague'],
            [$dateRange->getStarting()->format('c'), $dateRange->getStarting()->getTimezone()->getName(), $dateRange->getEnding()->format('c'), $dateRange->getEnding()->getTimezone()->getName()],
        );
    }

    public function testControlPricingRuleRestoresActions(): void
    {
        $discount = new \Pimcore\Bundle\EcommerceFrameworkBundle\PricingManager\Action\CartDiscount();
        $discount->setAmount(5);
        $rule = new \Pimcore\Bundle\EcommerceFrameworkBundle\PricingManager\Rule();

        $rule->setValue('actions', serialize([$discount]));

        $this->assertEquals([$discount], $rule->getActions());
    }

    public function testControlPricingRuleRestoresLocalizedLabel(): void
    {
        $rule = new \Pimcore\Bundle\EcommerceFrameworkBundle\PricingManager\Rule();

        $rule->setValue('label', serialize(['en' => 'Summer sale', 'cs' => 'Letní výprodej']));

        $this->assertSame(['Summer sale', 'Letní výprodej'], [$rule->getLabel('en'), $rule->getLabel('cs')]);
    }

    public function testSessionCartsSkipCartsHoldingForeignObjectsAndKeepLegitimateCart(): void
    {
        $this->useCartSession();
        $cart = new \Pimcore\Bundle\EcommerceFrameworkBundle\CartManager\SessionCart();
        $cart->setId('sesscart_pd_sec_legit');
        $hostile = new \Pimcore\Bundle\EcommerceFrameworkBundle\CartManager\SessionCart();
        $hostile->setId('sesscart_pd_sec_hostile');
        $hostile->gadget = $this->canary();
        $bag = $this->cartBag();
        $bag->set('carts', [
            'foreign' => $this->serialized(fn (): mixed => $this->canary()),
            'hostile' => $this->serialized(fn (): mixed => $hostile),
            'sesscart_pd_sec_legit' => serialize($cart),
        ]);
        $this->resetCanary();

        $carts = \Pimcore\Bundle\EcommerceFrameworkBundle\CartManager\SessionCart::getAllCartsForUser(-1);

        $this->assertSame(0, $this->canaryExecutions(), 'Magic methods of a foreign class ran in SessionCart::getAllCartsForUser().');
        $this->assertSame(['sesscart_pd_sec_legit'], array_keys($carts));
        \Portadesign\PimcoreSecurityPatches\Tests\Support\IncompleteClassFinder::assertNoneSurvives($carts);
    }

    public function testControlSessionCartsRestoreProjectCartSubclass(): void
    {
        $this->useCartSession();
        $cart = new \Portadesign\PimcoreSecurityPatches\Tests\Support\P2ProjectCart();
        $cart->setId('sesscart_pd_sec_project');
        $this->cartBag()->set('carts', ['sesscart_pd_sec_project' => serialize($cart)]);

        $carts = \Pimcore\Bundle\EcommerceFrameworkBundle\CartManager\SessionCart::getAllCartsForUser(-1);

        $this->assertSame(['sesscart_pd_sec_project'], array_keys($carts));
        $this->assertInstanceOf(\Portadesign\PimcoreSecurityPatches\Tests\Support\P2ProjectCart::class, $carts['sesscart_pd_sec_project']);
    }

    /**
     * @return array<string, array{class-string}>
     */
    public static function indexQueueCommandProvider(): array
    {
        return [
            'update queue' => [\Pimcore\Bundle\EcommerceFrameworkBundle\Command\IndexService\ProcessUpdateIndexQueueCommand::class],
            'preparation queue' => [\Pimcore\Bundle\EcommerceFrameworkBundle\Command\IndexService\ProcessPreparationQueueCommand::class],
        ];
    }

    /**
     * @return array<string, array{\Closure(self): string}>
     */
    public static function hostileQueueRowProvider(): array
    {
        return [
            'foreign object nested in the row' => [static fn (self $test): string => $test->serialized(fn (): mixed => ['id' => 1, 'tenants' => [], 'gadget' => $test->canary()])],
            'foreign object as the row' => [static fn (self $test): string => $test->serialized(fn (): mixed => $test->canary())],
        ];
    }

    /**
     * @param class-string $class
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('indexQueueCommandProvider')]
    public function testIndexQueueRowWithForeignObjectIsNotProcessed(string $class): void
    {
        foreach (self::hostileQueueRowProvider() as $label => [$payload]) {
            $command = $this->queueCommand($class, 0);

            $this->runQueueRow($command, $payload($this));

            $this->assertSame(0, $this->canaryExecutions(), 'Magic methods of a foreign class ran in ' . $class . '::runSingleCommand() (' . $label . ').');
        }
    }

    /**
     * @param class-string $class
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('indexQueueCommandProvider')]
    public function testControlIndexQueueRowIsProcessed(string $class): void
    {
        $command = $this->queueCommand($class, 1);

        $this->runQueueRow($command, serialize(['id' => 1, 'tenants' => []]));
    }

    /**
     * @return array<string, array{\Closure(self): string}>
     */
    public static function hostileMockupProvider(): array
    {
        return [
            'foreign object as the cache item' => [static fn (self $test): string => $test->serialized(fn (): mixed => $test->canary())],
            'foreign object nested in a mockup' => [static fn (self $test): string => $test->serialized(fn (): mixed => new \Pimcore\Bundle\EcommerceFrameworkBundle\Model\DefaultMockup(1, ['k' => $test->canary()], []))],
        ];
    }

    /**
     * @param \Closure(self): string $payload
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('hostileMockupProvider')]
    public function testMockupCacheItemNeverYieldsForeignObject(\Closure $payload): void
    {
        $worker = $this->mockupWorker();
        $this->cacheMockup($worker, 4711, $payload($this));

        try {
            $result = $worker->getMockupFromCache(4711);
        } catch (\Throwable) {
            $result = null;
        }

        $this->assertSame(0, $this->canaryExecutions(), 'Magic methods of a foreign class ran in getMockupFromCache().');
        \Portadesign\PimcoreSecurityPatches\Tests\Support\IncompleteClassFinder::assertNoneSurvives($result);
    }

    public function testMockupAndQueuePayloadsReachTheCanaryWithPlainUnserialize(): void
    {
        foreach (self::hostileMockupProvider() + self::hostileQueueRowProvider() as $label => [$payload]) {
            $serialized = $payload($this);
            $this->resetCanary();

            unserialize($serialized, ['allowed_classes' => true]);
            gc_collect_cycles();

            $this->assertGreaterThan(0, $this->canaryExecutions(), 'The row is malformed: plain unserialize() never reached the canary: ' . $label);
        }
    }

    /**
     * @return array<string, array{class-string<\Pimcore\Bundle\EcommerceFrameworkBundle\Model\DefaultMockup>}>
     */
    public static function mockupClassProvider(): array
    {
        return [
            'default mockup' => [\Pimcore\Bundle\EcommerceFrameworkBundle\Model\DefaultMockup::class],
            'project mockup subclass' => [\Portadesign\PimcoreSecurityPatches\Tests\Support\P2ProjectMockup::class],
        ];
    }

    /**
     * @param class-string<\Pimcore\Bundle\EcommerceFrameworkBundle\Model\DefaultMockup> $class
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('mockupClassProvider')]
    public function testControlMockupCacheReturnsSerializedMockup(string $class): void
    {
        $worker = $this->mockupWorker();
        $this->cacheMockup($worker, 4713, serialize(new $class(4713, ['name' => 'pd-sec'], [])));

        $mockup = $worker->getMockupFromCache(4713);

        $this->assertInstanceOf($class, $mockup);
        $this->assertSame([4713, ['name' => 'pd-sec']], [$mockup->getId(), $mockup->getParams()]);
    }

    private function useCartSession(): void
    {
        $session = new \Symfony\Component\HttpFoundation\Session\Session(new \Symfony\Component\HttpFoundation\Session\Storage\MockArraySessionStorage());
        $bag = new \Symfony\Component\HttpFoundation\Session\Attribute\AttributeBag('_pd_sec_cart');
        $bag->setName(\Pimcore\Bundle\EcommerceFrameworkBundle\EventListener\SessionBagListener::ATTRIBUTE_BAG_CART);
        $session->registerBag($bag);
        $request = new \Symfony\Component\HttpFoundation\Request();
        $request->setSession($session);
        $stack = \Pimcore::getContainer()->get('request_stack');
        $stack->push($request);
        $property = new \ReflectionProperty(\Pimcore\Bundle\EcommerceFrameworkBundle\CartManager\SessionCart::class, 'unserializedCarts');
        $property->setValue(null, null);
        $this->cleanups[] = static function () use ($stack, $property): void {
            $stack->pop();
            $property->setValue(null, null);
        };
    }

    private function cartBag(): \Symfony\Component\HttpFoundation\Session\Attribute\AttributeBagInterface
    {
        return \Pimcore::getContainer()->get('request_stack')->getSession()->getBag(\Pimcore\Bundle\EcommerceFrameworkBundle\EventListener\SessionBagListener::ATTRIBUTE_BAG_CART);
    }

    /**
     * @param class-string $class
     */
    private function queueCommand(string $class, ?int $expectedTenantLookups = null): object
    {
        $command = (new \ReflectionClass($class))->newInstanceWithoutConstructor();
        $indexService = $this->createMock(\Pimcore\Bundle\EcommerceFrameworkBundle\IndexService\IndexService::class);
        $indexService->expects(null === $expectedTenantLookups ? $this->any() : $this->exactly($expectedTenantLookups))->method('getTenants')->willReturn([]);
        (new \ReflectionProperty($command, 'indexService'))->setValue($command, $indexService);

        return $command;
    }

    private function runQueueRow(object $command, string $serializedRow): void
    {
        $this->resetCanary();
        (new \ReflectionMethod($command, 'runSingleCommand'))->invoke(
            $command,
            $serializedRow,
            new \Symfony\Component\Console\Input\ArrayInput([]),
            new \Symfony\Component\Console\Output\BufferedOutput(),
        );
    }

    private function mockupWorker(): \Pimcore\Bundle\EcommerceFrameworkBundle\IndexService\Worker\OptimizedMysql
    {
        $worker = (new \ReflectionClass(\Pimcore\Bundle\EcommerceFrameworkBundle\IndexService\Worker\OptimizedMysql::class))->newInstanceWithoutConstructor();
        (new \ReflectionProperty($worker, 'name'))->setValue($worker, 'pd-sec-tenant');
        (new \ReflectionProperty($worker, 'mySqlHelper'))->setValue($worker, $this->createStub(\Pimcore\Bundle\EcommerceFrameworkBundle\IndexService\Worker\Helper\MySql::class));

        return $worker;
    }

    private function cacheMockup(object $worker, int $objectId, string $serialized): void
    {
        $key = (new \ReflectionMethod($worker, 'createMockupCacheKey'))->invoke($worker, $objectId);
        \Pimcore\Cache::save($serialized, $key, [], null, 0, true);
        $this->cleanups[] = static function () use ($key): void {
            \Pimcore\Cache::remove($key);
        };
        $this->resetCanary();
    }

    private function canary(): object
    {
        return new \Portadesign\PimcoreSecurityPatches\Tests\Support\DeserializationCanary();
    }

    private function serialized(\Closure $factory): string
    {
        return \Portadesign\PimcoreSecurityPatches\Tests\Support\DeserializationCanary::serialized($factory);
    }

    private function resetCanary(): void
    {
        gc_collect_cycles();
        \Portadesign\PimcoreSecurityPatches\Tests\Support\DeserializationCanary::reset();
    }

    private function canaryExecutions(): int
    {
        return \Portadesign\PimcoreSecurityPatches\Tests\Support\DeserializationCanary::$executions;
    }
}
