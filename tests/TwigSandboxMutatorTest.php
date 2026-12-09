<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests;

#[\PHPUnit\Framework\Attributes\Group('CVE-2026-11407')]
final class TwigSandboxMutatorTest extends \PHPUnit\Framework\TestCase
{
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\P3SandboxRendering;

    private \Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorage $tokenStorage;

    private \Symfony\Component\HttpFoundation\RequestStack $requestStack;

    private \Symfony\Bridge\Twig\AppVariable $app;

    protected function setUp(): void
    {
        $this->tokenStorage = new \Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorage();
        $this->requestStack = new \Symfony\Component\HttpFoundation\RequestStack();
        $this->app = new \Symfony\Bridge\Twig\AppVariable();
        $this->app->setTokenStorage($this->tokenStorage);
        $this->app->setRequestStack($this->requestStack);
    }

    protected function tearDown(): void
    {
        $this->disableSandbox();
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function elementMutatorProvider(): array
    {
        return [
            'save' => ['{{ element.save() }}', 'save'],
            'delete' => ['{{ element.delete() }}', 'delete'],
            'setter' => ["{% set changed = element.setFilename('hacked') %}", 'setFilename'],
            'bulk setter' => ["{% set changed = element.setValues({'filename': 'hacked'}) %}", 'setValues'],
            'generic setter' => ["{% set changed = element.setValue('filename', 'hacked') %}", 'setValue'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('elementMutatorProvider')]
    public function testElementMutatorIsBlockedBeforeItRuns(string $template, string $method): void
    {
        $element = $this->createMock(\Pimcore\Model\Asset\Folder::class);
        $element->expects($this->never())->method($method);

        $this->assertSandboxBlocks($template, \Twig\Sandbox\SecurityNotAllowedMethodError::class, ['element' => $element]);
    }

    public function testElementMutatorLeavesElementUntouched(): void
    {
        $element = new \Pimcore\Model\Asset\Folder();
        $element->setFilename('original');

        try {
            $this->renderSandboxed("{% set changed = element.setFilename('hacked') %}", ['element' => $element]);
        } catch (\Twig\Sandbox\SecurityNotAllowedMethodError) {
        }

        $this->assertSame('original', $element->getFilename());
    }

    /**
     * @return array<string, array{string}>
     */
    public static function daoDelegatedMutatorProvider(): array
    {
        return [
            'update' => ['updateChildPaths'],
            'delete' => ['deleteAllProperties'],
            'lock' => ['lock'],
            'permission sql' => ['isInheritingPermission'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('daoDelegatedMutatorProvider')]
    public function testDaoDelegatedMutatorIsBlockedBeforeItIsForwarded(string $method): void
    {
        $element = new class () extends \Pimcore\Model\Asset\Folder {
            /**
             * @var list<string>
             */
            public array $delegated = [];

            public function __call($method, $args): mixed
            {
                $this->delegated[] = $method;

                return null;
            }
        };

        try {
            $this->renderSandboxed('{% set changed = element.' . $method . '() %}', ['element' => $element]);
        } catch (\Twig\Sandbox\SecurityNotAllowedMethodError) {
        }

        $this->assertSame([], $element->delegated);
    }

    public function testHardBlockedMethodsHoldForAllowedClasses(): void
    {
        $container = \Pimcore::getContainer();
        $policy = new \Pimcore\Twig\Sandbox\SecurityPolicy(
            blockedClasses: $container->getParameter('pimcore.templating.twig.sandbox_security_policy.blocked_classes'),
            allowedClasses: [\Pimcore\Model\User::class, \Pimcore\Model\DataObject\ClassDefinition::class],
            hardBlockedMethods: $container->getParameter('pimcore.templating.twig.sandbox_security_policy.hard_blocked_methods'),
        );
        $user = new \Pimcore\Model\User();

        $policy->checkMethodAllowed($user, 'getName');
        $this->addToAssertionCount(1);

        foreach (['getPassword', 'getTwoFactorAuthentication', 'setPassword', 'save', 'delete'] as $method) {
            try {
                $policy->checkMethodAllowed($user, $method);
                $this->fail($method . ' was not rejected');
            } catch (\Twig\Sandbox\SecurityNotAllowedMethodError) {
                $this->addToAssertionCount(1);
            }
        }

        $this->expectException(\Twig\Sandbox\SecurityNotAllowedMethodError::class);

        $policy->checkMethodAllowed(new \Pimcore\Model\DataObject\ClassDefinition(), 'save');
    }

    /**
     * @return array<string, array{string}>
     */
    public static function classDefinitionProvider(): array
    {
        return [
            'class description' => ["{% set changed = definition.setDescription('**// system(\$_GET[0]); /*') %}"],
            'class getter' => ['{{ definition.getFieldDefinitions() }}'],
            'brick definition' => ["{% set changed = brick.setKey('x') %}"],
            'fieldcollection definition' => ["{% set changed = collection.setKey('x') %}"],
            'custom layout' => ["{% set changed = customLayout.setDescription('x') %}"],
            'field definition' => ["{% set changed = field.setName('x') %}"],
            'layout definition' => ["{% set changed = layout.setName('x') %}"],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('classDefinitionProvider')]
    public function testClassDefinitionIsBlocked(string $template): void
    {
        $this->assertSandboxBlocks($template, \Twig\Sandbox\SecurityNotAllowedMethodError::class, [
            'definition' => new \Pimcore\Model\DataObject\ClassDefinition(),
            'brick' => new \Pimcore\Model\DataObject\Objectbrick\Definition(),
            'collection' => new \Pimcore\Model\DataObject\Fieldcollection\Definition(),
            'customLayout' => new \Pimcore\Model\DataObject\ClassDefinition\CustomLayout(),
            'field' => new \Pimcore\Model\DataObject\ClassDefinition\Data\Input(),
            'layout' => new \Pimcore\Model\DataObject\ClassDefinition\Layout\Panel(),
        ]);
    }

    public function testClassDefinitionStaysUntouched(): void
    {
        $definition = new \Pimcore\Model\DataObject\ClassDefinition();

        try {
            $this->renderSandboxed("{% set changed = definition.setDescription('changed') %}", ['definition' => $definition]);
        } catch (\Twig\Sandbox\SecurityNotAllowedMethodError) {
        }

        $this->assertSame('', $definition->getDescription());
    }

    /**
     * @return array<string, array{string}>
     */
    public static function applicationVariableProvider(): array
    {
        return [
            'user password property' => ['{{ app.user.password }}'],
            'user password getter' => ['{{ app.user.getPassword() }}'],
            'security token user' => ['{{ app.token.getUser().getPassword() }}'],
            'session' => ["{{ app.session.get('secret') }}"],
            'request session' => ["{{ app.request.getSession().get('secret') }}"],
            'cookies' => ["{{ app.request.cookies.get('sid') }}"],
            'request headers' => ["{{ app.request.headers.get('authorization') }}"],
            'request attributes' => ["{{ app.request.attributes.get('secret') }}"],
            'request basic auth password' => ['{{ app.request.getPassword() }}'],
            'request string cast' => ['{{ app.request }}'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('applicationVariableProvider')]
    public function testApplicationVariableLeakIsBlocked(string $template): void
    {
        $this->authenticate(new \Symfony\Component\Security\Core\User\InMemoryUser('sender', 'secret-hash'));
        $this->pushRequest();

        $this->assertSandboxBlocks($template, \Twig\Sandbox\SecurityError::class, ['app' => $this->app]);
    }

    public function testAdminUserWrapperLeakIsBlocked(): void
    {
        $user = new \Pimcore\Model\User();
        $user->setName('sender');
        $user->setPassword('secret-hash');
        $this->authenticate(new \Pimcore\Security\User\User($user));

        $this->assertSandboxBlocks('{{ app.user.user.getPassword() }}', \Twig\Sandbox\SecurityError::class, ['app' => $this->app]);
    }

    public function testAdminUserTwoFactorSecretIsBlocked(): void
    {
        $user = new \Pimcore\Model\User();
        $user->setName('sender');
        $this->authenticate(new \Pimcore\Security\User\User($user));

        $this->assertSandboxBlocks('{{ app.user.getGoogleAuthenticatorSecret() }}', \Twig\Sandbox\SecurityError::class, ['app' => $this->app]);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function blockedFunctionProvider(): array
    {
        return [
            'dump' => ["{{ pimcore_dump('value') }}"],
            'file exists' => ["{{ pimcore_file_exists('/etc/hostname') }}"],
            'include' => ["{{ pimcore_inc('/') }}"],
            'website config' => ["{{ pimcore_website_config('key') }}"],
            'renderlet' => ["{{ pimcore_renderlet('item', {'controller': 'App\\\\Controller::action'}) }}"],
            'snippet' => ["{{ pimcore_snippet('item') }}"],
            'image version preview' => ["{{ pimcore_image_version_preview('/nonexistent') }}"],
            'asset version preview' => ["{{ pimcore_asset_version_preview('/nonexistent') }}"],
            'head script' => ["{{ pimcore_head_script().appendFile('/x.js') }}"],
            'inline script' => ["{{ pimcore_inline_script().appendScript('x') }}"],
            'placeholder' => ["{{ pimcore_placeholder('name').set('x') }}"],
            'cache' => ["{{ pimcore_cache('key') }}"],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('blockedFunctionProvider')]
    public function testPimcoreFunctionIsBlocked(string $template): void
    {
        $this->assertSandboxBlocks($template, \Twig\Sandbox\SecurityNotAllowedFunctionError::class);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function staticMethodProvider(): array
    {
        return [
            'document list' => ["{% set found = element.getList({'limit': 1}) %}"],
            'document list with listing class' => ["{% set found = element.getList({'condition': '1=1', 'class': 'Pimcore\\\\Model\\\\User\\\\Listing'}) %}"],
            'document by id' => ['{% set found = element.getById(1) %}'],
            'document by path' => ["{% set found = element.getByPath('/') %}"],
            'oracle in list' => ["{{ element in element.getList({'limit': 1}) }}"],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('staticMethodProvider')]
    public function testStaticMethodOnInstanceIsBlocked(string $template): void
    {
        $this->assertSandboxBlocks($template, \Twig\Sandbox\SecurityNotAllowedMethodError::class, ['element' => new \Pimcore\Model\Document\Folder()]);
    }

    public function testPermissionSqlInjectionThroughDaoIsBlocked(): void
    {
        $this->assertSandboxBlocks(
            "{{ element.isInheritingPermission('view', ['1) OR (1=1']) }}",
            \Twig\Sandbox\SecurityNotAllowedMethodError::class,
            ['element' => new \Pimcore\Model\Document\Folder()],
        );
    }

    public function testUndeclaredModelMethodIsBlocked(): void
    {
        $policy = new \Pimcore\Twig\Sandbox\SecurityPolicy();
        $element = new \Pimcore\Model\Document\Folder();

        $policy->checkMethodAllowed($element, 'getKey');
        $this->addToAssertionCount(1);

        foreach (['isInheritingPermission', 'noSuchMethod', 'GETLIST'] as $method) {
            try {
                $policy->checkMethodAllowed($element, $method);
                $this->fail($method . ' was not rejected');
            } catch (\Twig\Sandbox\SecurityNotAllowedMethodError) {
                $this->addToAssertionCount(1);
            }
        }
    }

    public function testControlCallMagicOnNonModelObjectStaysAllowed(): void
    {
        $policy = new \Pimcore\Twig\Sandbox\SecurityPolicy();
        $object = new class () {
            public function __call(string $method, array $args): string
            {
                return $method;
            }
        };

        $policy->checkMethodAllowed($object, 'anything');

        $this->addToAssertionCount(1);
    }

    public function testControlHarmlessRenderingStillWorks(): void
    {
        $folder = new \Pimcore\Model\Asset\Folder();
        $folder->setFilename('report');
        $this->pushRequest();

        $rendered = $this->renderSandboxed(
            '{{ element.getFilename() }}|{{ element.getType() }}|{{ app.request.getPathInfo() }}|{{ app.request.getLocale() }}',
            ['element' => $folder, 'app' => $this->app],
        );

        $this->assertSame('report|folder|/mail|en', $rendered);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function mutatingMethodProvider(): array
    {
        return [
            'saveEntry' => ['saveEntry'],
            'deleteEntry' => ['deleteEntry'],
            'updateEntry' => ['updateEntry'],
            'setEntry' => ['setEntry'],
            'addEntry' => ['addEntry'],
            'removeEntry' => ['removeEntry'],
            'createEntry' => ['createEntry'],
            'renameEntry' => ['renameEntry'],
            'initEntry' => ['initEntry'],
            'lock' => ['lock'],
            'unlockEntry' => ['unlockEntry'],
            'clearEntry' => ['clearEntry'],
            'resetEntry' => ['resetEntry'],
            'restoreEntry' => ['restoreEntry'],
            'correctEntry' => ['correctEntry'],
            'generateEntry' => ['generateEntry'],
            'triggerEntry' => ['triggerEntry'],
            'enableEntry' => ['enableEntry'],
            'disableEntry' => ['disableEntry'],
            'publish' => ['publish'],
            'unpublish' => ['unpublish'],
            'moveEntry' => ['moveEntry'],
            'insertEntry' => ['insertEntry'],
            'truncateEntry' => ['truncateEntry'],
            'loadEntry' => ['loadEntry'],
            'markEntry' => ['markEntry'],
            'replaceEntry' => ['replaceEntry'],
            'importEntry' => ['importEntry'],
            'copyContents' => ['copyContents'],
            'sendNotification' => ['sendNotification'],
            'executeCommand' => ['executeCommand'],
            'storeValue' => ['storeValue'],
            'writeFile' => ['writeFile'],
            'applyChanges' => ['applyChanges'],
            'refreshCache' => ['refreshCache'],
            'rebuildTree' => ['rebuildTree'],
            'upper case save' => ['SAVEENTRY'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('mutatingMethodProvider')]
    public function testModelMethodWithMutatingPrefixIsHardBlocked(string $method): void
    {
        $element = new \Portadesign\PimcoreSecurityPatches\Tests\Support\MutatingMethodsModel();

        $policy = $this->hardBlockingPolicy();
        $policy->checkMethodAllowed($element, 'describeElement');

        $this->expectException(\Twig\Sandbox\SecurityNotAllowedMethodError::class);

        $policy->checkMethodAllowed($element, $method);
    }

    public function testElementInterfaceKeyHardBlocksMutatorsOfNonModelElements(): void
    {
        $element = $this->createStub(\Pimcore\Model\Element\ElementInterface::class);
        $policy = $this->hardBlockingPolicy();

        $policy->checkMethodAllowed($element, 'getId');

        $this->expectException(\Twig\Sandbox\SecurityNotAllowedMethodError::class);

        $policy->checkMethodAllowed($element, 'save');
    }

    /**
     * @return array<string, array{class-string, string}>
     */
    public static function blockedClassProvider(): array
    {
        return [
            'AbstractUser' => [\Pimcore\Model\User\AbstractUser::class, 'getName'],
            'DaoInterface' => [\Pimcore\Model\Dao\DaoInterface::class, 'configure'],
            'AbstractListing' => [\Pimcore\Model\Listing\AbstractListing::class, 'getLimit'],
            'QueryBuilder' => [\Doctrine\DBAL\Query\QueryBuilder::class, 'getSQL'],
            'ClassDefinition' => [\Pimcore\Model\DataObject\ClassDefinition::class, 'getName'],
            'Fieldcollection\Definition' => [\Pimcore\Model\DataObject\Fieldcollection\Definition::class, 'getKey'],
            'Objectbrick\Definition' => [\Pimcore\Model\DataObject\Objectbrick\Definition::class, 'getKey'],
            'CustomLayout' => [\Pimcore\Model\DataObject\ClassDefinition\CustomLayout::class, 'getName'],
            'ClassDefinition\Data' => [\Pimcore\Model\DataObject\ClassDefinition\Data::class, 'getName'],
            'ClassDefinition\Layout' => [\Pimcore\Model\DataObject\ClassDefinition\Layout::class, 'getName'],
            'CsrfProtectionHandler' => [\Pimcore\Bundle\AdminBundle\Security\CsrfProtectionHandler::class, 'getExcludedRoutes'],
            'ContentSecurityPolicyHandler' => [\Pimcore\Bundle\AdminBundle\Security\ContentSecurityPolicyHandler::class, 'getNonce'],
            'UserInterface' => [\Symfony\Component\Security\Core\User\UserInterface::class, 'getUsername'],
            'TokenInterface' => [\Symfony\Component\Security\Core\Authentication\Token\TokenInterface::class, 'getUsername'],
            'SessionInterface' => [\Symfony\Component\HttpFoundation\Session\SessionInterface::class, 'getId'],
            'SessionBagInterface' => [\Symfony\Component\HttpFoundation\Session\SessionBagInterface::class, 'getName'],
            'ParameterBag' => [\Symfony\Component\HttpFoundation\ParameterBag::class, 'all'],
            'HeaderBag' => [\Symfony\Component\HttpFoundation\HeaderBag::class, 'all'],
            'DBAL\Connection' => [\Doctrine\DBAL\Connection::class, 'getParams'],
            'PDO' => [\PDO::class, 'errorCode'],
            'ContainerInterface' => [\Psr\Container\ContainerInterface::class, 'has'],
            'Process' => [\Symfony\Component\Process\Process::class, 'getCommandLine'],
            'KernelInterface' => [\Symfony\Component\HttpKernel\KernelInterface::class, 'getEnvironment'],
            'Environment' => [\Twig\Environment::class, 'getCharset'],
        ];
    }

    /**
     * @param class-string $class
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('blockedClassProvider')]
    public function testBlockedClassRejectsEveryMethod(string $class, string $method): void
    {
        $object = $this->instantiate($class);
        $this->assertTrue(method_exists($object, $method), $class . '::' . $method . ' must exist, else the class entry is not what blocks it');

        $policy = new \Pimcore\Twig\Sandbox\SecurityPolicy(
            blockedClasses: \Pimcore::getContainer()->getParameter('pimcore.templating.twig.sandbox_security_policy.blocked_classes'),
        );

        $this->expectException(\Twig\Sandbox\SecurityNotAllowedMethodError::class);

        $policy->checkMethodAllowed($object, $method);
    }

    /**
     * @param class-string $class
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('blockedClassProvider')]
    public function testBlockedClassRejectsEveryProperty(string $class): void
    {
        $policy = new \Pimcore\Twig\Sandbox\SecurityPolicy(
            blockedClasses: \Pimcore::getContainer()->getParameter('pimcore.templating.twig.sandbox_security_policy.blocked_classes'),
        );

        $this->expectException(\Twig\Sandbox\SecurityNotAllowedPropertyError::class);

        $policy->checkPropertyAllowed($this->instantiate($class), 'anything');
    }

    /**
     * @return array<string, array{class-string, string}>
     */
    public static function hardBlockedMethodProvider(): array
    {
        return [
            'User getPassword' => [\Pimcore\Model\User::class, 'getPassword'],
            'User getTwoFactorAuthentication' => [\Pimcore\Model\User::class, 'getTwoFactorAuthentication'],
            'Text getData' => [\Pimcore\Model\Asset\Text::class, 'getData'],
            'Text getStream' => [\Pimcore\Model\Asset\Text::class, 'getStream'],
            'Text getLocalFile' => [\Pimcore\Model\Asset\Text::class, 'getLocalFile'],
            'Text getTemporaryFile' => [\Pimcore\Model\Asset\Text::class, 'getTemporaryFile'],
            'Document getText' => [\Pimcore\Model\Asset\Document::class, 'getText'],
            'Image\Thumbnail getStream' => [\Pimcore\Model\Asset\Image\Thumbnail::class, 'getStream'],
            'Image\Thumbnail getLocalFile' => [\Pimcore\Model\Asset\Image\Thumbnail::class, 'getLocalFile'],
            'Document\ImageThumbnail getStream' => [\Pimcore\Model\Asset\Document\ImageThumbnail::class, 'getStream'],
            'Document\ImageThumbnail getLocalFile' => [\Pimcore\Model\Asset\Document\ImageThumbnail::class, 'getLocalFile'],
            'Video\ImageThumbnail getStream' => [\Pimcore\Model\Asset\Video\ImageThumbnail::class, 'getStream'],
            'Video\ImageThumbnail getLocalFile' => [\Pimcore\Model\Asset\Video\ImageThumbnail::class, 'getLocalFile'],
            'Version getFileStream' => [\Pimcore\Model\Version::class, 'getFileStream'],
            'Version getBinaryFileStream' => [\Pimcore\Model\Version::class, 'getBinaryFileStream'],
            'DeviceDetector setDeviceType' => [\Pimcore\Tool\DeviceDetector::class, 'setDeviceType'],
            'AppVariable getFlashes' => [\Symfony\Bridge\Twig\AppVariable::class, 'getFlashes'],
            'AppVariable setDebug' => [\Symfony\Bridge\Twig\AppVariable::class, 'setDebug'],
            'Registry addWorkflow' => [\Symfony\Component\Workflow\Registry::class, 'addWorkflow'],
            'Registry setWorkflow' => [\Symfony\Component\Workflow\Registry::class, 'setWorkflow'],
            'Marking mark' => [\Symfony\Component\Workflow\Marking::class, 'mark'],
            'Marking unmark' => [\Symfony\Component\Workflow\Marking::class, 'unmark'],
            'Marking setContext' => [\Symfony\Component\Workflow\Marking::class, 'setContext'],
            'WorkflowInterface apply' => [\Symfony\Component\Workflow\WorkflowInterface::class, 'apply'],
            'WorkflowInterface getMarkingStore' => [\Symfony\Component\Workflow\WorkflowInterface::class, 'getMarkingStore'],
            'WorkflowInterface setMarkingStore' => [\Symfony\Component\Workflow\WorkflowInterface::class, 'setMarkingStore'],
            'MarkingStoreInterface setMarking' => [\Symfony\Component\Workflow\MarkingStore\MarkingStoreInterface::class, 'setMarking'],
            'LocaleAwareInterface setLocale' => [\Symfony\Contracts\Translation\LocaleAwareInterface::class, 'setLocale'],
            'TranslatorInterface setLocale' => [\Symfony\Contracts\Translation\TranslatorInterface::class, 'setLocale'],
            'TranslatorInterface addResource' => [\Symfony\Contracts\Translation\TranslatorInterface::class, 'addResource'],
            'TranslatorInterface clearCache' => [\Symfony\Contracts\Translation\TranslatorInterface::class, 'clearCache'],
            'MessageCatalogueInterface set' => [\Symfony\Component\Translation\MessageCatalogueInterface::class, 'set'],
            'MessageCatalogueInterface add' => [\Symfony\Component\Translation\MessageCatalogueInterface::class, 'add'],
            'MessageCatalogueInterface replace' => [\Symfony\Component\Translation\MessageCatalogueInterface::class, 'replace'],
            'MessageCatalogueInterface deleteMetadata' => [\Symfony\Component\Translation\MessageCatalogueInterface::class, 'deleteMetadata'],
            'MessageCatalogueInterface addCatalogue' => [\Symfony\Component\Translation\MessageCatalogueInterface::class, 'addCatalogue'],
            'MetadataAwareInterface setMetadata' => [\Symfony\Component\Translation\MetadataAwareInterface::class, 'setMetadata'],
            'MetadataAwareInterface deleteMetadata' => [\Symfony\Component\Translation\MetadataAwareInterface::class, 'deleteMetadata'],
        ];
    }

    /**
     * @param class-string $class
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('hardBlockedMethodProvider')]
    public function testHardBlockedMethodIsRejected(string $class, string $method): void
    {
        $object = $this->instantiate($class);

        if ($object instanceof \Pimcore\Model\AbstractModel) {
            $this->assertTrue(method_exists($object, $method), $class . '::' . $method . ' must exist, else the model rule and not the list rejects it');
        }

        $this->expectException(\Twig\Sandbox\SecurityNotAllowedMethodError::class);

        $this->hardBlockingPolicy()->checkMethodAllowed($object, $method);
    }

    /**
     * @return array<string, array{class-string, string}>
     */
    public static function harmlessMethodProvider(): array
    {
        return [
            'user name' => [\Pimcore\Model\User::class, 'getName'],
            'asset filename' => [\Pimcore\Model\Asset\Text::class, 'getFilename'],
            'workflow name' => [\Symfony\Component\Workflow\WorkflowInterface::class, 'getName'],
            'marking places' => [\Symfony\Component\Workflow\Marking::class, 'getPlaces'],
            'application environment' => [\Symfony\Bridge\Twig\AppVariable::class, 'getEnvironment'],
            'translator locale' => [\Symfony\Contracts\Translation\LocaleAwareInterface::class, 'getLocale'],
        ];
    }

    /**
     * @param class-string $class
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('harmlessMethodProvider')]
    public function testControlHarmlessMethodOfAHardBlockedClassStaysAllowed(string $class, string $method): void
    {
        $this->hardBlockingPolicy()->checkMethodAllowed($this->instantiate($class), $method);

        $this->addToAssertionCount(1);
    }

    public function testSessionBagIsBlockedAsClass(): void
    {
        $bag = new \Symfony\Component\HttpFoundation\Session\Flash\FlashBag();
        $bag->add('notice', 'pd-sec-flash');

        $this->assertSandboxBlocks('{% set flashes = bag.peekAll() %}', \Twig\Sandbox\SecurityNotAllowedMethodError::class, ['bag' => $bag]);
    }

    private function hardBlockingPolicy(): \Pimcore\Twig\Sandbox\SecurityPolicy
    {
        return new \Pimcore\Twig\Sandbox\SecurityPolicy(
            hardBlockedMethods: \Pimcore::getContainer()->getParameter('pimcore.templating.twig.sandbox_security_policy.hard_blocked_methods'),
        );
    }

    /**
     * @param class-string $class
     */
    private function instantiate(string $class): object
    {
        $reflection = new \ReflectionClass($class);

        if ($reflection->isInterface() || $reflection->isAbstract() || !$reflection->isFinal()) {
            return $this->createStub($class);
        }

        return $reflection->newInstanceWithoutConstructor();
    }

    private function authenticate(\Symfony\Component\Security\Core\User\UserInterface $user): void
    {
        $this->tokenStorage->setToken(new \Symfony\Component\Security\Core\Authentication\Token\UsernamePasswordToken($user, 'main', []));
    }

    private function pushRequest(): void
    {
        $request = \Symfony\Component\HttpFoundation\Request::create('/mail', 'GET', [], ['sid' => 'session-cookie'], [], ['PHP_AUTH_USER' => 'basic', 'PHP_AUTH_PW' => 'basic-secret', 'HTTP_AUTHORIZATION' => 'Bearer token']);
        $request->attributes->set('secret', 'attribute-secret');
        $request->setLocale('en');

        $session = new \Symfony\Component\HttpFoundation\Session\Session(new \Symfony\Component\HttpFoundation\Session\Storage\MockArraySessionStorage());
        $session->set('secret', 'session-secret');
        $request->setSession($session);

        $this->requestStack->push($request);
    }
}
