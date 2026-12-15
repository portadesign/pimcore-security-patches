<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests;

#[\PHPUnit\Framework\Attributes\Group('CVE-2026-134029')]
#[\PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses]
final class MailCssFetchTest extends \PHPUnit\Framework\TestCase
{
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\AdminActionProbe;
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\AdminUserSession;
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\HostResidueGuard;
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\HttpCanary;
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\MailCapture;

    private const USERNAME = 'pd-sec-mailcss-user';

    private const DOCUMENT_KEY = 'pd-sec-mailcss-doc';

    private const EXPECTED_STYLE = '/style="[^"]*123456/';

    private const FIXTURE_DOMAIN = 'mailcss.example.test';

    private string $domain = '';

    /**
     * @var array<string, mixed>|null
     */
    private ?array $originalGeneral = null;

    private string $fixtureName = '';

    private string $fixtureDirectory = '';

    private string $outsideFile = '';

    private string $linkedDirectory = '';

    private ?\Pimcore\Model\Document\Folder $folder = null;

    private ?\Pimcore\Model\Site $site = null;

    private bool $requestPushed = false;

    private int $highestLogIdBefore = 0;

    protected function setUp(): void
    {
        $this->highestLogIdBefore = (int) \Pimcore\Db::get()->fetchOne('SELECT COALESCE(MAX(id), 0) FROM email_log');
        $this->originalGeneral = \Pimcore\Config::getSystemConfiguration('general');
        $this->domain = (string) ($this->originalGeneral['domain'] ?? '');
        if ('' === $this->domain) {
            $this->domain = self::FIXTURE_DOMAIN;
            \Pimcore\Config::setSystemConfiguration(array_merge($this->originalGeneral ?? [], ['domain' => $this->domain]), 'general');
        }
        $this->createFixtures();
        $this->removeDocuments();
        $this->authenticate($this->createBackendUser(self::USERNAME, ['emails']));
        $this->startCapturingMails();
        $this->startHttpCanary();
    }

    protected function tearDown(): void
    {
        if ($this->requestPushed) {
            \Pimcore::getContainer()->get('request_stack')->pop();
            $this->requestPushed = false;
        }

        $this->stopHttpCanary();
        $this->stopCapturingMails();
        $this->authenticate(null);
        $this->deleteUserByName(self::USERNAME);
        $this->removeDocuments();
        $this->removeFixtures();
        \Pimcore\Config::setSystemConfiguration($this->originalGeneral, 'general');

        foreach (\Pimcore\Db::get()->fetchFirstColumn('SELECT id FROM email_log WHERE id > ?', [$this->highestLogIdBefore]) as $id) {
            \Pimcore\Model\Tool\Email\Log::getById((int) $id)?->delete();
        }
    }

    /**
     * @return array<string, array{list<string>}>
     */
    public static function foreignLinkProvider(): array
    {
        return [
            'cloud metadata' => [['http://169.254.169.254/latest/meta-data/']],
            'loopback service port' => [['http://127.0.0.1:6379/']],
            'private 10/8' => [['http://10.0.0.5/a.css']],
            'private 192.168/16' => [['http://192.168.1.1/a.css']],
            'private 172.16/12' => [['http://172.16.0.1/a.css']],
            'public host over https' => [['https://evil.example.test/a.css']],
            'ipv6 loopback' => [['http://[::1]/a.css']],
            'ipv4 mapped ipv6 metadata' => [['http://[::ffff:169.254.169.254]/']],
            'decimal ip' => [['http://2130706433/']],
            'octal ip' => [['http://0177.0.0.1/']],
            'hex short ip' => [['http://0x7f.1/']],
            'internal name' => [['http://metadata.internal.test/']],
            'redirecting host' => [['http://foreign.test/redirect']],
            'own host as userinfo' => [['http://{D}@169.254.169.254/']],
            'own host as subdomain prefix' => [['http://{D}.evil.test/x.css']],
            'own host as name prefix' => [['http://{D}-backup/x.css']],
            'trailing space inside quotes' => [['http://169.254.169.254/ ']],
            'trailing tab inside quotes' => [["http://169.254.169.254/\t"]],
            'several links in one body' => [['http://169.254.169.254/a.css', 'http://10.0.0.5/b.css', 'https://evil.example.test/c.css']],
        ];
    }

    /**
     * @return array<string, array{list<string>}>
     */
    public static function unreachableLinkProvider(): array
    {
        return [
            'uppercase scheme' => [['HTTP://127.0.0.1/a.css']],
            'mixed case https scheme' => [['hTtPs://10.0.0.5/']],
            'leading space' => [[' http://127.0.0.1/a.css']],
            'numeric entity colon' => [['http&#58;//127.0.0.1/']],
            'numeric entity first letter' => [['&#104;ttp://127.0.0.1/']],
            'scheme relative' => [['//127.0.0.1/a.css']],
            'file scheme' => [['file:///etc/passwd.css']],
            'php filter' => [['php://filter/resource=/etc/passwd.css']],
            'data uri' => [['data:text/css,.probe{color:#654321}']],
            'ftp' => [['ftp://10.0.0.5/a.css']],
        ];
    }

    /**
     * @return array<string, array{string}>
     */
    public static function entryPointProvider(): array
    {
        return ['admin test send' => ['admin'], 'mail send' => ['mail']];
    }

    /**
     * @return array<string, array{list<string>, string}>
     */
    public static function foreignLinkAtEntryPointProvider(): array
    {
        return self::crossWithEntryPoints(self::foreignLinkProvider());
    }

    /**
     * @return array<string, array{list<string>, string}>
     */
    public static function unreachableLinkAtEntryPointProvider(): array
    {
        return self::crossWithEntryPoints(self::unreachableLinkProvider());
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('foreignLinkAtEntryPointProvider')]
    public function testForeignStylesheetIsNeverRequested(array $hrefs, string $entryPoint): void
    {
        $hrefs = $this->resolveHrefs($hrefs);

        $html = $this->deliver($this->body($hrefs), $entryPoint);

        $this->assertLinksStayWithoutRequests($html, self::linksLeftAfterDelivery(entryPoint: $entryPoint, links: count($hrefs)));
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('unreachableLinkAtEntryPointProvider')]
    public function testUnfetchableSchemesAndSpellingsStayInTheMail(array $hrefs, string $entryPoint): void
    {
        $html = $this->deliver($this->body($hrefs), $entryPoint);

        $this->assertLinksStayWithoutRequests($html, self::linksLeftAfterDelivery(entryPoint: $entryPoint, links: count($hrefs)));
    }

    public function testStylesheetInRenderedDocumentParameterIsNeverRequested(): void
    {
        $document = $this->createEmailDocument(parentId: 1, key: self::DOCUMENT_KEY, controller: \Portadesign\PimcoreSecurityPatches\Tests\Support\MailProbeController::class . '::renderAction');
        $link = '<link rel="stylesheet" href="http://169.254.169.254/">';

        $response = $this->controller()->sendTestEmailAction(\Symfony\Component\HttpFoundation\Request::create(
            uri: '/admin/email/send-test-email',
            method: 'POST',
            parameters: [
                'emailType' => 'document',
                'documentPath' => $document->getFullPath(),
                'mailParamaters' => json_encode([['key' => 'firstname', 'value' => $link]], JSON_THROW_ON_ERROR),
                'to' => 'recipient@example.test',
                'subject' => 'subject',
            ],
        ));

        $this->assertSame(200, $response->getStatusCode());
        $this->assertCount(1, $this->sentMails);
        $this->assertStringContainsString('Raw <link', $this->sentMails[0]['html']);
        $this->assertSame([], $this->canaryRequests());
    }

    public function testResendOfLoggedBodyWithForeignLinkMakesNoRequest(): void
    {
        $log = new \Pimcore\Model\Tool\Email\Log();
        $log->setSubject('subject');
        $log->setSentDate(time());
        $log->setFrom('sender@example.test');
        $log->setTo('original-recipient@example.test');
        $log->setParams([]);
        $log->setBodyHtml($this->body(['http://127.0.0.1/a.css']));
        $log->setBodyText('text');
        $log->save();

        $response = $this->controller()->resendEmailAction(\Symfony\Component\HttpFoundation\Request::create(
            uri: '/admin/email/resend-email',
            method: 'POST',
            parameters: ['id' => $log->getId()],
        ));

        $this->assertSame(200, $response->getStatusCode());
        $this->assertCount(1, $this->sentMails);
        $this->assertSame([], $this->canaryRequests());
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('entryPointProvider')]
    public function testEmptyHrefRaisesNoWarning(string $entryPoint): void
    {
        $errors = [];
        set_error_handler(static function (int $level, string $message) use (&$errors): bool {
            $errors[] = $message;

            return true;
        }, E_ALL & ~E_DEPRECATED & ~E_USER_DEPRECATED);

        try {
            $html = $this->deliver($this->body(['']), $entryPoint);
        } finally {
            restore_error_handler();
        }

        $this->assertSame([], $errors);
        $this->assertSame([], $this->canaryRequests());
        $this->assertSame(self::linksLeftAfterDelivery(entryPoint: $entryPoint, links: 1), substr_count($html, '<link'));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function ownStylesheetProvider(): array
    {
        return [
            'root relative' => ['/{W}/probe.css'],
            'own host http' => ['http://{D}/{W}/probe.css'],
            'own host uppercase scheme with port' => ['HTTPS://{D}:8443/{W}/probe.css'],
            'own host scheme relative' => ['//{D}/{W}/probe.css'],
            'own host with query string' => ['http://{D}/{W}/probe.css?v=1'],
            'root relative with query string' => ['/{W}/probe.css?v=1'],
            'own host in uppercase' => ['http://{DU}/{W}/probe.css'],
            'own host with trailing dot' => ['http://{D}./{W}/probe.css'],
            'own host with inner space' => ['http://{D} /{W}/probe.css'],
            'directory symlinked out of the web root' => ['/{W}/linked/probe.css'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('ownStylesheetProvider')]
    public function testStylesheetOfTheOwnWebRootIsStillEmbedded(string $href): void
    {
        $html = $this->deliver($this->body([$this->resolveFixture($href)]), 'mail');

        $this->assertMatchesRegularExpression(self::EXPECTED_STYLE, $html);
        $this->assertSame(0, substr_count($html, '<link'));
        $this->assertSame([], $this->canaryRequests());
    }

    public function testRelativeStylesheetOfADocumentIsStillEmbedded(): void
    {
        $this->folder = new \Pimcore\Model\Document\Folder();
        $this->folder->setParentId(1);
        $this->folder->setKey($this->fixtureName);
        $this->folder->save();
        $document = $this->createEmailDocument(parentId: $this->folder->getId(), key: 'mail', controller: null);

        $mail = new \Pimcore\Mail();
        $mail->addTo('recipient@example.test');
        $mail->subject('subject');
        $mail->setDocument($document);
        $mail->html($this->body(['../probe.css']));
        $mail->send();

        $this->assertCount(1, $this->sentMails);
        $this->assertMatchesRegularExpression(self::EXPECTED_STYLE, $this->sentMails[0]['html']);
        $this->assertSame(0, substr_count($this->sentMails[0]['html'], '<link'));
        $this->assertSame([], $this->canaryRequests());
    }

    /**
     * @return array<string, array{string}>
     */
    public static function unembeddableOwnStylesheetProvider(): array
    {
        return [
            'missing file' => ['/{W}/missing.css'],
            'not a css file' => ['/{W}/note.txt'],
            'uppercase extension' => ['/{W}/upper.CSS'],
            'own host as userinfo name' => ['http://u@{D}/{W}/probe.css'],
            'own host with userinfo and password' => ['http://u:p@{D}/{W}/probe.css'],
            'scheme without host' => ['http:/{W}/probe.css'],
            'txt behind query marker' => ['/{W}/note.txt?.css'],
            'txt behind fragment marker' => ['/{W}/note.txt#.css'],
            'php behind query marker' => ['/{W}/index.php?.css'],
            'php behind fragment marker' => ['/{W}/index.php#.css'],
            'txt behind query marker on own host' => ['http://{D}/{W}/note.txt?.css'],
            'directory named like a stylesheet' => ['/{W}/dir.css'],
            'directory named like a stylesheet on own host' => ['http://{D}/{W}/dir.css'],
            'defence in depth: traversal out of the web root' => ['/../{O}'],
            'defence in depth: traversal out of the web root on own host' => ['http://{D}/../{O}'],
            'defence in depth: traversal below the fixture directory' => ['/{W}/../../{O}'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('unembeddableOwnStylesheetProvider')]
    public function testOwnLinkThatIsNoStylesheetInTheWebRootStaysInTheMail(string $href): void
    {
        $errors = [];
        set_error_handler(static function (int $level, string $message) use (&$errors): bool {
            $errors[] = $message;

            return true;
        }, E_ALL & ~E_DEPRECATED & ~E_USER_DEPRECATED);

        try {
            $html = $this->deliver($this->body([$this->resolveFixture($href)]), 'mail');
        } finally {
            restore_error_handler();
        }

        $this->assertSame([], $errors);
        $this->assertDoesNotMatchRegularExpression('/style="[^"]*(123456|abcdef|bada55|c0ffee|facade)/', $html);
        $this->assertSame(1, substr_count($html, '<link'));
        $this->assertSame([], $this->canaryRequests());
    }

    /**
     * @return array<string, array{string}>
     */
    public static function siteDomainProvider(): array
    {
        return [
            'site main domain' => ['http://{SM}/{W}/probe.css'],
            'site extra domain' => ['http://{SE}/{W}/probe.css'],
            'site extra domain in uppercase with trailing dot' => ['HTTP://{SEU}./{W}/probe.css'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('siteDomainProvider')]
    public function testDomainOfTheSiteOfTheDocumentIsOwnHost(string $href): void
    {
        $document = $this->createSiteDocument();

        $html = $this->deliverForDocument($this->body([$this->resolveFixture($href)]), $document);

        $this->assertMatchesRegularExpression(self::EXPECTED_STYLE, $html);
        $this->assertSame(0, substr_count($html, '<link'));
        $this->assertSame([], $this->canaryRequests());
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('siteDomainProvider')]
    public function testDomainOfASiteIsForeignWithoutADocumentInThatSite(string $href): void
    {
        $this->createSiteDocument();

        $html = $this->deliver($this->body([$this->resolveFixture($href)]), 'mail');

        $this->assertLinksStayWithoutRequests($html, links: 1);
        $this->assertDoesNotMatchRegularExpression(self::EXPECTED_STYLE, $html);
    }

    public function testSystemDomainAndRequestHostAreBothOwnWhenTheyDiffer(): void
    {
        \Pimcore::getContainer()->get('request_stack')->push(\Symfony\Component\HttpFoundation\Request::create('http://request-host.example.test/'));
        $this->requestPushed = true;
        $this->assertSame('http://request-host.example.test', \Pimcore\Tool::getHostUrl());

        $html = $this->deliver($this->body([
            $this->resolveFixture('http://{D}/{W}/probe.css'),
            $this->resolveFixture('http://request-host.example.test/{W}/probe.css'),
        ]), 'mail');

        $this->assertMatchesRegularExpression(self::EXPECTED_STYLE, $html);
        $this->assertSame(0, substr_count($html, '<link'));
        $this->assertSame([], $this->canaryRequests());
    }

    private function createSiteDocument(): \Pimcore\Model\Document\Email
    {
        $root = new \Pimcore\Model\Document\Folder();
        $root->setParentId(1);
        $root->setKey($this->fixtureName . '-site');
        $root->save();

        $this->site = \Pimcore\Model\Site::create([
            'rootId' => $root->getId(),
            'mainDomain' => $this->fixtureName . '-main.example.test',
            'domains' => [$this->fixtureName . '-extra.example.test'],
        ]);
        $this->site->save();

        return $this->createEmailDocument(parentId: $root->getId(), key: 'mail', controller: null);
    }

    private function deliverForDocument(string $html, \Pimcore\Model\Document\Email $document): string
    {
        $mail = new \Pimcore\Mail();
        $mail->addTo('recipient@example.test');
        $mail->subject('subject');
        $mail->setDocument($document);
        $mail->html($html);
        $mail->send();

        $this->assertCount(1, $this->sentMails);

        return $this->sentMails[0]['html'];
    }

    private function deliver(string $html, string $entryPoint): string
    {
        if ('admin' === $entryPoint) {
            $response = $this->controller()->sendTestEmailAction(\Symfony\Component\HttpFoundation\Request::create(
                uri: '/admin/email/send-test-email',
                method: 'POST',
                parameters: ['emailType' => 'html', 'content' => $html, 'to' => 'recipient@example.test', 'subject' => 'subject'],
            ));
            $this->assertSame(200, $response->getStatusCode());
        } else {
            $mail = new \Pimcore\Mail();
            $mail->addTo('recipient@example.test');
            $mail->subject('subject');
            $mail->html($html);
            $mail->send();
        }

        $this->assertCount(1, $this->sentMails);

        return $this->sentMails[0]['html'];
    }

    private static function linksLeftAfterDelivery(string $entryPoint, int $links): int
    {
        return 'admin' === $entryPoint ? 0 : $links;
    }

    private function assertLinksStayWithoutRequests(string $html, int $links): void
    {
        $this->assertSame([], $this->canaryRequests());
        $this->assertSame($links, substr_count($html, '<link'));
        $this->assertDoesNotMatchRegularExpression('/style="[^"]*654321/', $html);
        $this->assertStringNotContainsString('root:', $html);
    }

    /**
     * @param list<string> $hrefs
     */
    private function body(array $hrefs): string
    {
        $links = '';

        foreach ($hrefs as $href) {
            $links .= '<link rel="stylesheet" href="' . $href . '">';
        }

        return '<html><head>' . $links . '</head><body><p class="probe">x</p></body></html>';
    }

    /**
     * @param list<string> $hrefs
     *
     * @return list<string>
     */
    private function resolveHrefs(array $hrefs): array
    {
        return array_map(fn (string $href): string => str_replace('{D}', $this->domain, $href), $hrefs);
    }

    private function resolveFixture(string $href): string
    {
        return str_replace(['{SEU}', '{SM}', '{SE}', '{DU}', '{D}', '{W}', '{O}'], [strtoupper($this->fixtureName) . '-EXTRA.EXAMPLE.TEST', $this->fixtureName . '-main.example.test', $this->fixtureName . '-extra.example.test', strtoupper($this->domain), $this->domain, $this->fixtureName, basename($this->outsideFile)], $href);
    }

    /**
     * @param array<string, array{list<string>}> $rows
     *
     * @return array<string, array{list<string>, string}>
     */
    private static function crossWithEntryPoints(array $rows): array
    {
        $crossed = [];

        foreach ($rows as $name => [$hrefs]) {
            foreach (['admin', 'mail'] as $entryPoint) {
                $crossed[$name . ' via ' . $entryPoint] = [$hrefs, $entryPoint];
            }
        }

        return $crossed;
    }

    private function createFixtures(): void
    {
        $this->fixtureName = 'cve-2026-134029-' . bin2hex(random_bytes(4));
        $this->fixtureDirectory = PIMCORE_WEB_ROOT . '/' . $this->fixtureName;
        $this->outsideFile = dirname(PIMCORE_WEB_ROOT) . '/' . $this->fixtureName . '-outside.css';
        $this->linkedDirectory = dirname(PIMCORE_WEB_ROOT) . '/' . $this->fixtureName . '-linked';

        mkdir($this->fixtureDirectory);
        mkdir($this->fixtureDirectory . '/dir.css');
        file_put_contents($this->fixtureDirectory . '/probe.css', '.probe{color:#123456}');
        file_put_contents($this->fixtureDirectory . '/note.txt', '.probe{color:#bada55}');
        file_put_contents($this->fixtureDirectory . '/upper.CSS', '.probe{color:#facade}');
        file_put_contents($this->fixtureDirectory . '/index.php', '.probe{color:#c0ffee}');
        file_put_contents($this->outsideFile, '.probe{color:#abcdef}');
        mkdir($this->linkedDirectory);
        file_put_contents($this->linkedDirectory . '/probe.css', '.probe{color:#123456}');
        symlink($this->linkedDirectory, $this->fixtureDirectory . '/linked');
    }

    private function removeFixtures(): void
    {
        @unlink($this->fixtureDirectory . '/linked');
        @unlink($this->linkedDirectory . '/probe.css');
        @rmdir($this->linkedDirectory);
        @unlink($this->fixtureDirectory . '/probe.css');
        @unlink($this->fixtureDirectory . '/note.txt');
        @unlink($this->fixtureDirectory . '/upper.CSS');
        @unlink($this->fixtureDirectory . '/index.php');
        @rmdir($this->fixtureDirectory . '/dir.css');
        @rmdir($this->fixtureDirectory);
        @unlink($this->outsideFile);
    }

    private function createEmailDocument(int $parentId, string $key, ?string $controller): \Pimcore\Model\Document\Email
    {
        $document = new \Pimcore\Model\Document\Email();
        $document->setParentId($parentId);
        $document->setKey($key);

        if (null !== $controller) {
            $document->setController($controller);
        }

        $document->setSubject('subject');
        $document->setPublished(true);
        $document->save();

        return $document;
    }

    private function removeDocuments(): void
    {
        $this->site?->delete();
        $this->site = null;

        if ('' !== $this->fixtureName) {
            \Pimcore\Model\Document::getByPath('/' . $this->fixtureName . '-site')?->delete();
        }

        \Pimcore\Model\Document::getByPath('/' . self::DOCUMENT_KEY)?->delete();

        if ('' !== $this->fixtureName) {
            \Pimcore\Model\Document::getByPath('/' . $this->fixtureName)?->delete();
        }
    }

    private function controller(): \Pimcore\Bundle\AdminBundle\Controller\Admin\EmailController
    {
        return $this->adminController(\Pimcore\Bundle\AdminBundle\Controller\Admin\EmailController::class);
    }
}
