<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests;

#[\PHPUnit\Framework\Attributes\Group('PD-2026-002')]
final class EmailLogResendTest extends \PHPUnit\Framework\TestCase
{
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\AdminUserSession;

    private const USERNAME = 'pd-sec-emaillog-user';

    private const SAME = "\0same";

    private const DOCUMENT_KEY = 'pd-sec-emaillog-doc';

    private int $highestLogIdBefore = 0;

    private ?\Pimcore\Model\Tool\Email\Log $log = null;

    private \Pimcore\Model\User $user;

    /**
     * @var list<array{html: string, text: string, subject: string}>
     */
    private array $sentMails = [];

    private ?\Closure $mailListener = null;

    private bool $keepLogging = false;

    protected function setUp(): void
    {
        $this->highestLogIdBefore = (int) \Pimcore\Db::get()->fetchOne('SELECT COALESCE(MAX(id), 0) FROM email_log');

        $this->deleteUserByName(self::USERNAME);
        $this->user = $this->createUser(self::USERNAME, ['emails']);
        $this->authenticate($this->user);

        $this->sentMails = [];
        $this->keepLogging = false;
        $this->mailListener = function (\Pimcore\Event\Model\MailEvent $event): void {
            $mail = $event->getMail();
            $this->sentMails[] = [
                'html' => (string) $mail->getHtmlBody(),
                'text' => (string) $mail->getTextBody(),
                'subject' => (string) $mail->getSubject(),
            ];
            if (!$this->keepLogging) {
                $mail->disableLogging();
            }
            $event->setArguments([]);
        };
        \Pimcore::getEventDispatcher()->addListener(\Pimcore\Event\MailEvents::PRE_SEND, $this->mailListener, 1000);
    }

    protected function tearDown(): void
    {
        if (null !== $this->mailListener) {
            \Pimcore::getEventDispatcher()->removeListener(\Pimcore\Event\MailEvents::PRE_SEND, $this->mailListener);
        }

        $this->authenticate(null);
        $this->log = null;
        foreach ($this->createdLogIds(includeFixture: true) as $id) {
            \Pimcore\Model\Tool\Email\Log::getById($id)?->delete();
        }
        $this->deleteUserByName(self::USERNAME);
        \Pimcore\Model\Document::getByPath('/' . self::DOCUMENT_KEY)?->delete();
    }

    /**
     * @return array<string, array{string}>
     */
    public static function templatePayloadProvider(): array
    {
        return [
            'expression only' => ['pd2026002-resend-{{7*7}}-end'],
            'expression and statement' => ['pd2026002-resend-{{7*7}} {% if 1 %}x{% endif %}-end'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('templatePayloadProvider')]
    public function testResendKeepsTemplateSyntaxOfTheLoggedBodiesLiteral(string $payload): void
    {
        $log = $this->createLog($payload);

        $response = $this->resend(['id' => $log->getId()]);

        $this->assertSame(200, $response->getStatusCode());
        $this->assertSame(
            [['html' => $payload, 'text' => $payload, 'subject' => $payload]],
            $this->sentMails,
        );
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('templatePayloadProvider')]
    public function testResendToNewRecipientLogsTheOriginalBodiesAndSubject(string $payload): void
    {
        $log = $this->createLog($payload);
        $this->keepLogging = true;

        $response = $this->resend(['id' => $log->getId(), 'to' => 'new-recipient@example.test']);

        $this->assertSame(200, $response->getStatusCode());
        $newIds = $this->createdLogIds();
        $this->assertCount(1, $newIds, 'exactly one new log row');
        $newLog = \Pimcore\Model\Tool\Email\Log::getById($newIds[0]);
        $this->assertInstanceOf(\Pimcore\Model\Tool\Email\Log::class, $newLog);
        $this->assertSame(
            ['subject' => $payload, 'html' => $payload, 'text' => $payload],
            ['subject' => $newLog->getSubject(), 'html' => $newLog->getHtmlLog(), 'text' => $newLog->getTextLog()],
        );
    }

    public function testResendOfEntryWithoutStoredTextIsSentHtmlOnly(): void
    {
        $log = $this->createLog('<p>stored html</p>', text: '');

        $this->assertSame(200, $this->resend(['id' => $log->getId()])->getStatusCode());
        $this->assertSame([['html' => '<p>stored html</p>', 'text' => '', 'subject' => '<p>stored html</p>']], $this->sentMails);
    }

    public function testResendOfEntryWithDocumentIdAndNoStoredBodyDoesNotRenderTheDocument(): void
    {
        $document = new \Pimcore\Model\Document\Email();
        $document->setParentId(1);
        $document->setKey(self::DOCUMENT_KEY);
        $document->setPublished(true);
        $document->setSubject('document subject {{ 7 * 7919 }}');
        $document->save();
        $log = $this->createLog('subject', text: '', html: '', documentId: $document->getId());

        $this->assertSame(200, $this->resend(['id' => $log->getId()])->getStatusCode());
        $this->assertSame([['html' => '', 'text' => '', 'subject' => 'subject']], $this->sentMails);
    }

    private function createLog(string $payload, string $text = self::SAME, string $html = self::SAME, ?int $documentId = null): \Pimcore\Model\Tool\Email\Log
    {
        $text = self::SAME === $text ? $payload : $text;
        $html = self::SAME === $html ? $payload : $html;
        $log = new \Pimcore\Model\Tool\Email\Log();
        $log->setSubject($payload);
        $log->setSentDate(time());
        $log->setFrom('sender@example.test');
        $log->setTo('original-recipient@example.test');
        $log->setParams([]);
        $log->setBodyHtml($html);
        $log->setBodyText($text);
        if (null !== $documentId) {
            $log->setDocumentId($documentId);
        }
        $log->save();
        $this->log = $log;

        return $log;
    }

    /**
     * @param array<string, int|string|null> $parameters
     */
    private function resend(array $parameters): \Symfony\Component\HttpFoundation\Response
    {
        return $this->controller()->resendEmailAction(\Symfony\Component\HttpFoundation\Request::create(
            uri: '/admin/email/resend-email',
            method: 'POST',
            parameters: $parameters,
        ));
    }

    /**
     * @return list<int>
     */
    private function createdLogIds(bool $includeFixture = false): array
    {
        $ids = array_map(
            'intval',
            \Pimcore\Db::get()->fetchFirstColumn('SELECT id FROM email_log WHERE id > ? ORDER BY id', [$this->highestLogIdBefore]),
        );

        return $includeFixture || null === $this->log ? $ids : array_values(array_diff($ids, [$this->log->getId()]));
    }

    /**
     * @param list<string> $permissions
     */
    private function createUser(string $name, array $permissions): \Pimcore\Model\User
    {
        $user = \Pimcore\Model\User::create([
            'parentId' => 0,
            'name' => $name,
            'password' => password_hash(bin2hex(random_bytes(16)), PASSWORD_DEFAULT),
            'active' => true,
            'admin' => false,
        ]);
        $user->setPermissions($permissions);
        $user->save();

        return $user;
    }

    private function controller(): \Pimcore\Bundle\AdminBundle\Controller\Admin\EmailController
    {
        $container = \Pimcore::getContainer();

        if ($container->has(\Pimcore\Bundle\AdminBundle\Controller\Admin\EmailController::class)) {
            return $container->get(\Pimcore\Bundle\AdminBundle\Controller\Admin\EmailController::class);
        }

        $controller = new \Pimcore\Bundle\AdminBundle\Controller\Admin\EmailController();
        $controller->setContainer($container);
        $controller->setTokenResolver($container->get(\Pimcore\Security\User\TokenStorageUserResolver::class));
        $controller->setPimcoreSerializer($container->get(\Pimcore\Serializer\Serializer::class));

        return $controller;
    }
}
