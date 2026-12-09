<?php

declare(strict_types=1);

namespace Portadesign\PimcoreSecurityPatches\Tests;

#[\PHPUnit\Framework\Attributes\Group('PD-2026-006')]
final class NoteListFilterTest extends \PHPUnit\Framework\TestCase
{
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\AdminUserSession;
    use \Portadesign\PimcoreSecurityPatches\Tests\Support\AdminActionProbe;

    private const USERNAME = 'PdSecNoteListUser';

    private const FIRST = 'PdSecNoteFirst';

    private const SECOND = 'PdSecNoteSecond';

    private const FIRST_DATE = '2026-01-01 12:00:00';

    private const SECOND_DATE = '2026-01-03 12:00:00';

    protected function setUp(): void
    {
        $this->authenticate(null);
        $this->removeFixtures();

        $this->createNote(self::FIRST, strtotime(self::FIRST_DATE));
        $this->createNote(self::SECOND, strtotime(self::SECOND_DATE));

        $this->authenticate($this->createBackendUser(self::USERNAME, ['notes_events']));
    }

    protected function tearDown(): void
    {
        $this->authenticate(null);
        $this->removeFixtures();
    }

    /**
     * @return array<string, array{mixed}>
     */
    public static function injectedPropertyProvider(): array
    {
        return [
            'backtick breakout' => ['date` = 0 OR 1=1 OR `date'],
            'array' => [['date']],
            'upper case column' => ['Date'],
            'unknown column' => ['password'],
            'boolean true loosely equals every allowed name' => [true],
            'integer zero' => [0],
        ];
    }

    public function testDateFilterWithInjectedPropertyIsRejected(): void
    {
        foreach (self::injectedPropertyProvider() as $label => [$property]) {
            $status = $this->statusOf(fn (): \Symfony\Component\HttpFoundation\Response => $this->noteList([
                ['type' => 'date', 'operator' => 'eq', 'property' => $property, 'value' => '2026-01-01'],
            ]));

            $this->assertSame(400, $status, $label);
        }
    }

    public function testMissingPropertyIsRejected(): void
    {
        $status = $this->statusOf(fn (): \Symfony\Component\HttpFoundation\Response => $this->noteList([
            ['type' => 'date', 'operator' => 'eq', 'value' => '2026-01-01'],
        ]));

        $this->assertSame(400, $status);
    }

    public function testStringFilterWithInjectedPropertyIsRejected(): void
    {
        $status = $this->statusOf(fn (): \Symfony\Component\HttpFoundation\Response => $this->noteList([
            ['type' => 'string', 'operator' => 'like', 'property' => 'title` LIKE \'%\' OR `title', 'value' => 'x'],
        ]));

        $this->assertSame(400, $status);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function malformedFilterProvider(): array
    {
        return [
            'string' => ['"x"'],
            'number' => ['5'],
            'boolean' => ['true'],
            'list of numbers' => ['[5]'],
            'list of strings' => ['["x"]'],
            'list with null' => ['[null]'],
            'object instead of a list of objects' => ['{"property":"date","type":"date","operator":"eq","value":"2026-01-01"}'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('malformedFilterProvider')]
    public function testFilterThatIsNotAListOfFilterObjectsIsRejected(string $rawFilter): void
    {
        $status = $this->statusOf(fn (): \Symfony\Component\HttpFoundation\Response => $this->noteListRaw($rawFilter));

        $this->assertSame(400, $status);
    }

    public function testLegitimateDateEqualityReturnsExactlyOneNote(): void
    {
        [$status, $body] = $this->respond(fn (): \Symfony\Component\HttpFoundation\Response => $this->noteList([
            ['type' => 'date', 'operator' => 'eq', 'property' => 'date', 'value' => '2026-01-01'],
        ]));

        $this->assertSame(200, $status);
        $this->assertSame([self::FIRST], $this->fixtureTitles($body));
    }

    /**
     * @return array<string, array{array<string, string>, list<string>}>
     */
    public static function legitimateFilterProvider(): array
    {
        return [
            'date after' => [['type' => 'date', 'operator' => 'gt', 'property' => 'date', 'value' => '2026-01-02'], [self::SECOND]],
            'date before' => [['type' => 'date', 'operator' => 'lt', 'property' => 'date', 'value' => '2026-01-02'], [self::FIRST]],
            'title substring' => [['type' => 'string', 'operator' => 'like', 'property' => 'title', 'value' => 'NoteSecond'], [self::SECOND]],
            'description substring' => [['type' => 'string', 'operator' => 'like', 'property' => 'description', 'value' => 'PdSecNoteFirst description'], [self::FIRST]],
        ];
    }

    /**
     * @param array<string, string> $filter
     * @param list<string> $expected
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('legitimateFilterProvider')]
    public function testLegitimateFiltersStillSelectTheMatchingNotes(array $filter, array $expected): void
    {
        [$status, $body] = $this->respond(fn (): \Symfony\Component\HttpFoundation\Response => $this->noteList([
            $filter,
            ['type' => 'string', 'operator' => 'like', 'property' => 'title', 'value' => 'PdSecNote'],
        ]));

        $this->assertSame(200, $status);
        $this->assertSame($expected, $this->fixtureTitles($body));
    }

    /**
     * @return array<string, array{mixed, string}>
     */
    public static function queryParamsProvider(): array
    {
        return [
            'backtick breakout' => ['date` = 0 OR 1=1 OR `date', 'eq'],
            'backtick breakout lt' => ['date` = 0 OR 1=1 OR `date', 'lt'],
            'backtick breakout gt' => ['date` = 0 OR 1=1 OR `date', 'gt'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('queryParamsProvider')]
    public function testQueryParamsDateConditionQuotesTheProperty(string $property, string $operator): void
    {
        $condition = $this->queryParamsCondition($property, $operator);

        $this->assertStringContainsString(\Pimcore\Db::get()->quoteIdentifier($property), $condition);
        $this->assertStringNotContainsString(' ' . $property . ' ', $condition);
    }

    /**
     * @return array<string, array{mixed}>
     */
    public static function nonStringPropertyProvider(): array
    {
        return [
            'array' => [['date']],
            'null' => [null],
        ];
    }

    /**
     * @return array<string, array{string}>
     */
    public static function nonObjectEntryProvider(): array
    {
        return [
            'number' => ['[5]'],
            'string' => ['["date"]'],
            'null' => ['[null]'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('nonObjectEntryProvider')]
    public function testQueryParamsRejectsAnEntryThatIsNotAnObject(string $rawFilter): void
    {
        $this->expectException(\InvalidArgumentException::class);

        \Pimcore\Bundle\AdminBundle\Helper\QueryParams::getFilterCondition($rawFilter, []);
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('nonStringPropertyProvider')]
    public function testQueryParamsDateConditionRejectsNonStringProperty(mixed $property): void
    {
        $this->expectException(\InvalidArgumentException::class);

        $this->queryParamsCondition($property, 'eq');
    }

    public function testQueryParamsDateConditionKeepsALegitimateProperty(): void
    {
        $condition = $this->queryParamsCondition('creationDate', 'eq');

        $this->assertSame(2, substr_count($condition, '`creationDate`'));
    }

    private function queryParamsCondition(mixed $property, string $operator): string
    {
        $filter = new \stdClass();
        $filter->type = 'date';
        $filter->operator = $operator;
        $filter->property = $property;
        $filter->value = strtotime(self::FIRST_DATE);

        $condition = \Pimcore\Bundle\AdminBundle\Helper\QueryParams::getFilterCondition(json_encode([$filter], JSON_THROW_ON_ERROR), []);

        return (string) $condition;
    }

    private function noteListRaw(string $rawFilter): \Symfony\Component\HttpFoundation\Response
    {
        $controller = $this->adminController(\Pimcore\Bundle\AdminBundle\Controller\Admin\ElementController::class);

        return $controller->noteListAction(new \Symfony\Component\HttpFoundation\Request(request: [
            'filter' => $rawFilter,
            'limit' => 200,
        ]));
    }

    /**
     * @param list<array<string, mixed>> $filters
     */
    private function noteList(array $filters): \Symfony\Component\HttpFoundation\Response
    {
        $controller = $this->adminController(\Pimcore\Bundle\AdminBundle\Controller\Admin\ElementController::class);

        return $controller->noteListAction(new \Symfony\Component\HttpFoundation\Request(request: [
            'filter' => json_encode($filters, JSON_THROW_ON_ERROR),
            'limit' => 200,
        ]));
    }

    /**
     * @param array<mixed> $body
     *
     * @return list<string>
     */
    private function fixtureTitles(array $body): array
    {
        $titles = [];

        foreach ($body['data'] ?? [] as $note) {
            if (str_starts_with((string) $note['title'], 'PdSecNote')) {
                $titles[] = $note['title'];
            }
        }

        sort($titles);

        return $titles;
    }

    private function createNote(string $title, int $date): void
    {
        $note = new \Pimcore\Model\Element\Note();
        $note->setType('PdSecNoteType');
        $note->setTitle($title);
        $note->setDescription($title . ' description');
        $note->setCtype('document');
        $note->setCid(1);
        $note->setDate($date);
        $note->save();
    }

    private function removeFixtures(): void
    {
        $list = new \Pimcore\Model\Element\Note\Listing();
        $list->setCondition('`title` LIKE ?', ['PdSecNote%']);

        foreach ($list->load() as $note) {
            $note->delete();
        }

        $this->deleteUserByName(self::USERNAME);
    }
}
