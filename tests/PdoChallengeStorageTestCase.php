<?php

declare(strict_types=1);

namespace MonkeysLegion\WebAuthn\Tests;

use InvalidArgumentException;
use LogicException;
use MonkeysLegion\WebAuthn\Enum\ChallengeCeremony;
use MonkeysLegion\WebAuthn\Storage\PdoChallengeStorage;
use PDO;
use PDOException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use RuntimeException;

abstract class PdoChallengeStorageTestCase extends TestCase
{
    private const TENANT = 'tenant-a';
    private const RP = 'example.test';
    private const CONTEXT = 'Session-a';
    private const OWNER = "\x00\xffowner\x00";

    private PDO $pdo;
    private bool $createdTable = false;

    abstract protected function driver(): string;
    abstract protected function connect(): PDO;

    protected function setUp(): void
    {
        if (!in_array($this->driver(), PDO::getAvailableDrivers(), true)) {
            self::markTestSkipped('Requires the selected PDO driver.');
        }
        $this->pdo = $this->connect();
        $path = __DIR__ . '/../resources/sql/' . $this->driver() . '-challenges.sql';
        self::assertFileExists($path);
        $migration = file_get_contents($path);
        self::assertNotFalse($migration);
        $this->pdo->exec($migration);
        $this->createdTable = true;
    }

    protected function tearDown(): void
    {
        try {
            if ($this->createdTable && $this->driver() === 'mysql') {
                $this->pdo->exec('DROP TABLE webauthn_challenges');
            }
        } finally {
            unset($this->pdo);
        }
    }

    public function testSameChallengeIsIndependentAcrossTenantsAndRelyingParties(): void
    {
        $storage = $this->storage();
        $otherTenant = $this->storage(tenant: 'Tenant-a');
        $otherRp = $this->storage(rp: 'other.example.test');
        $ceremony = ChallengeCeremony::Registration;
        $challenge = self::challenge();
        $storage->store(self::CONTEXT, $ceremony, self::OWNER, $challenge);

        foreach ([$otherTenant, $otherRp] as $other) {
            self::assertFalse($other->consume(self::CONTEXT, $ceremony, self::OWNER, $challenge));
            $other->store(self::CONTEXT, $ceremony, self::OWNER, $challenge);
        }

        foreach ([$storage, $otherTenant, $otherRp] as $scope) {
            self::assertTrue($scope->consume(self::CONTEXT, $ceremony, self::OWNER, $challenge));
            self::assertFalse($scope->consume(self::CONTEXT, $ceremony, self::OWNER, $challenge));
        }
    }

    public function testMismatchedContextCeremonyOwnerOrChallengeDoesNotConsume(): void
    {
        $storage = $this->storage();
        $challenge = self::challenge();
        $registration = ChallengeCeremony::Registration;
        $storage->store(self::CONTEXT, $registration, self::OWNER, $challenge);

        self::assertFalse($storage->consume('session-a', $registration, self::OWNER, $challenge));
        self::assertFalse($storage->consume(self::CONTEXT, ChallengeCeremony::Authentication, self::OWNER, $challenge));
        self::assertFalse($storage->consume(self::CONTEXT, $registration, "\x00\xffowner", $challenge));
        self::assertFalse($storage->consume(self::CONTEXT, $registration, self::OWNER, self::challenge('b')));
        self::assertTrue($storage->consume(self::CONTEXT, $registration, self::OWNER, $challenge));
    }

    public function testNullAuthenticationOwnerIsNotAWildcardInEitherDirection(): void
    {
        $storage = $this->storage();
        $ceremony = ChallengeCeremony::Authentication;
        $unbound = self::challenge();
        $bound = self::challenge('b');
        $storage->store(self::CONTEXT, $ceremony, null, $unbound);
        $storage->store(self::CONTEXT, $ceremony, self::OWNER, $bound);

        self::assertFalse($storage->consume(self::CONTEXT, $ceremony, self::OWNER, $unbound));
        self::assertFalse($storage->consume(self::CONTEXT, $ceremony, null, $bound));
        self::assertTrue($storage->consume(self::CONTEXT, $ceremony, null, $unbound));
        self::assertTrue($storage->consume(self::CONTEXT, $ceremony, self::OWNER, $bound));
    }

    public function testOutstandingChallengesCanBeConsumedOutOfOrderAcrossConnectionsExactlyOnce(): void
    {
        $ceremony = ChallengeCeremony::Authentication;
        $first = self::challenge();
        $second = self::challenge('b');
        $writer = $this->storage();
        $writer->store(self::CONTEXT, $ceremony, self::OWNER, $first);
        $writer->store(self::CONTEXT, $ceremony, self::OWNER, $second);

        $reader = new PdoChallengeStorage($this->connect(), self::TENANT, self::RP);
        self::assertTrue($reader->consume(self::CONTEXT, $ceremony, self::OWNER, $second));
        self::assertFalse($writer->consume(self::CONTEXT, $ceremony, self::OWNER, $second));
        self::assertTrue($writer->consume(self::CONTEXT, $ceremony, self::OWNER, $first));
        self::assertFalse($reader->consume(self::CONTEXT, $ceremony, self::OWNER, $first));
    }

    public function testExpiredChallengeCannotBeConsumedBeforePurge(): void
    {
        $storage = $this->storage();
        $ceremony = ChallengeCeremony::Authentication;
        $challenge = self::challenge();
        $storage->store(self::CONTEXT, $ceremony, null, $challenge, 1);
        $this->expireStoredRows(1);

        self::assertFalse($storage->consume(self::CONTEXT, $ceremony, null, $challenge));
    }

    public function testPurgeCountsExpiredChallengesAndPreservesLiveOnes(): void
    {
        $storage = $this->storage();
        $ceremony = ChallengeCeremony::Authentication;
        $storage->store(self::CONTEXT, $ceremony, null, self::challenge());
        $storage->store(self::CONTEXT, $ceremony, null, self::challenge('b'));
        $this->expireStoredRows(2);
        $live = self::challenge('c');
        $storage->store(self::CONTEXT, $ceremony, null, $live);

        self::assertSame(2, $storage->purgeExpired());
        self::assertSame(0, $storage->purgeExpired());
        self::assertTrue($storage->consume(self::CONTEXT, $ceremony, null, $live));
    }

    public function testDuplicateInsertDoesNotRefreshAnExpiredChallenge(): void
    {
        $storage = $this->storage();
        $ceremony = ChallengeCeremony::Authentication;
        $challenge = self::challenge();
        $storage->store(self::CONTEXT, $ceremony, null, $challenge);
        $this->expireStoredRows(1);

        try {
            $storage->store(self::CONTEXT, $ceremony, null, $challenge);
            self::fail('An outstanding row must not be replaced.');
        } catch (PDOException) {
            self::assertFalse($storage->consume(self::CONTEXT, $ceremony, null, $challenge));
            self::assertSame(1, $storage->purgeExpired());
        }
    }

    public function testPurgeRespectsTenantAndRelyingParty(): void
    {
        $otherTenant = $this->storage(tenant: 'other-tenant');
        $otherRp = $this->storage(rp: 'other.example.test');
        foreach ([$this->storage(), $otherTenant, $otherRp] as $storage) {
            $storage->store(self::CONTEXT, ChallengeCeremony::Authentication, null, self::challenge());
        }
        $this->expireStoredRows(3);
        self::assertSame(1, $this->storage()->purgeExpired());
        self::assertSame(1, $otherTenant->purgeExpired());
        self::assertSame(1, $otherRp->purgeExpired());
    }

    public function testAcceptsMaximumContextHandleAndTtl(): void
    {
        $storage = $this->storage();
        $context = str_repeat('é', 127) . 'x'; // 255 bytes, not 255 characters.
        $owner = str_repeat("\x00\xff", 32);
        $challenge = self::challenge();
        $ceremony = ChallengeCeremony::Registration;
        $storage->store($context, $ceremony, $owner, $challenge, 86_400);
        self::assertTrue($storage->consume($context, $ceremony, $owner, $challenge));
    }

    #[DataProvider('invalidStoreInputs')]
    public function testStoreRejectsInvalidInputs(string $context, ?string $owner, string $challenge, int $ttl): void
    {
        $storage = $this->storage();
        $this->expectException(InvalidArgumentException::class);
        $storage->store($context, ChallengeCeremony::Registration, $owner, $challenge, $ttl);
    }

    /** @return iterable<string, array{string, ?string, string, int}> */
    public static function invalidStoreInputs(): iterable
    {
        $challenge = self::challenge();
        yield 'empty context' => ['', self::OWNER, $challenge, 300];
        yield 'context exceeds byte limit' => [str_repeat('é', 128), self::OWNER, $challenge, 300];
        yield 'missing registration owner' => [self::CONTEXT, null, $challenge, 300];
        yield 'empty owner' => [self::CONTEXT, '', $challenge, 300];
        yield 'owner exceeds byte limit' => [self::CONTEXT, str_repeat("\xff", 65), $challenge, 300];
        yield 'short challenge' => [self::CONTEXT, self::OWNER, substr($challenge, 1), 300];
        yield 'long challenge' => [self::CONTEXT, self::OWNER, $challenge . "\x00", 300];
        yield 'zero TTL' => [self::CONTEXT, self::OWNER, $challenge, 0];
        yield 'TTL above maximum' => [self::CONTEXT, self::OWNER, $challenge, 86_401];
    }

    #[DataProvider('operations')]
    public function testOperationsRejectAnActiveTransaction(string $operation): void
    {
        $storage = $this->storage();
        $ceremony = ChallengeCeremony::Authentication;
        $challenge = self::challenge();
        if ($operation !== 'store') {
            $storage->store(self::CONTEXT, $ceremony, null, $challenge);
        }
        if ($operation === 'purge') {
            $this->expireStoredRows(1);
        }

        $this->pdo->beginTransaction();
        try {
            try {
                match ($operation) {
                    'store' => $storage->store(self::CONTEXT, $ceremony, null, $challenge),
                    'consume' => $storage->consume(self::CONTEXT, $ceremony, null, $challenge),
                    'purge' => $storage->purgeExpired(),
                };
            } catch (LogicException | RuntimeException $exception) {
                if ($exception instanceof PDOException) {
                    throw $exception;
                }
                self::assertTrue($this->pdo->inTransaction(), 'The caller still owns its transaction.');
                $count = $this->pdo->query('SELECT COUNT(*) FROM webauthn_challenges')->fetchColumn();
                self::assertSame($operation === 'store' ? 0 : 1, (int) $count);
                return;
            }
        } finally {
            if ($this->pdo->inTransaction()) {
                $this->pdo->rollBack();
            }
        }
        self::fail('Challenge storage should reject an active transaction.');
    }

    /** @return iterable<string, array{string}> */
    public static function operations(): iterable
    {
        yield 'store' => ['store'];
        yield 'consume' => ['consume'];
        yield 'purge' => ['purge'];
    }

    private function storage(string $tenant = self::TENANT, string $rp = self::RP): PdoChallengeStorage
    {
        return new PdoChallengeStorage($this->pdo, $tenant, $rp);
    }

    private function expireStoredRows(int $expectedRows): void
    {
        // Backdate fixtures instead of sleeping for a wall-clock boundary.
        self::assertSame($expectedRows, $this->pdo->exec('UPDATE webauthn_challenges SET expires_at = 1'));
    }

    private static function challenge(string $lastByte = 'a'): string
    {
        return "\x00\xff" . str_repeat("\x80", 29) . $lastByte;
    }
}
