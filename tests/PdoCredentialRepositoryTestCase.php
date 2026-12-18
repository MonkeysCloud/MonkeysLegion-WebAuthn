<?php

declare(strict_types=1);

namespace MonkeysLegion\WebAuthn\Tests;

use InvalidArgumentException;
use MonkeysLegion\WebAuthn\DTO\PublicKeyCredentialSource;
use MonkeysLegion\WebAuthn\DTO\StoredCredential;
use MonkeysLegion\WebAuthn\Enum\CoseAlgorithm;
use MonkeysLegion\WebAuthn\Exception\DuplicateCredentialException;
use MonkeysLegion\WebAuthn\Storage\PdoCredentialRepository;
use PDO;
use PDOException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

abstract class PdoCredentialRepositoryTestCase extends TestCase
{
    private const ID = "\x00\xff\x04id";
    private const USER = "\x00\xfeuser";
    private PDO $pdo;
    private PdoCredentialRepository $repository;
    private bool $createdTable = false;

    abstract protected function driver(): string;
    abstract protected function connect(): PDO;

    protected function setUp(): void
    {
        if (PHP_INT_SIZE < 8 || !in_array($this->driver(), PDO::getAvailableDrivers(), true)) {
            self::markTestSkipped('Requires the selected PDO driver and 64-bit PHP.');
        }
        $this->pdo = $this->connect();
        $migration = file_get_contents(__DIR__ . '/../resources/sql/' . $this->driver() . '-credentials.sql');
        self::assertNotFalse($migration);
        $this->pdo->exec($migration);
        $this->createdTable = true;
        $this->repository = $this->repositoryFor($this->pdo);
    }

    protected function tearDown(): void
    {
        if ($this->createdTable && $this->driver() === 'mysql') {
            $this->pdo->exec('DROP TABLE IF EXISTS webauthn_credentials');
        }
        unset($this->repository, $this->pdo);
    }

    public function testPersistsBinaryIdentifiersAndMetadataAcrossConnections(): void
    {
        $source = new PublicKeyCredentialSource(
            credentialId: self::ID,
            publicKeyPem: "test key\nfixture",
            algorithm: CoseAlgorithm::ES256,
            userHandle: self::USER,
            signCount: 4294967295,
            attestationType: 'packed',
            aaguid: "\x00\xff\x80example",
            createdAt: 1_700_000_000,
            backupEligible: true,
            backupState: true,
            uvInitialized: true,
        );
        $this->repository->register($source);
        unset($this->repository, $this->pdo);
        $this->pdo = $this->connect();
        $reopened = $this->repositoryFor($this->pdo);
        $snapshot = $this->snapshot($reopened);
        self::assertEquals($source, $snapshot->source);
        self::assertSame($snapshot->revision, $reopened->findByUserHandle(self::USER)[0]->revision);
        $snapshot->source->signCount = 0;
        self::assertSame(4294967295, $this->snapshot($reopened)->source->signCount);
    }

    public function testEveryOperationRespectsScopeAndDeletionRequiresOwner(): void
    {
        $otherTenant = $this->repositoryFor($this->pdo, 'Tenant-a');
        $otherRp = $this->repositoryFor($this->pdo, rp: 'example.com ');
        $this->repository->register($this->source());
        $this->repository->register($this->source(id: "\x00another"));
        $snapshot = $this->snapshot($this->repository);
        self::assertSame([], $this->repository->findByUserHandle('another user'));
        self::assertCount(2, $this->repository->findByUserHandle(self::USER));
        self::assertFalse($this->repository->deleteForUser(self::ID, 'another user'));

        foreach ([$otherTenant, $otherRp] as $other) {
            self::assertNull($other->findById(self::ID));
            self::assertSame([], $other->findByUserHandle(self::USER));
            self::assertFalse($other->deleteForUser(self::ID, self::USER));
            self::assertFalse($other->compareAndSwapSignCount(self::ID, $snapshot->revision, 1));
            $other->register($this->source(count: 7));
            self::assertCount(1, $other->findByUserHandle(self::USER));
            self::assertFalse($other->compareAndSwapSignCount(self::ID, $snapshot->revision, 9));
        }

        self::assertTrue($this->repository->deleteForUser(self::ID, self::USER));
        self::assertFalse($this->repository->deleteForUser(self::ID, self::USER));
        self::assertNull($this->repository->findById(self::ID));
        self::assertSame(7, $this->snapshot($otherTenant)->source->signCount);
        self::assertSame(7, $this->snapshot($otherRp)->source->signCount);
    }

    public function testBinaryIdentifiersAndHandlesCompareByteForByteAtMaximumLengths(): void
    {
        // The base64 forms differ only by case in their first letter.
        $idA = "\x00" . str_repeat('a', 1022);
        $idB = "\x68" . str_repeat('a', 1022);
        $userA = "\x00" . str_repeat('b', 63);
        $userB = "\x68" . str_repeat('b', 63);
        $repository = $this->repositoryFor($this->pdo, str_repeat('t', 255), str_repeat('r', 253));
        $repository->register($this->source(1, $userA, $idA));
        $repository->register($this->source(2, $userB, $idB));
        self::assertSame(1, $repository->findById($idA)?->source->signCount);
        self::assertSame(2, $repository->findById($idB)?->source->signCount);
        self::assertCount(1, $repository->findByUserHandle($userA));
        self::assertCount(1, $repository->findByUserHandle($userB));
        self::assertFalse($repository->deleteForUser($idA, $userB));
    }

    #[DataProvider('invalidIdentifiers')]
    public function testRegistrationRejectsOutOfRangeIdentifiers(string $id, string $handle): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->repository->register($this->source(user: $handle, id: $id));
    }

    /** @return iterable<list<string>> */
    public static function invalidIdentifiers(): iterable
    {
        yield ['', self::USER];
        yield [self::ID, ''];
        yield [str_repeat('a', 1024), self::USER];
        yield [self::ID, str_repeat('b', 65)];
    }

    public function testDuplicateRegistrationCannotOverwriteExistingCredential(): void
    {
        $repository = $this->repository;
        $repository->register($this->source(count: 5));
        $before = $this->snapshot($repository);
        try {
            $this->repositoryFor($this->connect())->register($this->source(user: 'another user'));
            self::fail('Duplicate registration must be rejected.');
        } catch (DuplicateCredentialException) {
            self::assertEquals($before, $this->snapshot($repository));
        }
    }

    public function testOnlyOneWriterCanUpdateAnObservedRevision(): void
    {
        $a = $this->repository;
        $b = $this->repositoryFor($this->connect());
        $a->register($this->source(count: 5));
        $fromA = $this->snapshot($a);
        $fromB = $this->snapshot($b);
        self::assertSame($fromA->revision, $fromB->revision);
        self::assertTrue($b->compareAndSwapSignCount(self::ID, $fromB->revision, 6));
        self::assertFalse($a->compareAndSwapSignCount(self::ID, $fromA->revision, 7));

        $fresh = $this->snapshot($a);
        self::assertSame(6, $fresh->source->signCount);
        self::assertNotSame($fromA->revision, $fresh->revision);
        foreach ([0, 4, 6] as $count) {
            self::assertFalse($a->compareAndSwapSignCount(self::ID, $fresh->revision, $count));
        }
        self::assertEquals($fresh, $this->snapshot($b));
        self::assertTrue($a->compareAndSwapSignCount(self::ID, $fresh->revision, 4294967295));
        self::assertSame(4294967295, $this->snapshot($b)->source->signCount);
    }

    public function testZeroCounterAlsoRotatesRevisionAndDeletionInvalidatesIt(): void
    {
        $a = $this->repository;
        $b = $this->repositoryFor($this->connect());
        $a->register($this->source());
        $old = $this->snapshot($a);
        self::assertTrue($a->compareAndSwapSignCount(self::ID, $old->revision, 0));
        self::assertFalse($b->compareAndSwapSignCount(self::ID, $old->revision, 0));
        $fresh = $this->snapshot($b);
        self::assertSame(0, $fresh->source->signCount);
        self::assertNotSame($old->revision, $fresh->revision);

        self::assertTrue($a->deleteForUser(self::ID, self::USER));
        self::assertFalse($b->compareAndSwapSignCount(self::ID, $fresh->revision, 1));
        $a->register($this->source());
        self::assertFalse($b->compareAndSwapSignCount(self::ID, $fresh->revision, 1));
        self::assertSame(0, $this->snapshot($b)->source->signCount);
    }

    #[DataProvider('invalidCounters')]
    public function testInvalidCounterCannotBeRegistered(int $count): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->repository->register($this->source(count: $count));
    }

    #[DataProvider('invalidCounters')]
    public function testInvalidCounterCannotBeApplied(int $count): void
    {
        $this->repository->register($this->source());
        $before = $this->snapshot($this->repository);
        $this->expectException(InvalidArgumentException::class);
        $this->repository->compareAndSwapSignCount(self::ID, $before->revision, $count);
    }

    /** @return iterable<list<int>> */
    public static function invalidCounters(): iterable
    {
        yield [-1];
        if (PHP_INT_SIZE >= 8) {
            yield [4294967296];
        }
    }

    public function testContendingConnectionCannotOverwriteAnUncommittedUpdate(): void
    {
        $a = $this->repository;
        $bConnection = $this->connect();
        $sqlite = $this->driver() === 'sqlite';
        $bConnection->exec($sqlite ? 'PRAGMA busy_timeout = 0' : 'SET SESSION innodb_lock_wait_timeout = 1');
        $b = $this->repositoryFor($bConnection);
        $a->register($this->source(count: 3));
        $before = $this->snapshot($b);

        $this->pdo->beginTransaction();
        try {
            self::assertTrue($a->compareAndSwapSignCount(self::ID, $before->revision, 4));
            try {
                $b->compareAndSwapSignCount(self::ID, $before->revision, 5);
                self::fail('A contending write must surface a database lock error.');
            } catch (PDOException $e) {
                self::assertSame($sqlite ? 5 : 1205, $e->errorInfo[1] ?? null);
            }
            $this->pdo->commit();
        } finally {
            if ($this->pdo->inTransaction()) {
                $this->pdo->rollBack();
            }
        }

        self::assertFalse($b->compareAndSwapSignCount(self::ID, $before->revision, 5));
        self::assertSame(4, $this->snapshot($b)->source->signCount);
    }

    public function testDatabaseFailureIsNotReportedAsAConflict(): void
    {
        $this->repository->register($this->source());
        $snapshot = $this->snapshot($this->repository);
        $this->pdo->exec('DROP TABLE webauthn_credentials');
        $this->expectException(PDOException::class);
        $this->repository->compareAndSwapSignCount(self::ID, $snapshot->revision, 1);
    }

    public function testDatabaseFailureIsNotReportedAsADuplicate(): void
    {
        $this->pdo->exec('DROP TABLE webauthn_credentials');
        $this->expectException(PDOException::class);
        $this->repository->register($this->source());
    }

    private function repositoryFor(PDO $pdo, string $tenant = 'tenant-a', string $rp = 'example.com'): PdoCredentialRepository
    {
        return new PdoCredentialRepository($pdo, $tenant, $rp);
    }

    private function snapshot(PdoCredentialRepository $repository): StoredCredential
    {
        $snapshot = $repository->findById(self::ID);
        self::assertNotNull($snapshot);

        return $snapshot;
    }

    private function source(int $count = 0, string $user = self::USER, string $id = self::ID): PublicKeyCredentialSource
    {
        return new PublicKeyCredentialSource($id, 'test key fixture', CoseAlgorithm::ES256, $user, $count);
    }
}
