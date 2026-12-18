<?php

declare(strict_types=1);

namespace MonkeysLegion\WebAuthn\Tests;

use InvalidArgumentException;
use MonkeysLegion\WebAuthn\DTO\PublicKeyCredentialSource;
use MonkeysLegion\WebAuthn\DTO\StoredCredential;
use MonkeysLegion\WebAuthn\Enum\CoseAlgorithm;
use MonkeysLegion\WebAuthn\Exception\DuplicateCredentialException;
use MonkeysLegion\WebAuthn\Storage\SqliteCredentialRepository;
use PDO;
use PDOException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class SqliteCredentialRepositoryTest extends TestCase
{
    private const ID = "\x00\xff\x04id";
    private const USER = "\x00\xfeuser";
    private ?string $path = null;
    private PDO $pdo;
    private SqliteCredentialRepository $repository;

    protected function setUp(): void
    {
        if (!in_array('sqlite', PDO::getAvailableDrivers(), true) || PHP_INT_SIZE < 8) {
            self::markTestSkipped('Requires PDO SQLite and 64-bit PHP.');
        }
        $path = tempnam(sys_get_temp_dir(), 'webauthn-');
        self::assertNotFalse($path);
        $this->path = $path;
        $this->pdo = $this->connect();
        $migration = file_get_contents(__DIR__ . '/../resources/sql/sqlite-credentials.sql');
        self::assertNotFalse($migration);
        $this->pdo->exec($migration);
        $this->repository = $this->repositoryFor($this->pdo);
    }

    protected function tearDown(): void
    {
        unset($this->repository, $this->pdo);
        if ($this->path !== null) {
            unlink($this->path);
        }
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
        $reopened = $this->repositoryFor($this->connect());
        $snapshot = $this->snapshot($reopened);
        self::assertEquals($source, $snapshot->source);
        self::assertSame($snapshot->revision, $reopened->findByUserHandle(self::USER)[0]->revision);
        $snapshot->source->signCount = 0;
        self::assertSame(4294967295, $this->snapshot($reopened)->source->signCount);
    }

    public function testEveryOperationRespectsScopeAndDeletionRequiresOwner(): void
    {
        $otherTenant = $this->repositoryFor($this->pdo, 'tenant-b');
        $otherRp = $this->repositoryFor($this->pdo, rp: 'other.example');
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
        $bConnection->exec('PRAGMA busy_timeout = 0');
        $b = $this->repositoryFor($bConnection);
        $a->register($this->source(count: 3));
        $before = $this->snapshot($b);

        $this->pdo->beginTransaction();
        try {
            self::assertTrue($a->compareAndSwapSignCount(self::ID, $before->revision, 4));
            try {
                $b->compareAndSwapSignCount(self::ID, $before->revision, 5);
                self::fail('A contending write must surface the SQLite busy error.');
            } catch (PDOException $e) {
                self::assertSame(5, $e->errorInfo[1] ?? null); // SQLITE_BUSY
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

    private function connect(): PDO
    {
        return new PDO('sqlite:' . $this->path, options: [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
    }

    private function repositoryFor(PDO $pdo, string $tenant = 'tenant-a', string $rp = 'example.com'): SqliteCredentialRepository
    {
        return new SqliteCredentialRepository($pdo, $tenant, $rp);
    }

    private function snapshot(SqliteCredentialRepository $repository): StoredCredential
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
