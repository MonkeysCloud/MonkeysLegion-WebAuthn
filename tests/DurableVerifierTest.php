<?php

declare(strict_types=1);

namespace MonkeysLegion\WebAuthn\Tests;

use Closure;
use InvalidArgumentException;
use LogicException;
use MonkeysLegion\WebAuthn\Contract\ScopedChallengeStorageInterface;
use MonkeysLegion\WebAuthn\DTO\PublicKeyCredentialSource;
use MonkeysLegion\WebAuthn\DTO\RelyingParty;
use MonkeysLegion\WebAuthn\DTO\UserEntity;
use MonkeysLegion\WebAuthn\Enum\ChallengeCeremony;
use MonkeysLegion\WebAuthn\Enum\CoseAlgorithm;
use MonkeysLegion\WebAuthn\Exception\ChallengeExpiredException;
use MonkeysLegion\WebAuthn\Exception\InvalidAssertionException;
use MonkeysLegion\WebAuthn\Exception\InvalidAttestationException;
use MonkeysLegion\WebAuthn\Service\WebAuthnService;
use MonkeysLegion\WebAuthn\Storage\PdoChallengeStorage;
use MonkeysLegion\WebAuthn\Storage\PdoCredentialRepository;
use OpenSSLAsymmetricKey;
use PDO;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class DurableVerifierTest extends TestCase
{
    private const RP = 'example.test';
    private const USER = "\x00user\xff";
    private const ID = "\x00credential\xff";
    private const CONTEXT = 'server-context';
    private const TENANT = 'tenant';
    private ?string $path = null;
    private string $driver;
    private PDO $pdo;
    private OpenSSLAsymmetricKey $key;
    private PdoCredentialRepository $credentials;
    private PdoChallengeStorage $challenges;
    /** @var list<string> */
    private array $tables = [];

    public static function drivers(): iterable
    {
        yield 'SQLite' => ['sqlite'];
        yield 'MySQL' => ['mysql'];
    }

    #[DataProvider('drivers')]
    public function testRegistrationAndAuthenticationAcrossConnections(string $driver): void
    {
        $this->boot($driver);
        $start = $this->service();
        $other = $this->connect();
        $finish = $this->service($other);
        $user = new UserEntity(self::USER, 'user', 'User');
        $opts = $start->generateRegistrationOptions($user);
        $credential = $finish->verifyRegistration(self::USER, $this->registration($opts->challenge));
        self::assertSame(self::ID, $credential->credentialId);
        self::assertSame([self::ID], $start->generateRegistrationOptions($user)->excludeCredentials);

        $named = $start->generateAuthenticationOptions(self::USER);
        self::assertSame([self::ID], $named->allowCredentials);
        $namedResponse = $this->assertion($named->challenge, 1);
        self::assertSame(1, $finish->verifyAuthentication($namedResponse, self::USER)->signCount);
        $anonymous = $start->generateAuthenticationOptions();
        self::assertSame([], $anonymous->allowCredentials);
        self::assertSame(self::USER, $finish->verifyAuthentication($this->assertion($anonymous->challenge, 2))->userHandle);
        self::assertSame(2, $this->credentials->findById(self::ID)?->source->signCount);

        $finish->deleteCredential(self::ID, 'different-owner');
        self::assertCount(1, $start->getCredentials(self::USER));
        $finish->deleteCredential(self::ID, self::USER);
        self::assertSame([], $start->getCredentials(self::USER));
    }

    #[DataProvider('drivers')]
    public function testRegistrationIsSingleUseAndInsertOnly(string $driver): void
    {
        $this->boot($driver);
        $service = $this->service();
        $user = new UserEntity(self::USER, 'user', 'User');
        $challenge = $service->generateRegistrationOptions($user)->challenge;
        $response = $this->registration($challenge);
        $service->verifyRegistration(self::USER, $response);
        $before = $this->credentials->findById(self::ID);
        try {
            $service->verifyRegistration(self::USER, $response);
            self::fail('A consumed registration did not fail.');
        } catch (ChallengeExpiredException) {
            self::assertEquals($before, $this->credentials->findById(self::ID));
        }
        $second = $service->generateRegistrationOptions($user)->challenge;
        try {
            $service->verifyRegistration(self::USER, $this->registration($second));
            self::fail('A duplicate registration did not fail.');
        } catch (InvalidAttestationException) {
            self::assertEquals($before, $this->credentials->findById(self::ID));
        }
    }

    #[DataProvider('drivers')]
    public function testCounterlessAuthenticationIsSingleUseAndRotatesRevision(string $driver): void
    {
        $this->boot($driver);
        $this->seed();
        $start = $this->service();
        $finish = $this->service($this->connect());
        $before = $this->credentials->findById(self::ID);
        $options = $start->generateAuthenticationOptions(self::USER);
        $response = $this->assertion($options->challenge, 0);
        self::assertSame(0, $finish->verifyAuthentication($response, self::USER)->signCount);
        $after = $this->credentials->findById(self::ID);
        self::assertNotSame($before?->revision, $after?->revision);
        try {
            $start->verifyAuthentication($response, self::USER);
            self::fail('A consumed authentication did not fail.');
        } catch (ChallengeExpiredException) {
            self::assertEquals($after, $this->credentials->findById(self::ID));
        }
    }

    #[DataProvider('drivers')]
    public function testAStaleVerifiedSnapshotCannotSucceedOrRetry(string $driver): void
    {
        $this->boot($driver);
        $this->seed();
        $start = $this->service();
        $a = $start->generateAuthenticationOptions(self::USER);
        $b = $start->generateAuthenticationOptions(self::USER);
        $connection = $this->connect();
        $otherService = $this->service($connection);
        $hooked = new class ($this->challenges, fn() => $otherService->verifyAuthentication(
            $this->assertion($b->challenge, 1), self::USER,
        )) implements ScopedChallengeStorageInterface {
            public function __construct(private PdoChallengeStorage $storage, private Closure $afterConsume) {}
            public function tenantId(): string { return $this->storage->tenantId(); }
            public function rpId(): string { return $this->storage->rpId(); }
            public function store(string $context, ChallengeCeremony $ceremony, ?string $userHandle, string $challenge, int $ttl = 300): void
            {
                $this->storage->store($context, $ceremony, $userHandle, $challenge, $ttl);
            }
            public function consume(string $context, ChallengeCeremony $ceremony, ?string $userHandle, string $challenge): bool
            {
                $consumed = $this->storage->consume($context, $ceremony, $userHandle, $challenge);
                if ($consumed) {
                    ($this->afterConsume)();
                }
                return $consumed;
            }
        };
        try {
            $this->service(storage: $hooked)->verifyAuthentication($this->assertion($a->challenge, 2), self::USER);
            self::fail('A stale verification was accepted.');
        } catch (InvalidAssertionException $e) {
            self::assertStringContainsString('changed during verification', $e->getMessage());
            self::assertSame(1, $this->credentials->findById(self::ID)?->source->signCount);
            self::assertFalse($this->challenges->consume(self::CONTEXT, ChallengeCeremony::Authentication, self::USER, $a->challenge));
        }
    }

    #[DataProvider('drivers')]
    public function testVerifierRequiresDurableCredentialConnection(string $driver): void
    {
        $this->boot($driver);
        $this->seed();
        $service = $this->service($this->pdo, storage: $this->serviceStorage($this->connect()));
        $options = $service->generateAuthenticationOptions(self::USER);
        $request = $this->assertion($options->challenge, 1);
        $this->pdo->beginTransaction();
        try {
            $service->verifyAuthentication($request, self::USER);
            self::fail('A transaction must not produce durable success.');
        } catch (LogicException) {
            self::assertTrue($this->pdo->inTransaction());
        } finally {
            $this->pdo->rollBack();
        }
        self::assertSame(1, $service->verifyAuthentication($request, self::USER)->signCount);
    }

    #[DataProvider('drivers')]
    public function testVerifierRejectsMismatchedScopesAtConstruction(string $driver): void
    {
        $this->boot($driver);
        $this->expectException(InvalidArgumentException::class);
        $this->service(storage: new PdoChallengeStorage($this->pdo, 'other-tenant', self::RP));
    }

    private function boot(string $driver): void
    {
        if (PHP_INT_SIZE < 8 || !in_array($driver, PDO::getAvailableDrivers(), true)) {
            self::markTestSkipped('Requires the selected PDO driver and 64-bit PHP.');
        }
        $this->driver = $driver;
        if ($driver === 'sqlite') {
            $path = tempnam(sys_get_temp_dir(), 'webauthn-verifier-');
            self::assertNotFalse($path);
            $this->path = $path;
        }
        $this->pdo = $this->connect();
        foreach (['credentials', 'challenges'] as $suffix) {
            $sql = file_get_contents(__DIR__ . "/../resources/sql/{$driver}-{$suffix}.sql");
            self::assertNotFalse($sql);
            $this->pdo->exec($sql);
            $this->tables[] = 'webauthn_' . $suffix;
        }
        $this->credentials = new PdoCredentialRepository($this->pdo, self::TENANT, self::RP);
        $this->challenges = $this->serviceStorage($this->pdo);
        $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
        self::assertNotFalse($key);
        $this->key = $key;
    }

    protected function tearDown(): void
    {
        try {
            if (($this->driver ?? null) === 'mysql') {
                foreach ($this->tables as $table) {
                    $this->pdo->exec('DROP TABLE ' . $table);
                }
            }
        } finally {
            unset($this->pdo, $this->credentials, $this->challenges);
            if ($this->path !== null) {
                unlink($this->path);
            }
        }
    }

    private function connect(): PDO
    {
        if ($this->driver === 'sqlite') {
            return new PDO('sqlite:' . $this->path, options: [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
        }
        $dsn = getenv('WEBAUTHN_MYSQL_TEST_DSN');
        if ($dsn === false || $dsn === '') {
            self::markTestSkipped('Set WEBAUTHN_MYSQL_TEST_DSN to a disposable MySQL database.');
        }
        self::assertStringStartsWith('mysql:', $dsn);
        return new PDO($dsn, (string) getenv('WEBAUTHN_MYSQL_TEST_USER'), (string) getenv('WEBAUTHN_MYSQL_TEST_PASSWORD'), [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_EMULATE_PREPARES => false,
        ]);
    }

    private function serviceStorage(PDO $pdo): PdoChallengeStorage
    {
        return new PdoChallengeStorage($pdo, self::TENANT, self::RP);
    }

    private function service(?PDO $connection = null, ?ScopedChallengeStorageInterface $storage = null): WebAuthnService
    {
        return new WebAuthnService(
            new RelyingParty(self::RP, 'Example'),
            $connection === null ? $this->credentials : new PdoCredentialRepository($connection, self::TENANT, self::RP),
            $storage ?? ($connection === null ? $this->challenges : $this->serviceStorage($connection)),
            challengeContext: self::CONTEXT,
        );
    }

    private function seed(): void
    {
        $details = openssl_pkey_get_details($this->key);
        self::assertNotFalse($details);
        $this->credentials->register(new PublicKeyCredentialSource(self::ID, $details['key'], CoseAlgorithm::ES256, self::USER));
    }

    /** @return array<string, string> */
    private function assertion(string $challenge, int $counter): array
    {
        $client = self::clientData('webauthn.get', $challenge);
        $data = hash('sha256', self::RP, true) . "\x05" . pack('N', $counter);
        self::assertTrue(openssl_sign($data . hash('sha256', $client, true), $signature, $this->key, OPENSSL_ALGO_SHA256));
        return [
            'id' => self::encode(self::ID),
            'clientDataJSON' => self::encode($client),
            'authenticatorData' => self::encode($data),
            'signature' => self::encode($signature),
            'userHandle' => self::encode(self::USER),
        ];
    }

    /** @return array<string, string> */
    private function registration(string $challenge): array
    {
        $details = openssl_pkey_get_details($this->key);
        self::assertNotFalse($details);
        $ec = $details['ec'];
        $coseKey = "\xa5\x01\x02\x03\x26\x20\x01\x21\x58\x20" . str_pad($ec['x'], 32, "\0", STR_PAD_LEFT)
            . "\x22\x58\x20" . str_pad($ec['y'], 32, "\0", STR_PAD_LEFT);
        $data = hash('sha256', self::RP, true) . "\x45" . pack('N', 0) . str_repeat("\0", 16)
            . pack('n', strlen(self::ID)) . self::ID . $coseKey;
        $attestation = "\xa3\x63fmt\x64none\x67attStmt\xa0\x68authData\x58" . chr(strlen($data)) . $data;
        return [
            'id' => self::encode(self::ID),
            'clientDataJSON' => self::encode(self::clientData('webauthn.create', $challenge)),
            'attestationObject' => self::encode($attestation),
        ];
    }

    private static function clientData(string $type, string $challenge): string
    {
        return json_encode(['type' => $type, 'challenge' => self::encode($challenge), 'origin' => 'https://' . self::RP], JSON_THROW_ON_ERROR);
    }

    private static function encode(string $data): string
    {
        return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
    }
}
