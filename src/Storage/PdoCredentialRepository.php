<?php

declare(strict_types=1);

namespace MonkeysLegion\WebAuthn\Storage;

use InvalidArgumentException;
use LogicException;
use MonkeysLegion\WebAuthn\Contract\VerifierCredentialRepositoryInterface;
use MonkeysLegion\WebAuthn\DTO\PublicKeyCredentialSource;
use MonkeysLegion\WebAuthn\DTO\StoredCredential;
use MonkeysLegion\WebAuthn\Enum\CoseAlgorithm;
use MonkeysLegion\WebAuthn\Exception\DuplicateCredentialException;
use PDO;
use PDOException;
use PDOStatement;
use UnexpectedValueException;

/** SQLite or MySQL storage; the scope must come from trusted server configuration. */
final class PdoCredentialRepository implements VerifierCredentialRepositoryInterface
{
    private const MAX_SIGN_COUNT = 4294967295;
    private const KEY = 'tenant_id = :tenant AND rp_id = :rp AND credential_id = :id';

    private readonly string $driver;

    public function __construct(
        private readonly PDO $pdo,
        private readonly string $tenantId,
        private readonly string $rpId,
    ) {
        $this->driver = $pdo->getAttribute(PDO::ATTR_DRIVER_NAME);
        if (!in_array($this->driver, ['sqlite', 'mysql'], true) || PHP_INT_SIZE < 8) {
            throw new InvalidArgumentException('Credential storage requires PDO SQLite or MySQL and 64-bit PHP.');
        }
        self::validateLength($tenantId, 255, 'Tenant ID');
        self::validateLength($rpId, 253, 'Relying party ID');
        $this->requireExceptionMode();
    }

    public function tenantId(): string
    {
        return $this->tenantId;
    }

    public function rpId(): string
    {
        return $this->rpId;
    }

    public function requireAutocommit(): void
    {
        $this->requireExceptionMode();
        if ($this->pdo->inTransaction() || ($this->driver === 'mysql'
            && (int) $this->pdo->query('SELECT @@session.autocommit')->fetchColumn() !== 1)) {
            throw new LogicException('The durable verifier requires an autocommit credential connection.');
        }
    }

    public function findById(string $credentialId): ?StoredCredential
    {
        $row = $this->run('SELECT * FROM webauthn_credentials WHERE ' . self::KEY, [
            'id' => base64_encode($credentialId),
        ])->fetch(PDO::FETCH_ASSOC);

        return $row === false ? null : self::hydrate($row);
    }

    public function findByUserHandle(string $userHandle): array
    {
        $rows = $this->run(
            'SELECT * FROM webauthn_credentials WHERE tenant_id = :tenant AND rp_id = :rp'
            . ' AND user_handle = :handle ORDER BY credential_id',
            ['handle' => base64_encode($userHandle)],
        )->fetchAll(PDO::FETCH_ASSOC);

        return array_values(array_map(self::hydrate(...), $rows));
    }

    public function register(PublicKeyCredentialSource $source): void
    {
        self::validateLength($source->credentialId, 1023, 'Credential ID');
        self::validateLength($source->userHandle, 64, 'User handle');
        self::validateSignCount($source->signCount);

        $sql = <<<'SQL'
            INSERT INTO webauthn_credentials (
                tenant_id, rp_id, credential_id, user_handle, public_key_pem, algorithm,
                sign_count, revision, attestation_type, aaguid, created_at,
                backup_eligible, backup_state, uv_initialized
            ) VALUES (
                :tenant, :rp, :id, :handle, :pem, :algorithm,
                :counter, :revision, :attestation, :aaguid, :created,
                :eligible, :backup, :uv
            )
            SQL;
        if ($this->driver === 'sqlite') {
            $sql .= ' ON CONFLICT (tenant_id, rp_id, credential_id) DO NOTHING';
        }

        try {
            $inserted = $this->run($sql, [
                'id' => base64_encode($source->credentialId),
                'handle' => base64_encode($source->userHandle),
                'pem' => $source->publicKeyPem,
                'algorithm' => $source->algorithm->value,
                'counter' => $source->signCount,
                'revision' => self::newRevision(),
                'attestation' => $source->attestationType,
                'aaguid' => $source->aaguid === null ? null : base64_encode($source->aaguid),
                'created' => $source->createdAt,
                'eligible' => (int) $source->backupEligible,
                'backup' => (int) $source->backupState,
                'uv' => (int) $source->uvInitialized,
            ])->rowCount();
        } catch (PDOException $e) {
            // The MySQL migration has one unique key: (tenant_id, rp_id, credential_id).
            if ($this->driver === 'mysql' && ($e->errorInfo[1] ?? null) === 1062) {
                throw new DuplicateCredentialException('Credential ID already registered in this scope.');
            }
            throw $e;
        }

        if ($inserted === 0) {
            throw new DuplicateCredentialException('Credential ID already registered in this scope.');
        }
    }

    public function compareAndSwapSignCount(string $credentialId, string $expectedRevision, int $newSignCount): bool
    {
        self::validateSignCount($newSignCount);

        return $this->run(
            'UPDATE webauthn_credentials SET sign_count = :counter, revision = :next WHERE ' . self::KEY
            . ' AND revision = :expected AND (sign_count < :higher OR (sign_count = 0 AND :zero = 0))',
            [
                'id' => base64_encode($credentialId),
                'expected' => $expectedRevision,
                'next' => self::newRevision(),
                'counter' => $newSignCount,
                'higher' => $newSignCount,
                'zero' => $newSignCount,
            ],
        )->rowCount() === 1;
    }

    public function deleteForUser(string $credentialId, string $userHandle): bool
    {
        return $this->run('DELETE FROM webauthn_credentials WHERE ' . self::KEY . ' AND user_handle = :handle', [
            'id' => base64_encode($credentialId),
            'handle' => base64_encode($userHandle),
        ])->rowCount() === 1;
    }

    /** @param array<string, int|string|null> $parameters */
    private function run(string $sql, array $parameters): PDOStatement
    {
        $this->requireExceptionMode();
        $statement = $this->pdo->prepare($sql);
        foreach ($parameters + ['tenant' => $this->tenantId, 'rp' => $this->rpId] as $key => $value) {
            $statement->bindValue(':' . $key, $value, match (true) {
                $value === null => PDO::PARAM_NULL,
                is_int($value) => PDO::PARAM_INT,
                default => PDO::PARAM_STR,
            });
        }
        $statement->execute();

        return $statement;
    }

    private function requireExceptionMode(): void
    {
        if ($this->pdo->getAttribute(PDO::ATTR_ERRMODE) !== PDO::ERRMODE_EXCEPTION) {
            throw new LogicException('Credential storage requires PDO::ERRMODE_EXCEPTION.');
        }
    }

    private static function validateLength(string $value, int $max, string $label): void
    {
        if ($value === '' || strlen($value) > $max) {
            throw new InvalidArgumentException("$label must be between 1 and $max bytes.");
        }
    }

    private static function validateSignCount(int $signCount): void
    {
        if ($signCount < 0 || $signCount > self::MAX_SIGN_COUNT) {
            throw new InvalidArgumentException('Sign count must be an unsigned 32-bit integer.');
        }
    }

    private static function newRevision(): string
    {
        return bin2hex(random_bytes(16));
    }

    /** @param array<string, int|string|null> $row */
    private static function hydrate(array $row): StoredCredential
    {
        return new StoredCredential(new PublicKeyCredentialSource(
            credentialId: self::decode((string) $row['credential_id']),
            publicKeyPem: (string) $row['public_key_pem'],
            algorithm: CoseAlgorithm::from((int) $row['algorithm']),
            userHandle: self::decode((string) $row['user_handle']),
            signCount: (int) $row['sign_count'],
            attestationType: $row['attestation_type'] === null ? null : (string) $row['attestation_type'],
            aaguid: $row['aaguid'] === null ? null : self::decode((string) $row['aaguid']),
            createdAt: (int) $row['created_at'],
            backupEligible: (bool) $row['backup_eligible'],
            backupState: (bool) $row['backup_state'],
            uvInitialized: (bool) $row['uv_initialized'],
        ), (string) $row['revision']);
    }

    private static function decode(string $encoded): string
    {
        $decoded = base64_decode($encoded, true);
        if ($decoded === false || base64_encode($decoded) !== $encoded) {
            throw new UnexpectedValueException('Invalid binary encoding in stored credential.');
        }

        return $decoded;
    }
}
