<?php

declare(strict_types=1);

namespace MonkeysLegion\WebAuthn\Storage;

use InvalidArgumentException;
use LogicException;
use MonkeysLegion\WebAuthn\Contract\ScopedChallengeStorageInterface;
use MonkeysLegion\WebAuthn\Enum\ChallengeCeremony;
use PDO;

/** Atomic challenge storage on an autocommit SQLite or MySQL connection. */
final class PdoChallengeStorage implements ScopedChallengeStorageInterface
{
    private const SCOPE = 'tenant_id = :tenant AND rp_id = :rp';

    private readonly string $clock;
    private readonly bool $mysql;

    public function __construct(
        private readonly PDO $pdo,
        private readonly string $tenantId,
        private readonly string $rpId,
    ) {
        $driver = $pdo->getAttribute(PDO::ATTR_DRIVER_NAME);
        $this->mysql = $driver === 'mysql';
        $this->clock = match ($driver) {
            'sqlite' => "CAST(strftime('%s', 'now') AS INTEGER)",
            'mysql' => 'UNIX_TIMESTAMP()',
            default => throw new InvalidArgumentException('Challenge storage requires PDO SQLite or MySQL.'),
        };
        self::validateLength($tenantId, 255, 'Tenant ID');
        self::validateLength($rpId, 253, 'Relying party ID');
        $this->requireAutocommit();
    }

    public function tenantId(): string
    {
        return $this->tenantId;
    }

    public function rpId(): string
    {
        return $this->rpId;
    }

    public function store(string $context, ChallengeCeremony $ceremony, ?string $userHandle, string $challenge, int $ttl = 300): void
    {
        if ($ttl < 1 || $ttl > 86_400) {
            throw new InvalidArgumentException('TTL must be between 1 and 86400 seconds.');
        }

        $this->write('INSERT INTO webauthn_challenges'
            . ' (tenant_id, rp_id, context_id, ceremony, user_handle, challenge_digest, expires_at)'
            . ' VALUES (:tenant, :rp, :context, :ceremony, :handle, :digest, ' . $this->clock . ' + :ttl)',
            self::key($context, $ceremony, $userHandle, $challenge) + ['ttl' => $ttl],
        );
    }

    public function consume(string $context, ChallengeCeremony $ceremony, ?string $userHandle, string $challenge): bool
    {
        return $this->write('DELETE FROM webauthn_challenges WHERE ' . self::SCOPE
            . ' AND context_id = :context AND ceremony = :ceremony AND user_handle = :handle'
            . ' AND challenge_digest = :digest AND expires_at > ' . $this->clock,
            self::key($context, $ceremony, $userHandle, $challenge),
        ) === 1;
    }

    /** Remove expired challenges only in this instance's tenant and RP. */
    public function purgeExpired(): int
    {
        return $this->write('DELETE FROM webauthn_challenges WHERE ' . self::SCOPE . ' AND expires_at <= ' . $this->clock);
    }

    /** @return array<string, string> */
    private static function key(string $context, ChallengeCeremony $ceremony, ?string $userHandle, string $challenge): array
    {
        self::validateLength($context, 255, 'Context');
        if ($userHandle !== null || $ceremony === ChallengeCeremony::Registration) {
            self::validateLength($userHandle ?? '', 64, 'User handle');
        }
        if (strlen($challenge) !== 32) {
            throw new InvalidArgumentException('Challenge must be exactly 32 bytes.');
        }

        return [
            'context' => $context,
            'ceremony' => $ceremony->value,
            'handle' => $userHandle ?? '', // Empty is reserved for the discoverable flow.
            'digest' => hash('sha256', $challenge),
        ];
    }

    /** @param array<string, int|string> $parameters */
    private function write(string $sql, array $parameters = []): int
    {
        $this->requireAutocommit();
        $statement = $this->pdo->prepare($sql);
        foreach ($parameters + ['tenant' => $this->tenantId, 'rp' => $this->rpId] as $key => $value) {
            $statement->bindValue(':' . $key, $value, is_int($value) ? PDO::PARAM_INT : PDO::PARAM_STR);
        }
        $statement->execute();

        return $statement->rowCount();
    }

    private function requireAutocommit(): void
    {
        if ($this->pdo->getAttribute(PDO::ATTR_ERRMODE) !== PDO::ERRMODE_EXCEPTION) {
            throw new LogicException('Challenge storage requires PDO::ERRMODE_EXCEPTION.');
        }
        if ($this->pdo->inTransaction() || ($this->mysql && (int) $this->pdo->query('SELECT @@session.autocommit')->fetchColumn() !== 1)) {
            throw new LogicException('Challenge storage requires an autocommit connection.');
        }
    }

    private static function validateLength(string $value, int $max, string $label): void
    {
        if ($value === '' || strlen($value) > $max) {
            throw new InvalidArgumentException("$label must be between 1 and $max bytes.");
        }
    }
}
