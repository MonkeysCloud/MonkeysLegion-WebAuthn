<?php

declare(strict_types=1);

/**
 * MonkeysLegion WebAuthn v1
 *
 * @package   MonkeysLegion\WebAuthn
 * @author    MonkeysCloud <jorge@monkeys.cloud>
 * @license   MIT
 *
 * @requires  PHP 8.4
 */

namespace MonkeysLegion\WebAuthn\Storage;

use MonkeysLegion\WebAuthn\Contract\ChallengeStorageInterface;

/**
 * In-memory challenge storage — for testing.
 *
 * SECURITY: Challenges are single-use and auto-expire.
 */
final class InMemoryChallengeStorage implements ChallengeStorageInterface
{
    /** @var array<string, array{challenge: string, expires_at: int}> */
    private array $challenges = [];

    public function store(string $key, string $challenge, int $ttl = 300): void
    {
        $this->challenges[$key] = [
            'challenge'  => $challenge,
            'expires_at' => time() + $ttl,
        ];
    }

    public function consume(string $key): ?string
    {
        if (!isset($this->challenges[$key])) {
            return null;
        }

        $entry = $this->challenges[$key];
        unset($this->challenges[$key]);

        if (time() >= $entry['expires_at']) {
            return null;
        }

        return $entry['challenge'];
    }
}
