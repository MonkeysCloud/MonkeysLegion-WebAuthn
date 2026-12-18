<?php

declare(strict_types=1);

namespace MonkeysLegion\WebAuthn\Tests;

use PDO;

final class SqliteChallengeStorageTest extends PdoChallengeStorageTestCase
{
    private ?string $path = null;

    protected function driver(): string
    {
        return 'sqlite';
    }

    protected function connect(): PDO
    {
        if ($this->path === null) {
            $path = tempnam(sys_get_temp_dir(), 'webauthn-challenge-');
            self::assertNotFalse($path);
            $this->path = $path;
        }

        return new PDO('sqlite:' . $this->path, options: [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
    }

    protected function tearDown(): void
    {
        try {
            parent::tearDown();
        } finally {
            if ($this->path !== null) {
                unlink($this->path);
            }
        }
    }
}
