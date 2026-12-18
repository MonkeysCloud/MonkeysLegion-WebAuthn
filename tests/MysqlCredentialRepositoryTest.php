<?php

declare(strict_types=1);

namespace MonkeysLegion\WebAuthn\Tests;

use PDO;

final class MysqlCredentialRepositoryTest extends PdoCredentialRepositoryTestCase
{
    protected function driver(): string
    {
        return 'mysql';
    }

    protected function connect(): PDO
    {
        $dsn = getenv('WEBAUTHN_MYSQL_TEST_DSN');
        if ($dsn === false || $dsn === '') {
            self::markTestSkipped('Set WEBAUTHN_MYSQL_TEST_DSN to a disposable MySQL database.');
        }
        self::assertStringStartsWith('mysql:', $dsn);

        return new PDO(
            $dsn,
            (string) getenv('WEBAUTHN_MYSQL_TEST_USER'),
            (string) getenv('WEBAUTHN_MYSQL_TEST_PASSWORD'),
            [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_EMULATE_PREPARES => false],
        );
    }
}
