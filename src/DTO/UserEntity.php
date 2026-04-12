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

namespace MonkeysLegion\WebAuthn\DTO;

/**
 * WebAuthn user entity — identifies the user to the authenticator.
 */
final readonly class UserEntity
{
    public function __construct(
        public string $id,
        public string $name,
        public string $displayName,
    ) {}

    /**
     * @return array<string, string>
     */
    public function toArray(): array
    {
        return [
            'id'          => $this->id,
            'name'        => $this->name,
            'displayName' => $this->displayName,
        ];
    }
}
