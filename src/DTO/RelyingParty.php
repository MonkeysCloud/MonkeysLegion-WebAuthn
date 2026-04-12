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
 * Relying Party identity — the website/server.
 */
final readonly class RelyingParty
{
    public function __construct(
        public string $id,
        public string $name,
        public ?string $icon = null,
    ) {}

    /**
     * @return array<string, string>
     */
    public function toArray(): array
    {
        $data = ['id' => $this->id, 'name' => $this->name];
        if ($this->icon !== null) {
            $data['icon'] = $this->icon;
        }
        return $data;
    }
}
