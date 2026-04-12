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

use MonkeysLegion\WebAuthn\Enum\UserVerification;

/**
 * PublicKeyCredentialRequestOptions — sent to navigator.credentials.get().
 */
final readonly class RequestOptions
{
    /**
     * @param list<string> $allowCredentials Credential IDs to allow.
     */
    public function __construct(
        public string $challenge,
        public string $rpId,
        public int $timeout = 60000,
        public UserVerification $userVerification = UserVerification::Preferred,
        public array $allowCredentials = [],
    ) {}

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        $options = [
            'challenge'        => base64_encode($this->challenge),
            'rpId'             => $this->rpId,
            'timeout'          => $this->timeout,
            'userVerification' => $this->userVerification->value,
        ];

        if ($this->allowCredentials !== []) {
            $options['allowCredentials'] = array_map(
                fn(string $id) => [
                    'type' => 'public-key',
                    'id'   => base64_encode($id),
                ],
                $this->allowCredentials,
            );
        }

        return $options;
    }
}
