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

use MonkeysLegion\WebAuthn\Enum\AttestationConveyance;
use MonkeysLegion\WebAuthn\Enum\AuthenticatorAttachment;
use MonkeysLegion\WebAuthn\Enum\CoseAlgorithm;
use MonkeysLegion\WebAuthn\Enum\ResidentKey;
use MonkeysLegion\WebAuthn\Enum\UserVerification;

/**
 * PublicKeyCredentialCreationOptions — sent to navigator.credentials.create().
 *
 * SECURITY: The challenge is a CSPRNG nonce, bound to the user session.
 */
final readonly class CreationOptions
{
    /**
     * @param list<CoseAlgorithm>              $algorithms   Allowed algorithms.
     * @param list<string>                     $excludeCredentials Credential IDs to exclude.
     */
    public function __construct(
        public RelyingParty $rp,
        public UserEntity $user,
        public string $challenge,
        public array $algorithms = [CoseAlgorithm::ES256, CoseAlgorithm::RS256],
        public int $timeout = 60000,
        public AttestationConveyance $attestation = AttestationConveyance::None,
        public ?AuthenticatorAttachment $authenticatorAttachment = null,
        public ResidentKey $residentKey = ResidentKey::Preferred,
        public UserVerification $userVerification = UserVerification::Preferred,
        public array $excludeCredentials = [],
    ) {}

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        $pubKeyParams = array_map(
            fn(CoseAlgorithm $alg) => ['type' => 'public-key', 'alg' => $alg->value],
            $this->algorithms,
        );

        $excludeCreds = array_map(
            fn(string $id) => [
                'type' => 'public-key',
                'id'   => base64_encode($id),
            ],
            $this->excludeCredentials,
        );

        $options = [
            'rp'                     => $this->rp->toArray(),
            'user'                   => $this->user->toArray(),
            'challenge'              => base64_encode($this->challenge),
            'pubKeyCredParams'       => $pubKeyParams,
            'timeout'                => $this->timeout,
            'attestation'            => $this->attestation->value,
            'authenticatorSelection' => [
                'residentKey'      => $this->residentKey->value,
                'userVerification' => $this->userVerification->value,
            ],
        ];

        if ($this->authenticatorAttachment !== null) {
            $options['authenticatorSelection']['authenticatorAttachment'] =
                $this->authenticatorAttachment->value;
        }

        if ($excludeCreds !== []) {
            $options['excludeCredentials'] = $excludeCreds;
        }

        return $options;
    }
}
