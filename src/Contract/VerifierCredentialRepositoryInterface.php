<?php

declare(strict_types=1);

namespace MonkeysLegion\WebAuthn\Contract;

/** Credential storage for verifiers that must not succeed before a durable commit. */
interface VerifierCredentialRepositoryInterface extends ScopedCredentialRepositoryInterface, ScopedStorageInterface
{
    /** Throw unless subsequent operations can commit before returning to the verifier. */
    public function requireAutocommit(): void;
}
