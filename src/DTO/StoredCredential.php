<?php

declare(strict_types=1);

namespace MonkeysLegion\WebAuthn\DTO;

/** A detached credential and the opaque revision observed in the same read. */
final readonly class StoredCredential
{
    public function __construct(
        public PublicKeyCredentialSource $source,
        public string $revision,
    ) {}
}
