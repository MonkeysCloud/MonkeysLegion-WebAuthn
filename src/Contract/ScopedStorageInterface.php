<?php

declare(strict_types=1);

namespace MonkeysLegion\WebAuthn\Contract;

/** Storage bound to a single trusted tenant and relying party. */
interface ScopedStorageInterface
{
    public function tenantId(): string;

    public function rpId(): string;
}
