<?php

declare(strict_types=1);

namespace MonkeysLegion\WebAuthn\Enum;

enum ChallengeCeremony: string
{
    case Registration = 'registration';
    case Authentication = 'authentication';
}
