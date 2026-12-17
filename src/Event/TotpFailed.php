<?php
declare(strict_types=1);

namespace Light\Auth\Event;

final readonly class TotpFailed extends LoginFailed
{
    public function __construct(?string $username, string $ip)
    {
        parent::__construct($username, $ip, 'totp');
    }
}
