<?php
declare(strict_types=1);

namespace Light\Auth\Event;

final readonly class LoginSucceeded
{
    public function __construct(
        public string $userId,
        public string $ip,
        public string $method,
    ) {}
}
