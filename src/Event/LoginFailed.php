<?php
declare(strict_types=1);

namespace Light\Auth\Event;

readonly class LoginFailed
{
    public function __construct(
        public ?string $username,
        public string $ip,
        public string $method,
    ) {}
}
