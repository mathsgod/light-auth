<?php
declare(strict_types=1);

namespace Light\Auth\Event;

final readonly class LoginLocked
{
    public function __construct(
        public ?string $username,
        public string $ip,
        public string $method,
        public int $retryAfter,
    ) {}
}
