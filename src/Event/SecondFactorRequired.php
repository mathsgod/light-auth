<?php
declare(strict_types=1);

namespace Light\Auth\Event;

final readonly class SecondFactorRequired
{
    public function __construct(
        public string $userId,
        public string $ip,
    ) {}
}
