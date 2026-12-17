<?php
declare(strict_types=1);

namespace Light\Auth\Event;

final readonly class PasskeyEnrolled
{
    public function __construct(
        public string $userId,
    ) {}
}
