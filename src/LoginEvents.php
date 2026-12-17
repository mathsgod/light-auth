<?php
declare(strict_types=1);

namespace Light\Auth;

use Light\Auth\Event\{LoginFailed, LoginLocked, LoginSucceeded, PasswordExpired, PasswordRehashed, SecondFactorRequired, TotpFailed};
use Psr\EventDispatcher\EventDispatcherInterface;

/** @internal Keep event payloads separate from challenge tokens and credentials. */
final readonly class LoginEvents
{
    public function __construct(private ?EventDispatcherInterface $dispatcher) {}

    public function authenticated(string $userId, string $ip, string $method, bool $rehashed = false): LoginResult
    {
        if ($rehashed) $this->dispatcher?->dispatch(new PasswordRehashed($userId, $ip));
        $this->dispatcher?->dispatch(new LoginSucceeded($userId, $ip, $method));
        return LoginResult::authenticated($userId);
    }

    public function invalid(string $ip, string $method, ?string $username = null): LoginResult
    {
        $this->dispatcher?->dispatch($method === 'totp'
            ? new TotpFailed($username, $ip)
            : new LoginFailed($username, $ip, $method));
        return LoginResult::invalid();
    }

    public function locked(int $retry, string $ip, string $method, ?string $username = null): LoginResult
    {
        $this->dispatcher?->dispatch(new LoginLocked($username, $ip, $method, $retry));
        return LoginResult::locked($retry);
    }

    public function expired(string $userId, string $ip): LoginResult
    {
        $this->dispatcher?->dispatch(new PasswordExpired($userId, $ip));
        return LoginResult::expired();
    }

    public function secondFactor(string $userId, string $ip, #[\SensitiveParameter] string $token): LoginResult
    {
        $this->dispatcher?->dispatch(new SecondFactorRequired($userId, $ip));
        return LoginResult::secondFactor($token);
    }
}
