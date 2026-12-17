<?php
declare(strict_types=1);
namespace Light\Auth;
use Psr\EventDispatcher\EventDispatcherInterface;
use Light\Auth\Contract\UserRepository;
use Psr\Clock\ClockInterface;
final class LoginService
{
    private LoginEvents $events;
    private static ?string $defaultDummyHash = null;
    private string $dummyPasswordHash;
    public function __construct(
        private UserRepository $users,
        private AttemptLimiter $limiter,
        private Challenges $challenges,
        private TotpVerifier $totp,
        private ClockInterface $clock = new SystemClock(),
        ?string $dummyPasswordHash = null,
        private ?PasswordRehasher $rehash = null,
        ?EventDispatcherInterface $dispatcher = null,
    ) {
        $this->events = new LoginEvents($dispatcher);
        $this->dummyPasswordHash = $dummyPasswordHash ?? (self::$defaultDummyHash ??= password_hash(bin2hex(random_bytes(32)), PASSWORD_DEFAULT));
        if ((password_get_info($this->dummyPasswordHash)['algo'] ?? null) === null) throw new \InvalidArgumentException('A valid dummy password hash is required.');
    }
    public function password(string $username, #[\SensitiveParameter] string $password, string $ip, string $binding): LoginResult
    {
        $username = strtolower(trim($username));
        $key = $this->limiter->loginKey($username, $ip);
        if ($retry = $this->limiter->reserve($key)) return $this->events->locked($retry, $ip, 'password', $username);
        $user = $this->users->findByUsername($username);
        // Use the stored username when the repository resolves an alias to an account.
        $account = $user->username ?? $username;
        if ($retry = $this->limiter->reserveAccount($account)) return $this->events->locked($retry, $ip, 'password', $username);
        $valid = password_verify($password, $user->passwordHash ?? $this->dummyPasswordHash);
        if (!$user || !$user->passwordHash || !$valid || $user->disabled) return $this->events->invalid($ip, 'password', $username);
        if ($user->passwordExpiresAt !== null && $user->passwordExpiresAt <= $this->clock->now()->getTimestamp()) return $this->events->expired($user->id, $ip);
        $newHash = $this->rehash?->prepare($password, $user->passwordHash);
        if ($user->totpSecret !== null) {
            $token = $this->challenges->issue('totp', self::binding($binding, $ip), [
                'userId' => $user->id, 'username' => $username, 'ip' => $ip,
                // Invalidate pending login if credentials or policy change before step two.
                'version' => self::version($user),
                'newHash' => $newHash,
            ]);
            return $this->events->secondFactor($user->id, $ip, $token);
        }
        if ($newHash !== null && !$this->rehash->apply($user, $newHash)) return $this->events->invalid($ip, 'password', $username);
        $this->limiter->loginSucceeded($key);
        $this->limiter->accountSucceeded($account);
        return $this->events->authenticated($user->id, $ip, 'password', $newHash !== null);
    }
    public function secondFactor(string $token, #[\SensitiveParameter] string $code, string $ip, string $binding): LoginResult
    {
        $data = $this->challenges->consume($token, 'totp', self::binding($binding, $ip));
        if (!$data || $data['ip'] !== $ip) return $this->events->invalid($ip, 'totp');
        $user = $this->users->findById($data['userId']);
        if (!$user || $user->disabled || !hash_equals($data['version'], self::version($user))) return $this->events->invalid($ip, 'totp', $data['username']);
        if ($user->passwordExpiresAt !== null && $user->passwordExpiresAt <= $this->clock->now()->getTimestamp()) return $this->events->expired($user->id, $ip);
        if (!$this->totp->verify($user, $code)) return $this->events->invalid($ip, 'totp', $data['username']);
        $rehashed = isset($data['newHash']) && $this->rehash !== null;
        if ($rehashed && !$this->rehash->apply($user, $data['newHash'])) {
            return $this->events->invalid($ip, 'totp', $data['username']);
        }
        $this->limiter->loginSucceeded($this->limiter->loginKey($data['username'], $ip));
        $this->limiter->accountSucceeded($user->username);
        return $this->events->authenticated($user->id, $ip, 'totp', $rehashed);
    }
    private static function binding(string $binding, string $ip): string
    {
        return hash('sha256', json_encode([$binding, $ip], JSON_THROW_ON_ERROR));
    }
    private static function version(User $user): string
    {
        return hash('sha256', json_encode([$user->passwordHash, $user->totpSecret, $user->passwordExpiresAt], JSON_THROW_ON_ERROR));
    }
}
