<?php
declare(strict_types=1);

namespace Light\Auth\Tests;

use Light\Auth\{LoginService, Status};
use Light\Auth\Event\{LoginFailed, LoginLocked, LoginSucceeded, PasswordExpired, SecondFactorRequired, TotpFailed};
use OTPHP\TOTP;
use Psr\EventDispatcher\EventDispatcherInterface;

final class AuthenticationEventsTest extends AuthTestCase
{
    private RecordingDispatcher $dispatcher;

    protected function setUp(): void
    {
        parent::setUp();
        $this->dispatcher = new RecordingDispatcher();
        $this->login = new LoginService(
            $this->users, $this->limiter, $this->challenges, $this->totp, $this->clock,
            dispatcher: $this->dispatcher,
        );
    }

    public function testFailureAndLockoutDoNotRevealAccountExistence(): void
    {
        $this->addUser();
        foreach ([' ALICE ', 'missing'] as $name) {
            $this->dispatcher->events = [];
            for ($i = 0; $i < 3; $i++) {
                $this->login->password($name, 'wrong', 'ip', 'browser');
            }
            $locked = $this->login->password($name, 'wrong', 'ip', 'browser');
            $username = strtolower(trim($name));
            $expected = array_fill(0, 3, new LoginFailed($username, 'ip', 'password'));
            $expected[] = new LoginLocked($username, 'ip', 'password', $locked->retryAfter);
            self::assertEquals($expected, $this->dispatcher->events);
        }
    }

    public function testExpiredPasswordDoesNotEmitSuccess(): void
    {
        $this->addUser(expires: $this->clock->timestamp);
        $this->login->password('alice', 'correct', 'ip', 'browser');
        self::assertEquals([new PasswordExpired('42', 'ip')], $this->dispatcher->events);
    }

    public function testTotpEventsContainOnlyPublicMetadata(): void
    {
        $user = $this->addUser(mfa: true);
        $token = $this->login->password('alice', 'correct', 'ip', 'browser')->challengeToken;
        $this->login->secondFactor($token, 'invalid', 'ip', 'browser');
        $token = $this->login->password('alice', 'correct', 'ip', 'browser')->challengeToken;
        $code = TOTP::createFromSecret($user->totpSecret)->at($this->clock->timestamp);
        self::assertSame(Status::Authenticated, $this->login->secondFactor($token, $code, 'ip', 'browser')->status);
        $this->login->secondFactor($token, $code, 'ip', 'browser');
        self::assertEquals([
            new SecondFactorRequired('42', 'ip'),
            new TotpFailed('alice', 'ip'),
            new SecondFactorRequired('42', 'ip'),
            new LoginSucceeded('42', 'ip', 'totp'),
            new TotpFailed(null, 'ip'),
        ], $this->dispatcher->events);
        self::assertInstanceOf(LoginFailed::class, $this->dispatcher->events[1]);
        self::assertSame(['userId' => '42', 'ip' => 'ip'], (array) $this->dispatcher->events[0]);
        self::assertSame(['username' => 'alice', 'ip' => 'ip', 'method' => 'totp'], (array) $this->dispatcher->events[1]);
    }

    public function testListenerExceptionsPropagate(): void
    {
        $dispatcher = $this->createStub(EventDispatcherInterface::class);
        $dispatcher->method('dispatch')->willThrowException(new \RuntimeException('listener failed'));
        $login = new LoginService($this->users, $this->limiter, $this->challenges, $this->totp, dispatcher: $dispatcher);
        $this->expectExceptionMessage('listener failed');
        $login->password('missing', 'incorrect', 'ip', 'browser');
    }
}
