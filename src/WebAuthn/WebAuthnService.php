<?php
declare(strict_types=1);
namespace Light\Auth\WebAuthn;
use Light\Auth\{AttemptLimiter, Challenges, LoginEvents, LoginResult};
use Psr\EventDispatcher\EventDispatcherInterface;
use Light\Auth\Contract\{UserRepository, CredentialRepository};
use Webauthn\{AuthenticatorAssertionResponse, AuthenticatorAssertionResponseValidator, CredentialRecord, PublicKeyCredential, PublicKeyCredentialRequestOptions};
final class WebAuthnService
{
    private LoginEvents $events;
    private AuthenticatorAssertionResponseValidator $validator;
    /** @param list<string> $allowedOrigins */
    public function __construct(
        private UserRepository $users,
        private CredentialRepository $credentials,
        private Challenges $challenges,
        private AttemptLimiter $limiter,
        private string $rpId,
        array $allowedOrigins,
        ?EventDispatcherInterface $dispatcher = null,
    ) {
        $this->events = new LoginEvents($dispatcher);
        $factory = RelyingParty::factory($rpId, $allowedOrigins);
        $this->validator = AuthenticatorAssertionResponseValidator::create($factory->requestCeremony());
    }
    // Discoverable credentials: no username lookup or account-dependent allowCredentials list.
    public function begin(string $binding): AssertionRequest
    {
        $serializer = Serializer::create();
        $options = PublicKeyCredentialRequestOptions::create(random_bytes(32), $this->rpId, [], 'required', 60000);
        $json = $serializer->serialize($options, 'json');
        $token = $this->challenges->issue('webauthn', $binding, ['options' => $json]);
        return new AssertionRequest($token, json_decode($json, true, 512, JSON_THROW_ON_ERROR));
    }
    /** @param array<string, mixed> $assertion */
    public function complete(string $token, array $assertion, string $ip, string $binding): LoginResult
    {
        $key = $this->limiter->loginKey('webauthn', $ip);
        if ($retry = $this->limiter->reserve($key)) return $this->events->locked($retry, $ip, 'passkey');
        $data = $this->challenges->consume($token, 'webauthn', $binding);
        if (!$data) return $this->events->invalid($ip, 'passkey');
        $serializer = Serializer::create();
        // Repository/cache errors deliberately propagate; only invalid protocol input is mapped to failure.
        try {
            $credential = $serializer->deserialize(json_encode($assertion, JSON_THROW_ON_ERROR), PublicKeyCredential::class, 'json');
        } catch (\Throwable) { return $this->events->invalid($ip, 'passkey'); }
        if (!$credential->response instanceof AuthenticatorAssertionResponse) return $this->events->invalid($ip, 'passkey');
        $stored = $this->credentials->find($credential->rawId);
        if (!$stored) return $this->events->invalid($ip, 'passkey');
        $user = $this->users->findById($stored->userId);
        if (!$user || $user->disabled) return $this->events->invalid($ip, 'passkey');
        $record = $serializer->deserialize($stored->record, CredentialRecord::class, 'json');
        $options = $serializer->deserialize($data['options'], PublicKeyCredentialRequestOptions::class, 'json');
        if (!hash_equals($record->publicKeyCredentialId, $credential->rawId)) return $this->events->invalid($ip, 'passkey');
        try {
            $updated = $this->validator->check($record, $credential->response, $options, $this->rpId, null);
        } catch (\Throwable) { return $this->events->invalid($ip, 'passkey'); }
        if (!$this->credentials->replace($stored, $serializer->serialize($updated, 'json'))) return $this->events->invalid($ip, 'passkey');
        $this->limiter->loginSucceeded($key);
        return $this->events->authenticated($user->id, $ip, 'passkey');
    }
}
