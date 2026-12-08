<?php
declare(strict_types=1);
namespace ParagonIE\PQCrypto;

use ParagonIE\PQCrypto\Exception\SLHDSAInternalException;
use ParagonIE\PQCrypto\Internal\SLHDSA\{
    Operations,
    Params
};
use ParagonIE\PQCrypto\SLHDSA\{
    Signature,
    SigningKey,
    VerificationKey
};
use Random\RandomException;

class SLHDSA
{
    private Params $params;

    public function __construct(string $hash, string $speed)
    {
        $this->params = new Params($hash, $speed);
    }

    public function getParams(): Params
    {
        return $this->params;
    }

    /**
     * @return array{signingKey: SigningKey, verificationKey: VerificationKey}
     * @throws SLHDSAInternalException
     * @throws RandomException
     */
    public function keyGen(): array
    {
        return $this->keyFromSeed(random_bytes(3 * $this->params->n));
    }

    /**
     * The seed is SK.seed || SK.prf || PK.seed (3 * n bytes).
     *
     * @return array{signingKey: SigningKey, verificationKey: VerificationKey}
     * @throws SLHDSAInternalException
     */
    public function keyFromSeed(#[\SensitiveParameter] string $seed): array
    {
        [$sk, $vk] = Operations::keyGenInternal($this->params, $seed);
        return [
            'signingKey' => $this->importSigningKey($sk),
            'verificationKey' => $this->importVerifyingKey($vk),
        ];
    }

    /**
     * @throws SLHDSAInternalException
     */
    public function importSigningKey(#[\SensitiveParameter] string $bytes): SigningKey
    {
        return SigningKey::fromBytes($bytes, $this->params->hash, $this->params->speed);
    }

    /**
     * @throws SLHDSAInternalException
     */
    public function importVerifyingKey(string $bytes): VerificationKey
    {
        return VerificationKey::fromBytes($bytes, $this->params->hash, $this->params->speed);
    }

    /**
     * @throws SLHDSAInternalException
     */
    public function importSignature(string $bytes): Signature
    {
        return Signature::fromBytes($bytes, $this->params->hash, $this->params->speed);
    }
}
