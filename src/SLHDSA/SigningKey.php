<?php
declare(strict_types=1);
namespace ParagonIE\PQCrypto\SLHDSA;

use ParagonIE\PQCrypto\Exception\SLHDSAInternalException;
use ParagonIE\PQCrypto\Internal\SLHDSA\Operations;
use ParagonIE\PQCrypto\Internal\SLHDSA\Params;
use ParagonIE\PQCrypto\SigningKeyInterface;
use ParagonIE\PQCrypto\Traits\SensitiveDebugInfoTrait;
use SensitiveParameter;

class SigningKey implements SigningKeyInterface
{
    use SensitiveDebugInfoTrait;

    protected function __construct(
        private Params $params,
        #[SensitiveParameter] private string $sk
    ) {}

    /**
     * @throws SLHDSAInternalException
     */
    public static function fromBytes(
        #[SensitiveParameter] string $bytes,
        string $hash,
        string $speed
    ): self {
        $params = new Params($hash, $speed);
        if (strlen($bytes) !== 4 * $params->n) {
            throw new SLHDSAInternalException('Invalid SLH-DSA signing key length');
        }
        return new self($params, $bytes);
    }

    public function bytes(): string
    {
        return $this->sk;
    }

    public function getParams(): Params
    {
        return $this->params;
    }

    /**
     * @throws SLHDSAInternalException
     */
    public function sign(string $message, string $ctx = ''): Signature
    {
        $mPrime = Operations::prepareMessage($message, $ctx);
        return Signature::fromBytes(
            Operations::signInternal($this->params, $this->sk, $mPrime),
            $this->params->hash,
            $this->params->speed
        );
    }

    /**
     * @throws SLHDSAInternalException
     */
    public function getVerificationKey(): VerificationKey
    {
        return VerificationKey::fromBytes(
            substr($this->sk, 2 * $this->params->n),
            $this->params->hash,
            $this->params->speed
        );
    }
}
