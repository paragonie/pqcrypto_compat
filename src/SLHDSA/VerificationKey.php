<?php
declare(strict_types=1);
namespace ParagonIE\PQCrypto\SLHDSA;

use ParagonIE\PQCrypto\Exception\SLHDSAInternalException;
use ParagonIE\PQCrypto\Internal\SLHDSA\{
    Operations,
    Params
};
use ParagonIE\PQCrypto\{
    SignatureInterface,
    VerificationKeyInterface
};

class VerificationKey implements VerificationKeyInterface
{
    protected function __construct(
        private Params $params,
        private string $vk
    ) {}

    /**
     * @throws SLHDSAInternalException
     */
    public static function fromBytes(string $bytes, string $hash, string $speed): self
    {
        $params = new Params($hash, $speed);
        if (strlen($bytes) !== 2 * $params->n) {
            throw new SLHDSAInternalException('Invalid SLH-DSA verification key length');
        }
        return new self($params, $bytes);
    }

    public function bytes(): string
    {
        return $this->vk;
    }

    public function getParams(): Params
    {
        return $this->params;
    }

    /**
     * @throws SLHDSAInternalException
     */
    public function verify(SignatureInterface $signature, string $message, string $ctx = ''): bool
    {
        if (!($signature instanceof Signature) || !$this->params->matches($signature->getParams())) {
            throw new SLHDSAInternalException('Invalid SLH-DSA signature object');
        }
        return Operations::verifyInternal(
            $this->params,
            $this->vk,
            $signature->bytes(),
            Operations::prepareMessage($message, $ctx)
        );
    }
}
