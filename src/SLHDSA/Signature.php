<?php
declare(strict_types=1);
namespace ParagonIE\PQCrypto\SLHDSA;

use ParagonIE\PQCrypto\Exception\SLHDSAInternalException;
use ParagonIE\PQCrypto\Internal\SLHDSA\Params;
use ParagonIE\PQCrypto\SignatureInterface;

class Signature implements SignatureInterface
{
    protected function __construct(private Params $params, private string $signature)
    {}

    /**
     * @throws SLHDSAInternalException
     */
    public static function fromBytes(string $bytes, string $hash, string $speed): self
    {
        $params = new Params($hash, $speed);
        if (strlen($bytes) !== $params->signatureLength()) {
            throw new SLHDSAInternalException('Invalid SLH-DSA signature length');
        }
        return new self($params, $bytes);
    }

    public function bytes(): string
    {
        return $this->signature;
    }

    public function getParams(): Params
    {
        return $this->params;
    }
}
