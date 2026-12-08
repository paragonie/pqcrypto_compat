<?php
declare(strict_types=1);
namespace ParagonIE\PQCrypto\Internal\SLHDSA;

use ParagonIE\PQCrypto\Exception\SLHDSAInternalException;

/**
 * FIPS 205, Table 2. All SHAKE parameter sets use SHAKE256.
 *
 * @internal
 */
final class Params
{
    public readonly string $hash;
    public readonly string $speed;
    public readonly int $n;
    public readonly int $h;
    public readonly int $d;
    public readonly int $a;
    public readonly int $k;

    public function __construct(string $hash, string $speed)
    {
        $hash = strtolower($hash);
        $speed = strtolower($speed);
        $this->speed = match ($speed) {
            'fast', 'f' => 'fast',
            'small', 's' => 'small',
            default => throw new SLHDSAInternalException('Unknown SLH-DSA speed'),
        };
        $this->hash = match ($hash) {
            'shake128', 'shake192', 'shake256' => $hash,
            'sha2-128', 'sha2_128', 'sha2128' => 'sha2-128',
            'sha2-192', 'sha2_192', 'sha2192' => 'sha2-192',
            'sha2-256', 'sha2_256', 'sha2256' => 'sha2-256',
            default => throw new SLHDSAInternalException('Unknown SLH-DSA hash'),
        };
        $level = (int) substr($this->hash, -3);
        [$this->n, $this->h, $this->d, $this->a, $this->k] = match ([$level, $this->speed]) {
            [128, 'small'] => [16, 63, 7, 12, 14],
            [128, 'fast'] => [16, 66, 22, 6, 33],
            [192, 'small'] => [24, 63, 7, 14, 17],
            [192, 'fast'] => [24, 66, 22, 8, 33],
            [256, 'small'] => [32, 64, 8, 14, 22],
            [256, 'fast'] => [32, 68, 17, 9, 35],
        };
    }

    public function signatureLength(): int
    {
        return $this->n *
            (
                1 + $this->k * ($this->a + 1)
                + $this->h
                + $this->d
                * (2 * $this->n + 3)
            );
    }

    public function matches(self $other): bool
    {
        return $this->hash === $other->hash && $this->speed === $other->speed;
    }
}
