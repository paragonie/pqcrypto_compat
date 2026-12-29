<?php
declare(strict_types=1);
namespace ParagonIE\PQCrypto\Internal;

use SodiumCryptoXofShake128State;
use SodiumCryptoXofShake256State;
use ParagonIE\PQCrypto\Attributes\Internal;
use ParagonIE\PQCrypto\Util;
use SodiumException;
use function array_slice;
use function array_values;
use function extension_loaded;
use function function_exists;
use function min;
use function pack;
use function sodium_crypto_xof_shake128_init;
use function sodium_crypto_xof_shake256_init;
use function sodium_crypto_xof_shake128_squeeze;
use function sodium_crypto_xof_shake256_squeeze;
use function sodium_crypto_xof_shake128_update;
use function sodium_crypto_xof_shake256_update;
use function str_pad;
use function str_repeat;
use function strlen;
use function substr;
use function unpack;

#[Internal]
final class Keccak extends Util
{
    private const ROUNDS = 24;
    private const SHAKE256_RATE = 136;

    /** @var int[] Precomputed Keccak-f[1600] round constants */
    private const RC = [
        1, 32898,
        -9223372036854742902, -9223372034707259392,
        32907, 2147483649,
        -9223372034707259263, -9223372036854743031,
        138, 136,
        2147516425, 2147483658,
        2147516555, -9223372036854775669,
        -9223372036854742903, -9223372036854743037,
        -9223372036854743038, -9223372036854775680,
        32778, -9223372034707292150,
        -9223372034707259263, -9223372036854742912,
        2147483649, -9223372034707259384,
    ];

    /** @var int[] */
    private array $state;

    private readonly bool $useSodium;

    /** @var SodiumCryptoXofShake128State|SodiumCryptoXofShake256State|null $native */
    private ?object $native = null;
    private string $buffer = '';
    private int $rate;
    private bool $squeezing = false;
    private bool $hasOutputBlock = false;
    private string $squeezeBuffer = '';

    private function __construct(int $rate)
    {
        $this->rate = $rate;
        static $available = [];
        $this->useSodium = $available[$rate] ??= self::supportsSodium($rate);
        if ($this->useSodium) {
            $this->native = $rate === self::SHAKE256_RATE
                ? sodium_crypto_xof_shake256_init()
                : sodium_crypto_xof_shake128_init();
            return;
        }
        $this->state = [
            0, 0, 0, 0, 0,
            0, 0, 0, 0, 0,
            0, 0, 0, 0, 0,
            0, 0, 0, 0, 0,
            0, 0, 0, 0, 0,
        ];
    }

    private static function supportsSodium(int $rate): bool
    {
        static $loaded;
        $loaded ??= extension_loaded('sodium');
        if (!$loaded) {
            return false;
        }

        // Older builds may lack SHAKE, and sodium_compat can define the same names.
        $prefix = $rate === self::SHAKE256_RATE ? 'sodium_crypto_xof_shake256_' : 'sodium_crypto_xof_shake128_';
        foreach (['init', 'update', 'squeeze'] as $suffix) {
            $name = $prefix . $suffix;
            if (!function_exists($name) || (new \ReflectionFunction($name))->getExtensionName() !== 'sodium') {
                return false;
            }
        }
        return true;
    }

    public function __clone(): void
    {
        if ($this->useSodium) {
            $this->native = clone $this->native;
        }
    }

    /**
     * SHAKE128: rate=168, capacity=256
     */
    public static function shake128(): self
    {
        return new self(168);
    }

    /**
     * SHAKE256: rate=136, capacity=512
     */
    public static function shake256(): self
    {
        return new self(self::SHAKE256_RATE);
    }

    /**
     * One-shot SHAKE256. SLH-DSA's PRF, F and H fit in a single rate block
     * and need at most four output lanes.
     */
    public static function shake256Digest(#[\SensitiveParameter] string $input, int $length): string
    {
        if (strlen($input) >= self::SHAKE256_RATE || $length > 32 || $length <= 0) {
            return self::shake256()->absorb($input)->squeeze($length);
        }

        // Absorbing into an all-zero state just loads the padded block.
        $block = self::pad($input, self::SHAKE256_RATE) . str_repeat("\0", 64);
        $state = self::permute(array_values(unpack('P*', $block)));
        return substr(pack('P4', $state[0], $state[1], $state[2], $state[3]), 0, $length);
    }

    public function absorb(#[\SensitiveParameter] string $data): self
    {
        if ($this->useSodium) {
            if ($this->rate === self::SHAKE256_RATE) {
                sodium_crypto_xof_shake256_update($this->native, $data);
            } else {
                sodium_crypto_xof_shake128_update($this->native, $data);
            }
            return $this;
        }
        $length = strlen($data);
        $offset = 0;
        if ($this->buffer !== '') {
            $take = min($this->rate - strlen($this->buffer), $length);
            $this->buffer .= substr($data, 0, $take);
            if (strlen($this->buffer) < $this->rate) {
                return $this;
            }
            $this->absorbBlock($this->buffer);
            $this->buffer = '';
            $offset = $take;
        }
        // Copy each rate block once, rather than the entire remaining input.
        while ($length - $offset >= $this->rate) {
            $this->absorbBlock(substr($data, $offset, $this->rate));
            $offset += $this->rate;
        }
        $this->buffer = substr($data, $offset);
        return $this;
    }

    /**
     * @throws SodiumException
     */
    public function squeeze(int $length): string
    {
        if ($this->useSodium) {
            if ($length <= 0) {
                return '';
            }
            return $this->rate === self::SHAKE256_RATE
                ? sodium_crypto_xof_shake256_squeeze($this->native, $length)
                : sodium_crypto_xof_shake128_squeeze($this->native, $length);
        }
        if (!$this->squeezing) {
            $this->finalize();
        }

        $output = '';

        if ($this->squeezeBuffer !== '') {
            $take = min($length, strlen($this->squeezeBuffer));
            $output .= substr($this->squeezeBuffer, 0, $take);
            $this->squeezeBuffer = substr($this->squeezeBuffer, $take);
            $length -= $take;
        }

        while ($length > 0) {
            $block = $this->squeezeBlock();
            $take = min($length, $this->rate);
            $output .= substr($block, 0, $take);
            if ($take < $this->rate) {
                $this->squeezeBuffer = substr($block, $take);
            }
            $length -= $take;
        }

        return $output;
    }

    private static function pad(#[\SensitiveParameter] string $input, int $rate): string
    {
        // The SHAKE suffix and final padding bit can share the last byte.
        $pad = str_pad($input . "\x1f", $rate, "\0");
        $last = $rate - 1;
        $pad[$last] = $pad[$last] | "\x80";
        return $pad;
    }

    private function finalize(): void
    {
        $this->absorbBlock(self::pad($this->buffer, $this->rate));
        $this->squeezing = true;
        $this->buffer = '';
    }

    private function absorbBlock(#[\SensitiveParameter] string $block): void
    {
        // unpack() numbers the little-endian lanes from 1.
        foreach (unpack('P*', $block) as $i => $word) {
            $this->state[$i - 1] ^= $word;
        }
        $this->state = self::permute($this->state);
    }

    private function squeezeBlock(): string
    {
        if ($this->hasOutputBlock) {
            $this->state = self::permute($this->state);
        }
        $this->hasOutputBlock = true;
        return pack('P*', ...array_slice($this->state, 0, $this->rate >> 3));
    }

    /**
     * @param int[] $state
     * @return int[]
     */
    private static function permute(#[\SensitiveParameter] array $state): array
    {
        [
            $s0, $s1, $s2, $s3, $s4,
            $s5, $s6, $s7, $s8, $s9,
            $s10, $s11, $s12, $s13, $s14,
            $s15, $s16, $s17, $s18, $s19,
            $s20, $s21, $s22, $s23, $s24
        ] = $state;

        for ($round = 0; $round < self::ROUNDS; $round++) {
            // θ — inline rotl64($c, 1) to avoid 5 calls/round
            $c0 = $s0 ^ $s5 ^ $s10 ^ $s15 ^ $s20;
            $c1 = $s1 ^ $s6 ^ $s11 ^ $s16 ^ $s21;
            $c2 = $s2 ^ $s7 ^ $s12 ^ $s17 ^ $s22;
            $c3 = $s3 ^ $s8 ^ $s13 ^ $s18 ^ $s23;
            $c4 = $s4 ^ $s9 ^ $s14 ^ $s19 ^ $s24;

            $d0 = $c4 ^ (($c1 << 1) | (($c1 >> 63) & 1));
            $d1 = $c0 ^ (($c2 << 1) | (($c2 >> 63) & 1));
            $d2 = $c1 ^ (($c3 << 1) | (($c3 >> 63) & 1));
            $d3 = $c2 ^ (($c4 << 1) | (($c4 >> 63) & 1));
            $d4 = $c3 ^ (($c0 << 1) | (($c0 >> 63) & 1));

            $s0 ^= $d0;
            $s1 ^= $d1;
            $s2 ^= $d2;
            $s3 ^= $d3;
            $s4 ^= $d4;
            $s5 ^= $d0;
            $s6 ^= $d1;
            $s7 ^= $d2;
            $s8 ^= $d3;
            $s9 ^= $d4;
            $s10 ^= $d0;
            $s11 ^= $d1;
            $s12 ^= $d2;
            $s13 ^= $d3;
            $s14 ^= $d4;
            $s15 ^= $d0;
            $s16 ^= $d1;
            $s17 ^= $d2;
            $s18 ^= $d3;
            $s19 ^= $d4;
            $s20 ^= $d0;
            $s21 ^= $d1;
            $s22 ^= $d2;
            $s23 ^= $d3;
            $s24 ^= $d4;

            // Rho and pi: rotate into the destination lanes.
            $r0 = $s0;
            $r10 = ($s1 << 1) | (($s1 >> 63) & 0x1);
            $r7 = ($s10 << 3) | (($s10 >> 61) & 0x7);
            $r11 = ($s7 << 6) | (($s7 >> 58) & 0x3f);
            $r17 = ($s11 << 10) | (($s11 >> 54) & 0x3ff);
            $r18 = ($s17 << 15) | (($s17 >> 49) & 0x7fff);
            $r3 = ($s18 << 21) | (($s18 >> 43) & 0x1fffff);
            $r5 = ($s3 << 28) | (($s3 >> 36) & 0xfffffff);
            $r16 = ($s5 << 36) | (($s5 >> 28) & 0xfffffffff);
            $r8 = ($s16 << 45) | (($s16 >> 19) & 0x1fffffffffff);
            $r21 = ($s8 << 55) | (($s8 >> 9) & 0x7fffffffffffff);
            $r24 = ($s21 << 2) | (($s21 >> 62) & 0x3);
            $r4 = ($s24 << 14) | (($s24 >> 50) & 0x3fff);
            $r15 = ($s4 << 27) | (($s4 >> 37) & 0x7ffffff);
            $r23 = ($s15 << 41) | (($s15 >> 23) & 0x1ffffffffff);
            $r19 = ($s23 << 56) | (($s23 >> 8) & 0xffffffffffffff);
            $r13 = ($s19 << 8) | (($s19 >> 56) & 0xff);
            $r12 = ($s13 << 25) | (($s13 >> 39) & 0x1ffffff);
            $r2 = ($s12 << 43) | (($s12 >> 21) & 0x7ffffffffff);
            $r20 = ($s2 << 62) | (($s2 >> 2) & 0x3fffffffffffffff);
            $r14 = ($s20 << 18) | (($s20 >> 46) & 0x3ffff);
            $r22 = ($s14 << 39) | (($s14 >> 25) & 0x7fffffffff);
            $r9 = ($s22 << 61) | (($s22 >> 3) & 0x1fffffffffffffff);
            $r6 = ($s9 << 20) | (($s9 >> 44) & 0xfffff);
            $r1 = ($s6 << 44) | (($s6 >> 20) & 0xfffffffffff);

            // Chi: read each row from the rotated lanes.
            $s0 = $r0 ^ ((~$r1) & $r2);
            $s1 = $r1 ^ ((~$r2) & $r3);
            $s2 = $r2 ^ ((~$r3) & $r4);
            $s3 = $r3 ^ ((~$r4) & $r0);
            $s4 = $r4 ^ ((~$r0) & $r1);

            $s5 = $r5 ^ ((~$r6) & $r7);
            $s6 = $r6 ^ ((~$r7) & $r8);
            $s7 = $r7 ^ ((~$r8) & $r9);
            $s8 = $r8 ^ ((~$r9) & $r5);
            $s9 = $r9 ^ ((~$r5) & $r6);

            $s10 = $r10 ^ ((~$r11) & $r12);
            $s11 = $r11 ^ ((~$r12) & $r13);
            $s12 = $r12 ^ ((~$r13) & $r14);
            $s13 = $r13 ^ ((~$r14) & $r10);
            $s14 = $r14 ^ ((~$r10) & $r11);

            $s15 = $r15 ^ ((~$r16) & $r17);
            $s16 = $r16 ^ ((~$r17) & $r18);
            $s17 = $r17 ^ ((~$r18) & $r19);
            $s18 = $r18 ^ ((~$r19) & $r15);
            $s19 = $r19 ^ ((~$r15) & $r16);

            $s20 = $r20 ^ ((~$r21) & $r22);
            $s21 = $r21 ^ ((~$r22) & $r23);
            $s22 = $r22 ^ ((~$r23) & $r24);
            $s23 = $r23 ^ ((~$r24) & $r20);
            $s24 = $r24 ^ ((~$r20) & $r21);

            // ι
            $s0 ^= self::RC[$round];
        }
        return [
            $s0, $s1, $s2, $s3, $s4,
            $s5, $s6, $s7, $s8, $s9,
            $s10, $s11, $s12, $s13, $s14,
            $s15, $s16, $s17, $s18, $s19,
            $s20, $s21, $s22, $s23, $s24
        ];
    }
}
