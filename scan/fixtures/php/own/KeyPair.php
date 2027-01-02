<?php
namespace Acme\Wallet\Crypto;

final class KeyPair
{
    public static function random(): KeyPair { return new self(random_bytes(32)); }
    public function sign(string $m): string { return sodium_crypto_sign_detached($m, $this->secret); }
}
