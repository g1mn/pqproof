<?php
namespace Acme\Wallet\Crypto;
class KeyEmpty {}
function unrelated($m, $k) { return sodium_crypto_sign_detached($m, $k); }
class
    SignBox { public function sign($m) { return sodium_crypto_sign_detached($m, $this->k); } }
class DesignBoard { public function sign($m) { return sodium_crypto_sign_detached($m, $this->k); } }
class PrivateKey { public static function fromPem($p) { return sodium_crypto_scalarmult($p, self::$q); } }
class Conversation { public function seal($m) { return sodium_crypto_sign_detached($m, $this->k); } }
class CodeSigner { public function seal($m) { return sodium_crypto_sign_detached($m, $this->k); } }
class CommonKey { public function seal($m) { return sodium_crypto_sign_detached($m, $this->k); } }
class UserSignupSales { public function seal($m) { return sodium_crypto_sign_detached($m, $this->k); } }
