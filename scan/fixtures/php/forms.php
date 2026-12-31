<?php use function sodium_crypto_sign_detached;
if (-7 === $coseAlg) { return true; }
$ok = in_array($credential->coseAlg, [-7], true);
if ($this->algorithmOid !== '1.3.101.112') { return false; }
use ParagonIE\Paseto\Keys\{Version3\AsymmetricPublicKey as V3Key, Version4\AsymmetricPublicKey as V4Key};
use ParagonIE\Paseto\Keys\Version3\{SymmetricKey, AsymmetricSecretKey};
use function sodium_crypto_sign_ed25519_pk_to_curve25519 as toExchangeKey;
use ParagonIE\Paseto\Keys\{Version5\AsymmetricPublicKey, SymmetricKey};
$push = array('vapid' => array('enabled' => false),
    'apns' => array('pem' => $certificatePath));
if (-49 === $coseAlg) { return true; }
$push = ['vapid' => [
    'subject' => env(
        'CONTACT'
    ),
    'private_key' => $key,
]];
