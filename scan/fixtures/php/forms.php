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
$push = array('VAPID' => array(
    'subject' => env(
        'CONTACT'
    ), 'publicKey' => $key));
$ok = in_array($credential['coseAlg'], [-7, -257], true);
$ok = -7 === $coseAlgCount;
$params['sign_type'] = 'SM2WithSM3';
const SIGN_TYPE = 'SM3withSM2';
$auth['VAPID'] = ['publicKey' => $key];
$auth['VAPID'] = [];
$digest = 'HmacWithSM3';
$params = [['type' => 'public-key', 'alg' => -48], ['type' => 'public-key', 'alg' => -7]];
if (-7 === $this->credential->coseAlg) { return true; }
$params = [['type' => 'public-key', 'alg' => -48], ['type' => 'public-key', 'alg' => -49]];
$ok = -7 === $credential['coseAlg'];
$ok = $credential[ 'coseAlg' ] === -7;
$ok = in_array($credential[ 'coseAlg' ], [-7], true);
$auth[ 'VAPID' ] = [
    'publicKey' => $key,
];
