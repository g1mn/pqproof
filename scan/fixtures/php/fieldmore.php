<?php
$request->setSignType('SM2'); $key = $config['private_key'];
$options = ['namedCurve' => 'sm2'];
const OID_ED25519 = '1.3.101.112';
$algorithmOid = '1.3.101.112';
use function sodium_crypto_sign_detached, sodium_crypto_sign_publickey;
use function sodium_crypto_box_keypair, sodium_crypto_box_publickey;
use function sodium_crypto_scalarmult_ristretto255;
$x = 1;
$auth = ['VAPID' => ['subject' => $this->subject, 'publicKey' => $pub]];
$auth = array('VAPID' => array('subject' => env('CONTACT', 'a'), 'privateKey' => $priv));
$auth = ['VAPID' => []]; $other = ['publicKey' => $pub];
use function sodium_crypto_kem_mlkem768_keypair;
$auth = ['VAPID' => [
    'subject' => $config['contact'],
    'publicKey' => $config['key'],
]];
