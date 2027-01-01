<?php
use Minishlink\WebPush\VAPID as WebPushAuth;
$keys = VAPID::createVapidKeys();
$config = ['VAPID' => ['subject' => $url, 'publicKey' => $pub, 'privateKey' => $priv]];
$pub = $config['vapid_public_key'];
$u2fPublicKey = $prefix . $x . $y;
$key = $config['u2f_public_key'];
$factory = new BitWasp\Bitcoin\Key\Factory\PrivateKeyFactory();
use BitWasp\Bitcoin\Crypto\EcAdapter\Impl\PhpEcc\Key\PrivateKey;
use ParagonIE\Paseto\Keys\AsymmetricPublicKey;
use ParagonIE\Paseto\Keys\Version4\AsymmetricSecretKey;
use ParagonIE\Paseto\Keys\SymmetricKey;
$note = "VAPID::createVapidKeys()";
$note = 'missing u2fPublicKey';
$cfg = ['VAPID' => false, 'u2f' => false];
$hash = hash('sha256', $vapid); // use BitWasp\Bitcoin\Key\Factory\PublicKeyFactory;
$random = random_bytes(32); // use ParagonIE\Paseto\Keys\AsymmetricSecretKey;
$hash = password_hash($password, PASSWORD_DEFAULT);
