<?php
$algorithmOid = '1.3.101.112';
$signatureAlgorithmOid = '1.3.101.112';
$curveOid = '1.3.101.110';
$supportedCoseAlgorithms = [-7];
$ok = in_array($this->coseAlg, [-7, -257], true);
$algo = 'SM2'; $increaseFactor = 2; $plain = $cipher->decrypt($data);
use function sodium_crypto_sign_detached as sign, sodium_crypto_sign_secretkey as sk;
