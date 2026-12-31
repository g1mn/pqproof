<?php
use App\Crypto\SM2;
$alg = 'sm2';
$engine = new SM2();
$signature = $engine->doSign($data, $privateKey);
$desc = "class SM2 {";
use Vendor\Sm2Sm3\Sm3;
use Vendor\Sm2Sm3\Sm4;
