<?php
namespace App;
use phpseclib3\Crypt as C;
$pair = C\EC::createKey($name);
$dh = \C\DH::createParameters(2048);
$other = Abc\EC::createKey($name);
