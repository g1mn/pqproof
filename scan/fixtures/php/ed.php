<?php
use phpseclib3\Crypt\EC;
$sigKey = EC::createKey('Ed25519');
$kx = EC::createKey('Curve25519');
