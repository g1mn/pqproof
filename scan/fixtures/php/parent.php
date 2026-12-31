<?php
use Lib\SM2;
$c = parent::encrypt($data);
use ParagonIE_Sodium_Compat as Sc;
$namespace = 'payments';
$sig = Sc::crypto_sign_detached($message, $key);
