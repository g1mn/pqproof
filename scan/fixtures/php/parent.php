<?php
use Lib\SM2;
use ParagonIE_Sodium_Compat as Sc;
class Cipher extends Base {
    const NAMESPACE = 'payments'; public function seal($data) { return parent::encrypt($data); }
}
$namespace = 'payments';
$config->namespace = 'payments';
$config::$namespace = 'payments';
$sig = Sc::crypto_sign_detached($message, $key);
