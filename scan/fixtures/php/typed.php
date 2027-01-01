<?php
function signMessage(SM2 $key, string $message) {
    return $key->doSign($message);
}
