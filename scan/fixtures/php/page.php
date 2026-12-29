<script>
  var pk = "<?php echo sodium_bin2hex(sodium_crypto_box_publickey($kp)); ?>";
</script><input
   value="<?= bin2hex(sodium_crypto_sign_detached($msg, $sk)) ?>">
<?php openssl_sign($d, $s, $k, ['x' => OPENSSL_ALGO_SHA256][0]);
