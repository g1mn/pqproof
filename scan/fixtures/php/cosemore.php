<?php
if ($coseAlg !== -7) { return; }
$type = $coseAlg === -257 ? 'A' : 'B';
$allowedCoseAlgorithms = array(-49, -19);
$params = [['type' => 'public-key', 'alg' => -7]];
$params = [['type' => 'public-key', 'alg' => -49]];
$allowedCoseAlgorithms = array(-48, 5);
$other = ['type' => 'offset', 'alg' => -7];
$type = $coseAlg === -49 ? 'A' : 'B';
