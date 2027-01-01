<?php
$auth = [
  'VAPID' => [ // Web Push
    'subject' => 'mailto:me@website.com',
    'publicKey' => $public,
    'privateKey' => $private,
  ],
];
$auth = ['VAPID' => ['subject' => 'mailto:me@website.com', 'publicKey' => $public]];
$auth = ['VAPID' => ['privateKey' => $private]];
$auth = ['VAPID' => ['pem' => $pem]];
$auth = ['VAPID' => ['pemFile' => $path]];
$auth = ['VAPID' => false];
use Minishlink\WebPush\WebPush;
$auth = ['VAPID' => ['enabled' => false]];
$auth = ['VAPID' => ['subject' => 'mailto:me@website.com', 'pemFile' => $path]];
