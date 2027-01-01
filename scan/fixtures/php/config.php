<?php
return [
    'sign_type' => 'SM2',
    'private_key' => env('PRIVATE_KEY'),
    'public_key' => env('PUBLIC_KEY'),
    'push' => [
        'vapid' => [
            'subject' => env('PUSH_CONTACT'),
            'enabled' => true,
            'public_key' => env('PUSH_KEY'),
        ],
    ],
    'other' => [
        'vapid' => [
            'enabled' => false,
        ],
        'public_key' => null,
        'hash' => 'sha256',
