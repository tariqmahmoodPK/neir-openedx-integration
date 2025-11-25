<?php defined('BASEPATH') OR exit('No direct script access allowed');

$config['oauth2'] = [
    'private_key'         => APPPATH . 'keys/private.key',
    'public_key'          => APPPATH . 'keys/public.key',
    'encryption_key'      => 'base64:PFoQtfoR/6A/pBhJZSR+aWN275fGTUyWjBMjOGWb9S0=',   // same as before
    'access_token_ttl'    => 'PT1H',
    'refresh_token_ttl'   => 'P1M',

    'table_users'         => 'manage_fdieusers',        // or your users table
    'table_clients'       => 'oauth_clients',
    'table_access_tokens' => 'oauth_access_tokens',
    'table_refresh_tokens'=> 'oauth_refresh_tokens',
    'table_scopes'        => 'oauth_scopes',            // optional

    'default_scope'       => 'basic',                   // optional
    'allowed_scopes'      => ['basic'],                 // optional
];

