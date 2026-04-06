<?php

return [

    /*
    |--------------------------------------------------------------------------
    | Third Party Services
    |--------------------------------------------------------------------------
    |
    | This file is for storing the credentials for third party services such
    | as Mailgun, Postmark, AWS and more. This file provides the de facto
    | location for this type of information, allowing packages to have
    | a conventional file to locate the various service credentials.
    |
    */

    'postmark' => [
        'key' => env('POSTMARK_API_KEY'),
    ],

    'resend' => [
        'key' => env('RESEND_API_KEY'),
    ],

    'ses' => [
        'key'    => env('AWS_ACCESS_KEY_ID'),
        'secret' => env('AWS_SECRET_ACCESS_KEY'),
        'region' => env('AWS_DEFAULT_REGION', 'us-east-1'),
    ],

    'slack' => [
        'notifications' => [
            'bot_user_oauth_token' => env('SLACK_BOT_USER_OAUTH_TOKEN'),
            'channel'              => env('SLACK_BOT_USER_DEFAULT_CHANNEL'),
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | GitHub API Token
    |--------------------------------------------------------------------------
    |
    | Used by the vulnerability scanner to discover and download APK/IPA files
    | from GitHub repositories, including Git LFS-tracked files.
    |
    | Without a token: 60 API requests/hour (public repos only).
    | With a token:    5,000 API requests/hour + private repo support.
    |
    | Generate at: https://github.com/settings/tokens
    | Required scopes: none (public repos) or "repo" (private repos)
    |
    | Add to your .env file:
    | GITHUB_TOKEN=your_personal_access_token_here
    |
    */

    'github' => [
        'token' => env('GITHUB_TOKEN', null),
    ],

    /*
    |--------------------------------------------------------------------------
    | Anthropic API Key
    |--------------------------------------------------------------------------
    |
    | Used by the AI-powered "How to Fix" feature to generate vulnerability
    | fix suggestions using the Claude API.
    |
    | Generate at: https://console.anthropic.com/
    |
    | Add to your .env file:
    | ANTHROPIC_API_KEY=sk-ant-your_key_here
    |
    */

    'anthropic' => [
        'api_key' => env('ANTHROPIC_API_KEY'),
    ],

];