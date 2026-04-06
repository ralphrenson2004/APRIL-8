<?php

namespace App\Mail;

use Illuminate\Bus\Queueable;
use Illuminate\Mail\Mailable;
use Illuminate\Queue\SerializesModels;

class VerifyEmailMail extends Mailable
{
    use Queueable, SerializesModels;

    public string $userName;
    public string $verificationUrl;

    public function __construct(string $userName, string $verificationUrl)
    {
        $this->userName        = $userName;
        $this->verificationUrl = $verificationUrl;
    }

    public function build(): self
    {
        return $this
            ->subject('VulnScanner — Verify Your Email Address')
            ->html("
                <div style='font-family: Arial, sans-serif; max-width: 480px; margin: 0 auto; padding: 32px; background: #f9f9f9; border-radius: 8px;'>
                    <h2 style='color: #050810;'>🔐 VulnScanner</h2>
                    <p>Hi <strong>{$this->userName}</strong>,</p>
                    <p>Thanks for registering! Please verify your email address by clicking the button below:</p>
                    <div style='text-align: center; margin: 32px 0;'>
                        <a href='{$this->verificationUrl}'
                           style='background: #00d4ff; color: #050810; padding: 14px 32px; border-radius: 8px;
                                  text-decoration: none; font-weight: bold; font-size: 16px;'>
                            ✅ Verify Email Address
                        </a>
                    </div>
                    <p style='color: #666; font-size: 13px;'>This link will expire in <strong>60 minutes</strong>.</p>
                    <p style='color: #666; font-size: 13px;'>If you did not create an account, please ignore this email.</p>
                    <hr style='border: none; border-top: 1px solid #ddd; margin: 24px 0;'>
                    <p style='color: #999; font-size: 11px;'>VulnScanner · Mobile Application Security</p>
                </div>
            ");
    }
}