<?php

namespace App\Mail;

use Illuminate\Bus\Queueable;
use Illuminate\Mail\Mailable;
use Illuminate\Queue\SerializesModels;

class TempPasswordMail extends Mailable
{
    use Queueable, SerializesModels;

    public string $userName;
    public string $tempPassword;

    public function __construct(string $userName, string $tempPassword)
    {
        $this->userName     = $userName;
        $this->tempPassword = $tempPassword;
    }

    public function build(): self
    {
        return $this
            ->subject('Your Temporary Password — VulnScanner')
            ->view('emails.temp_password');
    }
}