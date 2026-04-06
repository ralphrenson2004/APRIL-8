<?php

namespace App\Mail;

use Illuminate\Bus\Queueable;
use Illuminate\Mail\Mailable;
use Illuminate\Mail\Mailables\Content;
use Illuminate\Mail\Mailables\Envelope;
use Illuminate\Queue\SerializesModels;

class ScanCompleteMail extends Mailable
{
    use Queueable, SerializesModels;

    public string $userName;
    public string $appName;
    public bool   $success;
    public string $riskLevel;
    public int    $vulnCount;

    public function __construct(string $userName, string $appName, bool $success, string $riskLevel = 'LOW', int $vulnCount = 0)
    {
        $this->userName  = $userName;
        $this->appName   = $appName;
        $this->success   = $success;
        $this->riskLevel = $riskLevel;
        $this->vulnCount = $vulnCount;
    }

    public function envelope(): Envelope
    {
        $subject = $this->success
            ? '✅ Your Scan is Complete — ' . $this->appName
            : '❌ Scan Failed — ' . $this->appName;

        return new Envelope(subject: $subject);
    }

    public function content(): Content
    {
        return new Content(
            view: 'emails.scan_complete',
            with: [
                'userName'  => $this->userName,
                'appName'   => $this->appName,
                'success'   => $this->success,
                'riskLevel' => $this->riskLevel,
                'vulnCount' => $this->vulnCount,
            ]
        );
    }
}