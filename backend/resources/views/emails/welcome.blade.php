<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0"/>
  <title>Welcome to VulnScanner</title>
  <style>
    * { margin: 0; padding: 0; box-sizing: border-box; }

    body {
      background-color: #dce3ef;
      font-family: 'Segoe UI', Arial, sans-serif;
      padding: 32px 16px;
      min-height: 100vh;
    }

    .email-wrapper {
      max-width: 480px;
      margin: 0 auto;
    }

    /* ---- Header / Logo ---- */
    .header {
      background-color: #1b2a4a;
      border-radius: 14px;
      padding: 16px 24px;
      display: flex;
      align-items: center;
      justify-content: center;
      gap: 10px;
      margin-bottom: 14px;
    }

    .header-icon {
      font-size: 24px;
      line-height: 1;
    }

    .header-title {
      color: #ffffff;
      font-size: 22px;
      font-weight: 700;
      letter-spacing: 0.4px;
    }

    /* ---- Card ---- */
    .card {
      background: #ffffff;
      border-radius: 14px;
      padding: 28px 24px 32px;
    }

    .label {
      font-size: 11px;
      font-weight: 700;
      letter-spacing: 2.5px;
      color: #7a8bb0;
      text-transform: uppercase;
      margin-bottom: 6px;
    }

    .greeting {
      font-size: 22px;
      font-weight: 800;
      color: #1b2a4a;
      margin-bottom: 14px;
    }

    .body-text {
      font-size: 14.5px;
      color: #5a6478;
      line-height: 1.7;
      margin-bottom: 22px;
    }

    /* ---- Feature highlight box (replaces password box) ---- */
    .feature-box {
      background-color: #1b2a4a;
      border-radius: 10px;
      padding: 20px 22px;
      margin-bottom: 16px;
    }

    .feature-box ul {
      list-style: none;
      padding: 0;
      margin: 0;
    }

    .feature-box ul li {
      color: #7ecfff;
      font-family: 'Courier New', Courier, monospace;
      font-size: 14px;
      letter-spacing: 1.5px;
      padding: 5px 0;
      border-bottom: 1px solid rgba(126, 207, 255, 0.1);
    }

    .feature-box ul li:last-child {
      border-bottom: none;
    }

    .feature-box ul li::before {
      content: '✔  ';
      color: #4fc3f7;
    }

    /* ---- Info box (yellow warning style) ---- */
    .info-box {
      background-color: #fff8e1;
      border: 1.5px solid #f9c84a;
      border-radius: 10px;
      padding: 14px 16px;
      margin-bottom: 20px;
      display: flex;
      align-items: flex-start;
      gap: 10px;
    }

    .info-box .icon {
      font-size: 18px;
      line-height: 1.4;
      flex-shrink: 0;
    }

    .info-box p {
      font-size: 13.5px;
      font-weight: 700;
      color: #b07c00;
      line-height: 1.5;
    }

    /* ---- CTA Button ---- */
    .cta-wrapper {
      text-align: center;
      margin-bottom: 20px;
    }

    .cta-btn {
      display: inline-block;
      background-color: #1b2a4a;
      color: #ffffff;
      text-decoration: none;
      font-size: 14px;
      font-weight: 700;
      letter-spacing: 1px;
      padding: 14px 36px;
      border-radius: 10px;
    }

    /* ---- Footer text ---- */
    .footer-note {
      font-size: 13px;
      color: #8a95a8;
      line-height: 1.6;
      margin-bottom: 0;
    }

    /* ---- Footer ---- */
    .footer {
      text-align: center;
      margin-top: 18px;
      font-size: 13px;
      color: #8a95a8;
      letter-spacing: 0.3px;
    }
  </style>
</head>
<body>
  <div class="email-wrapper">

    <!-- Header -->
    <div class="header">
      <span class="header-icon">🔒</span>
      <span class="header-title">VulnScanner</span>
    </div>

    <!-- Card -->
    <div class="card">

      <p class="label">WELCOME</p>
      <p class="greeting">Hi {{ $name }},</p>

      <p class="body-text">
        Your account has been successfully created. Welcome to
        <strong>VulnScanner</strong> — your trusted Mobile Application
        Vulnerability Scanner. You can now start scanning and securing your apps.
      </p>

      <!-- Feature Highlights -->
      <div class="feature-box">
        <ul>
          <li>MOBILE APP VULNERABILITY SCANNING</li>
          <li>REAL-TIME THREAT DETECTION</li>
          <li>DETAILED SECURITY REPORTS</li>
          <li>SCAN HISTORY &amp; TRACKING</li>
        </ul>
      </div>

      <!-- Info Notice -->
      <div class="info-box">
        <span class="icon">⚠️</span>
        <p>Please log in and complete your profile to get started.</p>
      </div>

      <!-- CTA Button -->
      <div class="cta-wrapper">
        <a href="{{ config('app.url') }}" class="cta-btn">GET STARTED</a>
      </div>

      <p class="footer-note">
        If you did not create this account, please ignore this email or contact
        our support team immediately. Your account will remain inactive until
        you log in for the first time.
      </p>

    </div>

    <!-- Footer -->
    <div class="footer">
      VulnScanner &middot; Mobile Application Security
    </div>

  </div>
</body>
</html>