<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0"/>
  <title>Scan Complete</title>
</head>
<body style="margin:0;padding:0;background:#f0f4ff;font-family:'Segoe UI',Arial,sans-serif;">
  <table width="100%" cellpadding="0" cellspacing="0" style="background:#f0f4ff;padding:40px 16px;">
    <tr>
      <td align="center">
        <table width="100%" cellpadding="0" cellspacing="0" style="max-width:520px;">

          <!-- Header -->
          <tr>
            <td align="center" style="padding-bottom:24px;">
              <table cellpadding="0" cellspacing="0">
                <tr>
                  <td style="background:#0b2045;border-radius:16px;padding:14px 28px;">
                    <span style="font-size:22px;font-weight:800;color:#ffffff;letter-spacing:-0.5px;">
                      🔒 VulnScanner
                    </span>
                  </td>
                </tr>
              </table>
            </td>
          </tr>

          <!-- Card -->
          <tr>
            <td style="background:#ffffff;border-radius:20px;padding:36px 36px 28px;box-shadow:0 4px 24px rgba(15,40,120,0.10);border:1px solid #e2eaff;">

              <p style="margin:0 0 6px;font-size:15px;color:#5a6a90;font-weight:600;text-transform:uppercase;letter-spacing:0.8px;">
                {{ $success ? 'Scan Complete' : 'Scan Failed' }}
              </p>
              <h1 style="margin:0 0 20px;font-size:24px;font-weight:800;color:#0b2045;">
                Hi {{ $userName }},
              </h1>

              @if($success)
                <p style="margin:0 0 24px;font-size:15px;color:#4a5a80;line-height:1.6;">
                  Your scan for <strong>{{ $appName }}</strong> has completed. Here is your summary:
                </p>

                <!-- Risk Level Box -->
                <table width="100%" cellpadding="0" cellspacing="0" style="margin-bottom:20px;">
                  <tr>
                    <td align="center" style="background:#0b2045;border-radius:14px;padding:24px 20px;">
                      <p style="margin:0 0 8px;font-size:13px;color:#7ecfff;letter-spacing:1px;text-transform:uppercase;">Risk Level</p>
                      <span style="font-family:'Courier New',monospace;font-size:30px;font-weight:800;
                        color:{{ $riskLevel === 'CRITICAL' ? '#ff4d4d' : ($riskLevel === 'HIGH' ? '#ff944d' : ($riskLevel === 'MEDIUM' ? '#ffd94d' : '#4dff88')) }};
                        letter-spacing:2px;">
                        {{ $riskLevel }}
                      </span>
                    </td>
                  </tr>
                </table>

                <!-- Vuln Count -->
                <table width="100%" cellpadding="0" cellspacing="0" style="margin-bottom:24px;">
                  <tr>
                    <td style="background:#f0f4ff;border-radius:12px;padding:16px 20px;text-align:center;">
                      <p style="margin:0;font-size:15px;color:#0b2045;font-weight:700;">
                        🛡️ {{ $vulnCount }} {{ $vulnCount === 1 ? 'vulnerability' : 'vulnerabilities' }} detected
                      </p>
                    </td>
                  </tr>
                </table>

                <!-- Warning if critical/high -->
                @if(in_array($riskLevel, ['CRITICAL', 'HIGH']))
                <table width="100%" cellpadding="0" cellspacing="0" style="margin-bottom:24px;">
                  <tr>
                    <td style="background:#fff8ec;border:1.5px solid #ffc890;border-radius:12px;padding:14px 18px;">
                      <p style="margin:0;font-size:13px;font-weight:700;color:#9a4200;">
                        ⚠️&nbsp; Your app has serious vulnerabilities. Please review and fix them immediately.
                      </p>
                    </td>
                  </tr>
                </table>
                @endif

              @else
                <!-- Failed -->
                <table width="100%" cellpadding="0" cellspacing="0" style="margin-bottom:24px;">
                  <tr>
                    <td style="background:#fff0f0;border:1.5px solid #ffb0b0;border-radius:12px;padding:14px 18px;">
                      <p style="margin:0;font-size:13px;font-weight:700;color:#9a0000;">
                        ❌&nbsp; Your scan for <strong>{{ $appName }}</strong> failed to process. Please try uploading again.
                      </p>
                    </td>
                  </tr>
                </table>
              @endif

              <p style="margin:0;font-size:13px;color:#8899bb;line-height:1.6;">
                Log in to your VulnScanner account to view the full detailed report.
              </p>

            </td>
          </tr>

          <!-- Footer -->
          <tr>
            <td align="center" style="padding-top:24px;">
              <p style="margin:0;font-size:12px;color:#9aaac8;">
                VulnScanner &middot; Mobile Application Security
              </p>
            </td>
          </tr>

        </table>
      </td>
    </tr>
  </table>
</body>
</html>