<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0"/>
  <title>Temporary Password</title>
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
                      🔐 VulnScanner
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
                Password Reset
              </p>
              <h1 style="margin:0 0 20px;font-size:24px;font-weight:800;color:#0b2045;">
                Hi {{ $userName }},
              </h1>
              <p style="margin:0 0 28px;font-size:15px;color:#4a5a80;line-height:1.6;">
                You requested a password reset. Here is your temporary password:
              </p>

              <!-- Password Box — letter-spacing reduced to 2px so users don't type spaces -->
              <table width="100%" cellpadding="0" cellspacing="0" style="margin-bottom:28px;">
                <tr>
                  <td align="center" style="background:#0b2045;border-radius:14px;padding:24px 20px;">
                    <span style="font-family:'Courier New',monospace;font-size:28px;font-weight:800;color:#4d8eff;letter-spacing:2px;">
                      {{ $tempPassword }}
                    </span>
                  </td>
                </tr>
              </table>

              <!-- Warning -->
              <table width="100%" cellpadding="0" cellspacing="0" style="margin-bottom:28px;">
                <tr>
                  <td style="background:#fff8ec;border:1.5px solid #ffc890;border-radius:12px;padding:14px 18px;">
                    <p style="margin:0;font-size:13px;font-weight:700;color:#9a4200;">
                      ⚠️&nbsp; Please log in and change your password immediately.
                    </p>
                  </td>
                </tr>
              </table>

              <p style="margin:0;font-size:13px;color:#8899bb;line-height:1.6;">
                If you did not request this, please ignore this email. Your password will not change until you log in with this temporary password.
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