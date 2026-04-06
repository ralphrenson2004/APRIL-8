<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;

class FixSuggestionController extends Controller
{
    public function generate(Request $request)
{
    try {
        $request->validate([
            'title'        => 'required|string|max:255',
            'severity'     => 'required|string',
            'description'  => 'nullable|string',
            'owasp'        => 'nullable|string',
            'cwe_id'       => 'nullable|string',
            'file_path'    => 'nullable|string',
            'line_number'  => 'nullable',
            'code_snippet' => 'nullable|string',
        ]);

        $title    = $request->input('title', '');
        $severity = strtoupper($request->input('severity', 'LOW'));
        $cwe      = $request->input('cwe_id', '');
        $owasp    = $request->input('owasp', '');
        $desc     = $request->input('description', '');

        $fix = $this->getFixRecommendation($title, $severity, $cwe, $owasp, $desc);

        return response()->json(['fix' => $fix]);

    } catch (\Illuminate\Validation\ValidationException $e) {
        return response()->json(['error' => 'Validation failed: ' . collect($e->errors())->flatten()->first()], 422);
    } catch (\Throwable $e) {
        return response()->json(['error' => $e->getMessage()], 500);
    }
}

    private function getFixRecommendation(string $title, string $severity, string $cwe, string $owasp, string $desc): string
    {
        $h = strtolower($title . ' ' . $cwe . ' ' . $owasp . ' ' . $desc);

        // M1 - Credentials
        if ($this->has($h, ['hardcoded password', 'cwe-259', 'password in swift', 'password embedded in url']))
            return $this->fix_hardcodedPassword();
        if ($this->has($h, ['embedded rsa', 'embedded ec private', 'ssh dsa private', 'ssh ec private', 'pgp private key', 'cwe-321']))
            return $this->fix_embeddedPrivateKey();
        if ($this->has($h, ['hardcoded encryption key', 'secretkeyspec']))
            return $this->fix_hardcodedEncryptionKey();
        if ($this->has($h, ['bearer token', 'basic auth credentials', 'hardcoded secret key']))
            return $this->fix_hardcodedToken();
        if ($this->has($h, ['hardcoded admin flag', 'isadmin', 'cwe-285']))
            return $this->fix_hardcodedAdminFlag();

        // M2 - API Keys
        if ($this->has($h, ['aws access key', 'akia']))
            return $this->fix_awsKey();
        if ($this->has($h, ['google api key', 'aiza']))
            return $this->fix_googleApiKey();
        if ($this->has($h, ['stripe live secret', 'sk_live', 'stripe restricted', 'rk_live']))
            return $this->fix_stripeKey();
        if ($this->has($h, ['github personal access token', 'ghp_']))
            return $this->fix_githubToken();
        if ($this->has($h, ['amazon aws s3', 's3 bucket', 'amazonaws']))
            return $this->fix_s3Bucket();
        if ($this->has($h, ['artifactory api token']))
            return $this->fix_artifactoryToken();
        if ($this->has($h, ['cloudinary']))
            return $this->fix_cloudinaryKey();
        if ($this->has($h, ['discord bot token']))
            return $this->fix_discordToken();
        if ($this->has($h, ['facebook access token', 'facebook secret key']))
            return $this->fix_facebookToken();
        if ($this->has($h, ['google oauth access token', 'ya29']))
            return $this->fix_googleOauthToken();
        if ($this->has($h, ['google cloud service account', 'service_account']))
            return $this->fix_gcpServiceAccount();
        if ($this->has($h, ['heroku api key']))
            return $this->fix_herokuKey();
        if ($this->has($h, ['mailchimp api key']))
            return $this->fix_mailchimpKey();
        if ($this->has($h, ['mailgun api key']))
            return $this->fix_mailgunKey();
        if ($this->has($h, ['paypal braintree', 'braintree access token']))
            return $this->fix_braintreeToken();
        if ($this->has($h, ['slack token']))
            return $this->fix_slackToken();
        if ($this->has($h, ['square access token', 'square oauth']))
            return $this->fix_squareToken();
        if ($this->has($h, ['twilio api key']))
            return $this->fix_twilioKey();
        if ($this->has($h, ['twitter', 'oauth token']))
            return $this->fix_twitterToken();
        if ($this->has($h, ['json web token', 'jwt detected']))
            return $this->fix_jwt();
        if ($this->has($h, ['hardcoded api key']))
            return $this->fix_hardcodedApiKey();

        // M3 - Auth
        if ($this->has($h, ['password stored in sharedpreferences', 'cwe-522']))
            return $this->fix_passwordInSharedPrefs();
        if ($this->has($h, ['ssl pinning disabled', 'trust all ssl', 'trustallcerts', 'allow_all_hostname', 'hostname verification disabled', 'insecure urlsession ssl']))
            return $this->fix_sslDisabled();
        if ($this->has($h, ['weak tls', 'sslv3', 'tlsv1', 'cwe-326']))
            return $this->fix_weakTls();

        // M4 - Input Validation
        if ($this->has($h, ['command injection', 'runtime.exec', 'cwe-78']))
            return $this->fix_commandInjection();
        if ($this->has($h, ['sql injection', 'rawquery', 'cwe-89']))
            return $this->fix_sqlInjection();
        if ($this->has($h, ['addjavascriptinterface', 'cwe-749']))
            return $this->fix_webviewJavascriptInterface();
        if ($this->has($h, ['webview javascript enabled', 'webview url injection', 'loadurl', 'setjavascriptenabled', 'cwe-79']))
            return $this->fix_webviewJavascript();

        // M5 - Communication
        if ($this->has($h, ['cleartext http', 'http url hardcoded', 'cleartext traffic', 'app transport security', 'nsallowsarbitraryloads', 'socket connection without ssl', 'unprotected socket', 'cwe-319']))
            return $this->fix_cleartextTraffic();

        // M6 - Privacy
        if ($this->has($h, ['device id collection', 'getdeviceid', 'android_id']))
            return $this->fix_deviceId();
        if ($this->has($h, ['location data collection', 'getlastknownlocation']))
            return $this->fix_locationData();
        if ($this->has($h, ['email address hardcoded']))
            return $this->fix_hardcodedEmail();
        if ($this->has($h, ['nslog', 'print() logging', 'sensitive data in logs', 'insecure log', 'cwe-532']))
            return $this->fix_sensitiveLogging();

        // M7 - Binary Protections
        if ($this->has($h, ['application is debuggable', 'debuggable', 'cwe-215']))
            return $this->fix_debuggable();
        if ($this->has($h, ['app backup allowed', 'allowbackup', 'cwe-530']))
            return $this->fix_allowBackup();
        if ($this->has($h, ['code obfuscation disabled', 'minifyenabled', 'proguard', 'cwe-693']))
            return $this->fix_obfuscationDisabled();

        // M8 - Misconfiguration
        if ($this->has($h, ['firebase realtime database', 'firebaseio', 'firebase api key']))
            return $this->fix_firebaseDatabase();
        if ($this->has($h, ['insecure file permissions', 'world-readable', 'mode_world', 'cwe-732']))
            return $this->fix_filePermissions();

        // M9 - Storage
        if ($this->has($h, ['sensitive data in sharedpreferences', 'nsuserdefaults']))
            return $this->fix_sensitiveSharedPrefs();
        if ($this->has($h, ['sensitive data written to plist', 'plist']))
            return $this->fix_plistStorage();
        if ($this->has($h, ['ios clipboard', 'uipasteboard']))
            return $this->fix_clipboard();
        if ($this->has($h, ['keychain item with weak accessibility', 'ksecattraccessible']))
            return $this->fix_keychainAccessibility();

        // M10 - Cryptography
        if ($this->has($h, ['weak hash algorithm: md5', 'md5']))
            return $this->fix_weakHashMd5();
        if ($this->has($h, ['weak hash algorithm: sha', 'sha-1', 'sha1']))
            return $this->fix_weakHashSha1();
        if ($this->has($h, ['weak cipher: des', 'des encryption']))
            return $this->fix_weakCipherDes();
        if ($this->has($h, ['ecb mode', 'insecure cipher mode']))
            return $this->fix_ecbMode();
        if ($this->has($h, ['seeded securerandom', 'setseed', 'cwe-330']))
            return $this->fix_seededRandom();

        return $this->fix_generic($title, $severity, $cwe, $owasp);
    }

    private function has(string $haystack, array $needles): bool
    {
        foreach ($needles as $n) {
            if (str_contains($haystack, strtolower($n))) return true;
        }
        return false;
    }

    // =========================================================================
    // FIX TEMPLATES
    // =========================================================================

    private function fix_hardcodedPassword(): string { return <<<'MD'
## Why This Is Dangerous
Hardcoded passwords in source code are visible to anyone who decompiles the APK or reads the repository. Attackers can extract credentials to gain unauthorized access to databases, APIs, or backend services — potentially causing a full system compromise.

## How to Fix
1. **Remove the hardcoded password** from source code immediately.
2. **Use Android Keystore** for on-device credential storage.
3. **For server credentials**, load them at runtime from a secure backend endpoint.
4. **Use BuildConfig fields** populated from CI/CD secrets for any build-time values.
5. **Rotate all exposed credentials** — treat them as compromised from the moment they appear in code.
6. **Add a pre-commit hook** (git-secrets or truffleHog) to prevent future leaks.

## Fixed Code Example
```java
// ❌ BEFORE — never do this
private static final String DB_PASSWORD = "mySecret123!";

// ✅ AFTER — load from secure backend at runtime
void initConnection() {
    credentialService.fetchCredentials(callback);
}

// ✅ For build-time values — inject from CI/CD environment variable
// build.gradle:
// buildConfigField "String", "API_PASS", '"' + System.getenv("API_PASS") + '"'
String pass = BuildConfig.API_PASS;
```

## Additional Notes
- Use `EncryptedSharedPreferences` if you must cache a token on-device.
- Never commit `.env` files to version control — add them to `.gitignore`.
- Consider HashiCorp Vault or AWS Secrets Manager for production secret management.
MD; }

    private function fix_embeddedPrivateKey(): string { return <<<'MD'
## Why This Is Dangerous
Embedding a private key (RSA, EC, DSA, PGP, or SSH) in an APK completely compromises all cryptographic operations protected by that key. Anyone who decompiles the app can extract it and decrypt communications, forge signatures, or gain unauthorized server access.

## How to Fix
1. **Remove the private key from the codebase immediately** — treat it as compromised.
2. **Revoke and regenerate** the key pair on your server/CA.
3. **Use Android Keystore** to generate keys on-device — keys never leave secure hardware.
4. **For server authentication**, use keys stored in your server's HSM or secrets manager.
5. **Never store PEM files** in `assets/`, `res/raw/`, or anywhere inside the APK.

## Fixed Code Example
```java
// ✅ Generate a key pair using Android Keystore (private key never leaves hardware)
KeyPairGenerator kpg = KeyPairGenerator.getInstance(
    KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore");
kpg.initialize(new KeyGenParameterSpec.Builder(
    "my_key_alias",
    KeyProperties.PURPOSE_SIGN | KeyProperties.PURPOSE_VERIFY)
    .setDigests(KeyProperties.DIGEST_SHA256)
    .build());
KeyPair keyPair = kpg.generateKeyPair();
// The private key CANNOT be exported from the Keystore
```

## Additional Notes
- Audit your git history: `git log --all -S "BEGIN PRIVATE KEY"` and use BFG Repo Cleaner to purge the key from all commits.
- Rotate any server-side certificates that were paired with the exposed private key.
MD; }

    private function fix_hardcodedEncryptionKey(): string { return <<<'MD'
## Why This Is Dangerous
A hardcoded encryption key means anyone who decompiles your app can recover the key and decrypt all data it protects. This completely defeats the purpose of encryption.

## How to Fix
1. **Remove the hardcoded key** from source code.
2. **Use Android Keystore** to generate AES keys that never leave secure hardware.
3. **For iOS**, use CryptoKit with keys stored in the Secure Enclave or Keychain.
4. **Never pass raw string literals** to `SecretKeySpec` or `SymmetricKey`.

## Fixed Code Example
```java
// ❌ BEFORE — key visible to anyone
SecretKeySpec key = new SecretKeySpec("hardcoded16chars".getBytes(), "AES");

// ✅ AFTER — key generated and stored in Android Keystore
KeyGenerator keyGen = KeyGenerator.getInstance(
    KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
keyGen.init(new KeyGenParameterSpec.Builder(
    "enc_key_alias",
    KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
    .setKeySize(256)
    .build());
SecretKey key = keyGen.generateKey();

Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
cipher.init(Cipher.ENCRYPT_MODE, key);
byte[] iv         = cipher.getIV();
byte[] ciphertext = cipher.doFinal(plaintext.getBytes());
```

## Additional Notes
- Google's **Tink** library provides a safe, high-level encryption API.
- If deriving a key from a password, use PBKDF2 with a random salt (100 000+ iterations).
MD; }

    private function fix_hardcodedToken(): string { return <<<'MD'
## Why This Is Dangerous
Hardcoded Bearer or Basic Auth tokens are visible to anyone who decompiles the APK. Attackers can reuse them to impersonate authenticated users or services, often indefinitely since static tokens don't expire automatically.

## How to Fix
1. **Remove the hardcoded token** from source code immediately.
2. **Obtain tokens dynamically** through proper OAuth 2.0 / PKCE flows at runtime.
3. **Store obtained tokens** securely using `EncryptedSharedPreferences` or Android Keystore.
4. **Implement token expiry and refresh** so tokens have a short lifetime.
5. **Revoke the exposed token** immediately.

## Fixed Code Example
```java
// ❌ BEFORE
request.addHeader("Authorization", "Bearer eyJhbGc...hardcoded...");

// ✅ AFTER — retrieve from secure storage
String token = securePrefs.getString("auth_token", null);
if (token != null) {
    request.addHeader("Authorization", "Bearer " + token);
} else {
    authService.refreshToken(callback);
}
```

## Additional Notes
- Use the **AppAuth** library for OAuth 2.0 PKCE flows on Android.
- Never log Authorization headers — they contain credentials.
MD; }

    private function fix_hardcodedAdminFlag(): string { return <<<'MD'
## Why This Is Dangerous
A hardcoded `isAdmin = true` flag means any attacker who decompiles the app can patch this value or replicate the condition to gain administrative privileges. Client-side authorization is trivially bypassable.

## How to Fix
1. **Remove all client-side hardcoded role flags.**
2. **Enforce authorization server-side** — every privileged API endpoint must verify roles from the authenticated session.
3. **Never trust client-supplied role claims** — validate them against your database on every request.
4. **Use JWT claims** with server-side validation for role-based access control.

## Fixed Code Example
```java
// ❌ BEFORE
boolean isAdmin = true; // hardcoded!
if (isAdmin) showAdminPanel();

// ✅ AFTER — role from server-verified JWT claim
String role = jwtService.getClaim("role");
if ("admin".equals(role)) {
    showAdminPanel();
}
```

## Additional Notes
- Implement the principle of least privilege — default to no access, grant explicitly.
- All admin actions should be logged server-side for audit purposes.
MD; }

    private function fix_hardcodedApiKey(): string { return <<<'MD'
## Why This Is Dangerous
Hardcoded API keys in an APK can be extracted by anyone using tools like `apktool` or `jadx`. Attackers can abuse the key to consume your API quota, access sensitive data, or incur charges on your account.

## How to Fix
1. **Remove the API key from source code** and rotate it immediately.
2. **Move API calls to your backend** — the mobile app calls your server, which calls the third-party API with the key stored server-side.
3. **If the key must be in the app** (e.g., Maps SDK), restrict it by app signature and package name in the provider's console.
4. **Use BuildConfig** for build-time injection from CI/CD secrets, not hardcoded strings.

## Fixed Code Example
```java
// ❌ BEFORE
String apiKey = "AbCdEf1234567890abcdef1234567890";

// ✅ AFTER — backend proxy pattern
// App calls YOUR server:
apiService.getData(params, callback);
// Your server (with the key as an env var) calls the third-party API
```

## Additional Notes
- Set up API key usage alerts in your provider's dashboard to detect abuse early.
- Use separate keys for development and production with tighter restrictions on production.
MD; }

    private function fix_awsKey(): string { return <<<'MD'
## Why This Is Dangerous
An exposed AWS Access Key ID and Secret gives attackers full access to your AWS account — S3 buckets, EC2 instances, RDS databases, Lambda functions, and more. This can lead to data theft, resource abuse, and significant financial charges.

## How to Fix
1. **Immediately revoke the exposed key** in the AWS IAM console.
2. **Audit CloudTrail logs** for unauthorized usage since the key was exposed.
3. **Use AWS Cognito** for mobile app authentication instead of IAM keys.
4. **Use IAM Roles** with temporary STS credentials via Cognito Identity Pools.

## Fixed Code Example
```java
// ❌ BEFORE
AWSCredentials creds = new BasicAWSCredentials("AKIAIOSFODNN7EXAMPLE", "secretkey");

// ✅ AFTER — use Cognito Identity Pools for temporary credentials
CognitoCredentialsProvider provider = new CognitoCredentialsProvider(
    "us-east-1:IDENTITY_POOL_ID", Regions.US_EAST_1);
AmazonS3 s3 = AmazonS3ClientBuilder.standard()
    .withCredentials(provider)
    .build();
```

## Additional Notes
- Enable AWS CloudTrail and billing alerts to detect unauthorized usage immediately.
- Apply least-privilege IAM policies to all Cognito roles.
MD; }

    private function fix_googleApiKey(): string { return <<<'MD'
## Why This Is Dangerous
An unrestricted Google API Key allows anyone to make API calls billed to your account. Attackers can exhaust your quota, access enabled APIs (Maps, Places, Firebase, etc.), and cause financial damage.

## How to Fix
1. **Restrict the key by Android app** (package name + SHA-1 fingerprint) in Google Cloud Console.
2. **Restrict which APIs** the key can access — enable only what your app needs.
3. **For server-side APIs**, use a separate key on your backend only.

## Fixed Code Example
```
Google Cloud Console → APIs & Services → Credentials → Edit Key:
- Application restrictions: Android apps
- Add your package name + SHA-1 certificate fingerprint
- API restrictions: restrict to only the APIs your app uses
```

## Additional Notes
- Run `gradlew signingReport` to get your app's SHA-1 fingerprint.
- Set up Google Cloud billing alerts to detect unexpected API usage.
MD; }

    private function fix_stripeKey(): string { return <<<'MD'
## Why This Is Dangerous
A Stripe live secret key grants full access to your Stripe account — creating charges, issuing refunds, accessing customer payment data, and modifying subscriptions. This is a critical financial and PCI DSS compliance risk.

## How to Fix
1. **Revoke the exposed key immediately** in the Stripe Dashboard.
2. **Secret keys belong on your server only** — the mobile app must never see them.
3. **Use the Stripe Android SDK** with a publishable key for client-side tokenization.
4. **Create Payment Intents server-side** and return only the `client_secret` to the app.

## Fixed Code Example
```java
// ❌ BEFORE
Stripe.apiKey = "sk_live_..."; // NEVER

// ✅ AFTER — publishable key only in app
PaymentConfiguration.init(context, "pk_live_...");
// App calls YOUR backend to create a PaymentIntent
// Backend returns { clientSecret: "pi_xxx_secret_xxx" }
stripe.confirmPayment(activity,
    ConfirmPaymentIntentParams.createWithPaymentMethodId(pmId, clientSecret));
```

## Additional Notes
- Implement Stripe Radar for fraud detection.
- Verify webhook signatures on all Stripe webhook endpoints.
MD; }

    private function fix_githubToken(): string { return <<<'MD'
## Why This Is Dangerous
A GitHub Personal Access Token grants access to private repositories, code, secrets, and actions. Attackers can steal intellectual property or inject malicious code.

## How to Fix
1. **Revoke the token immediately** at github.com/settings/tokens.
2. **Audit repository access logs** for unauthorized activity.
3. **There is no valid reason** to embed a GitHub PAT in a mobile app.
4. **Enable secret scanning** on your GitHub organization.

## Fixed Code Example
```java
// ❌ There is NO valid use case for a GitHub PAT in a mobile app.
// If the app needs GitHub integration, use GitHub OAuth App flow:
// → OAuth redirect → exchange code on YOUR backend → store user token securely
```

## Additional Notes
- Enable GitHub push protection to block future secret commits automatically.
- Use BFG Repo Cleaner to remove the token from git history.
MD; }

    private function fix_s3Bucket(): string { return <<<'MD'
## Why This Is Dangerous
A hardcoded S3 bucket URL reveals your storage infrastructure. If the bucket has misconfigured ACLs or public access, attackers can read, modify, or delete all stored data.

## How to Fix
1. **Audit the bucket's ACL and Block Public Access settings** immediately.
2. **Generate pre-signed URLs server-side** with short expiry times.
3. **Remove the bucket URL from the app** — load it from your backend API.

## Fixed Code Example
```java
// ❌ BEFORE
String fileUrl = "https://my-bucket.s3.amazonaws.com/data/file.pdf";

// ✅ AFTER — backend generates a pre-signed URL (valid for 15 minutes)
apiService.getPresignedUrl("data/file.pdf", new Callback<UrlResponse>() {
    void onResponse(...) {
        downloadFile(response.body().getUrl());
    }
});
```

## Additional Notes
- Enable S3 server-side encryption (SSE-KMS) and access logging on all buckets.
- Use bucket policies to deny public access by default.
MD; }

    private function fix_artifactoryToken(): string { return <<<'MD'
## Why This Is Dangerous
A JFrog Artifactory API token grants access to private build artifacts and libraries. Attackers can steal proprietary code or inject malicious dependencies into your build.

## How to Fix
1. **Revoke the token immediately** in JFrog Artifactory admin.
2. **Use CI/CD environment variables** (GitHub Actions secrets, GitLab CI variables) for tokens.
3. **Build-time credentials must never appear in the compiled APK.**

## Fixed Code Example
```groovy
// ❌ BEFORE
credentials { username = "user"; password = "AKC1234abcdef..." }

// ✅ AFTER — inject from CI/CD environment
credentials {
    username = System.getenv("ARTIFACTORY_USER") ?: ""
    password = System.getenv("ARTIFACTORY_TOKEN") ?: ""
}
```

## Additional Notes
- Build-time credentials are for the pipeline only — they should never reach the compiled APK.
MD; }

    private function fix_cloudinaryKey(): string { return <<<'MD'
## Why This Is Dangerous
Cloudinary API credentials allow full control over your media library — reading, replacing, or deleting all assets, and enabling unsigned uploads.

## How to Fix
1. **Regenerate your Cloudinary API Secret** immediately in the console.
2. **Use signed uploads** with server-generated signatures.
3. **Use upload presets** with restricted permissions.

## Fixed Code Example
```java
// ❌ BEFORE
MediaManager.init(this, "cloudinary://123456789012345:secret@mycloud");

// ✅ AFTER — app ID only + server-signed uploads
Map<String, Object> config = new HashMap<>();
config.put("cloud_name", "mycloud"); // public — OK
MediaManager.init(this, config);
// Fetch upload signature from YOUR backend before each upload
```

## Additional Notes
- Enable Cloudinary access control to restrict upload permissions by preset.
MD; }

    private function fix_discordToken(): string { return <<<'MD'
## Why This Is Dangerous
A Discord Bot token gives an attacker full control of your bot — reading messages, posting to channels, kicking/banning members, and accessing private channels.

## How to Fix
1. **Revoke the token immediately** in the Discord Developer Portal and regenerate it.
2. **Discord bots must run server-side only** — there is no valid reason to embed a bot token in a mobile app.

## Fixed Code Example
```java
// ❌ There is NO valid use case for a Discord bot token in a mobile app.
// For Discord integration, use OAuth2 user authentication instead:
String oauthUrl = "https://discord.com/api/oauth2/authorize"
    + "?client_id=YOUR_ID&redirect_uri=YOUR_REDIRECT"
    + "&response_type=code&scope=identify";
```

## Additional Notes
- Set minimum required bot permissions in the Developer Portal.
MD; }

    private function fix_facebookToken(): string { return <<<'MD'
## Why This Is Dangerous
A Facebook Access Token or App Secret grants access to user data and Graph API. App secrets allow server-side calls that expose all user data associated with your app.

## How to Fix
1. **Revoke the token/secret** in the Facebook Developer Console immediately.
2. **Use the Facebook Login SDK** for OAuth-based authentication.
3. **App secrets must stay on your server** — never in mobile apps.

## Fixed Code Example
```java
// ❌ BEFORE
String fbSecret = "1234567890abcdef1234567890abcdef";

// ✅ AFTER — use Facebook Login SDK
loginButton.registerCallback(callbackManager, new FacebookCallback<LoginResult>() {
    public void onSuccess(LoginResult result) {
        // Short-lived user token only — never the app secret
        String userToken = result.getAccessToken().getToken();
        sendToBackend(userToken); // backend calls Graph API with the app secret
    }
});
```

## Additional Notes
- Enable token expiration and automatic refresh in your Facebook app settings.
MD; }

    private function fix_googleOauthToken(): string { return <<<'MD'
## Why This Is Dangerous
A hardcoded Google OAuth Access Token grants access to Google APIs on behalf of a specific user until it expires. If it's a long-lived token, the risk is significant.

## How to Fix
1. **Revoke the token** in your Google account security settings.
2. **Use Google Sign-In SDK** to obtain tokens dynamically.
3. **Store obtained tokens** in `EncryptedSharedPreferences`.

## Fixed Code Example
```java
// ❌ BEFORE
String accessToken = "ya29.a0ARr...hardcoded...";

// ✅ AFTER — use Google Sign-In
GoogleSignInOptions gso = new GoogleSignInOptions.Builder(GoogleSignInOptions.DEFAULT_SIGN_IN)
    .requestEmail()
    .build();
GoogleSignInClient client = GoogleSignIn.getClient(this, gso);
// Token obtained dynamically via sign-in intent — never hardcoded
```

## Additional Notes
- Request only the minimum OAuth scopes your app needs.
MD; }

    private function fix_gcpServiceAccount(): string { return <<<'MD'
## Why This Is Dangerous
A GCP service account JSON file grants broad access to GCP resources. Anyone who extracts it can access your entire GCP infrastructure.

## How to Fix
1. **Revoke the service account key** in GCP IAM console immediately.
2. **There is no valid reason** to embed a service account file in a mobile app.
3. **Use Firebase Authentication** and Firebase Security Rules for mobile-to-GCP access.

## Fixed Code Example
```java
// ❌ There is NO valid use case for a GCP service account in a mobile app.
// ✅ Use Firebase Authentication instead:
FirebaseAuth.getInstance().signInAnonymously()
    .addOnSuccessListener(result -> {
        // Firebase handles secure access to GCP services via Security Rules
    });
```

## Additional Notes
- Rotate service account keys periodically and monitor IAM audit logs.
MD; }

    private function fix_herokuKey(): string { return <<<'MD'
## Why This Is Dangerous
A Heroku API key allows access to all your Heroku applications — reading config vars (which may contain database URLs and secrets), scaling dynos, deploying code, and viewing logs.

## How to Fix
1. **Revoke the key immediately** at dashboard.heroku.com/account.
2. **Audit your Heroku apps** for unauthorized config changes.
3. **There is no valid use case** for a Heroku API key in a mobile app.

## Fixed Code Example
```java
// ❌ There is NO valid use case for a Heroku API key in a mobile app.
// The app should communicate with your Heroku-hosted API via authenticated endpoints,
// not directly manage the Heroku platform.
```

## Additional Notes
- Use Heroku's OAuth for programmatic access with scoped, revocable tokens.
MD; }

    private function fix_mailchimpKey(): string { return <<<'MD'
## Why This Is Dangerous
A MailChimp API key allows access to your entire mailing list — exporting subscriber data, sending bulk emails, and modifying campaigns. This may also violate GDPR/CAN-SPAM regulations.

## How to Fix
1. **Revoke the API key** in MailChimp account settings immediately.
2. **All email sending must go through your backend** — the app never touches MailChimp directly.

## Fixed Code Example
```java
// ❌ There is NO valid use case for a MailChimp key in a mobile app.
// ✅ App calls YOUR backend:
apiService.subscribeEmail(userEmail, callback);
// YOUR server calls MailChimp API using the key from an environment variable
```

## Additional Notes
- Enable MailChimp's activity log to audit recent API usage after rotating the key.
MD; }

    private function fix_mailgunKey(): string { return <<<'MD'
## Why This Is Dangerous
A Mailgun API key allows sending emails from your domain and accessing email logs. Attackers can send phishing emails using your domain, damaging your reputation.

## How to Fix
1. **Revoke the key** in the Mailgun dashboard immediately.
2. **Store the Mailgun key as a server environment variable** and make API calls from your backend only.

## Fixed Code Example
```java
// ❌ There is NO valid use case for a Mailgun key in a mobile app.
// ✅ App calls YOUR backend:
apiService.sendEmail(params, callback);
// YOUR server uses Mailgun with the key from env variables
```

## Additional Notes
- Use domain-restricted Mailgun keys with the minimum required permissions.
MD; }

    private function fix_braintreeToken(): string { return <<<'MD'
## Why This Is Dangerous
A PayPal Braintree production access token grants full payment processing capabilities. Exposure is a critical PCI DSS violation.

## How to Fix
1. **Revoke the token** in the Braintree control panel immediately.
2. **Use the Braintree Drop-in UI SDK** with client tokens generated server-side.
3. **All payment processing must be server-side.**

## Fixed Code Example
```java
// ❌ BEFORE
String serverToken = "access_token$production$...";

// ✅ AFTER — fetch a short-lived CLIENT token from YOUR backend
apiService.getClientToken(new Callback<ClientTokenResponse>() {
    void onResponse(...) {
        String clientToken = response.body().getToken(); // expires in 24h, limited scope
        DropInRequest request = new DropInRequest().clientToken(clientToken);
        startActivityForResult(request.getIntent(context), REQUEST_CODE);
    }
});
```

## Additional Notes
- Client tokens expire after 24 hours and cannot perform server-side operations.
MD; }

    private function fix_slackToken(): string { return <<<'MD'
## Why This Is Dangerous
A Slack API token grants access to workspace messages, channels, files, and user data. Attackers can read private conversations or post malicious messages.

## How to Fix
1. **Revoke the token immediately** at api.slack.com/apps.
2. **Slack bots must run server-side only** — there is no valid reason to embed a Slack token in a mobile app.

## Fixed Code Example
```java
// ❌ There is NO valid use case for a Slack bot token in a mobile app.
// ✅ For Slack notifications from the app (e.g., bug reports):
apiService.reportBug(details, callback);
// YOUR server posts to Slack using the token from env variables
```

## Additional Notes
- Use fine-grained Slack bot scopes to limit what the token can access.
MD; }

    private function fix_squareToken(): string { return <<<'MD'
## Why This Is Dangerous
Square access tokens allow unauthorized payment processing and merchant data access. Exposure is a critical PCI DSS violation.

## How to Fix
1. **Revoke all exposed tokens** in the Square Developer Dashboard immediately.
2. **Use Square's In-App Payments SDK** with only the app ID on the client.
3. **All payment processing must be server-side.**

## Fixed Code Example
```java
// ❌ BEFORE
squareClient = new SquareClient.Builder().accessToken("sq0atp-...").build();

// ✅ AFTER — use In-App Payments SDK (app ID is public — OK)
SqPaymentForm form = new SqPaymentForm.Builder()
    .applicationId("sq0idp-...") // public app ID, not the access token
    .build();
// Nonce → YOUR server → YOUR server charges with the access token
```

## Additional Notes
- Enable Square webhook notifications to monitor all payment activity.
MD; }

    private function fix_twilioKey(): string { return <<<'MD'
## Why This Is Dangerous
A Twilio API key allows sending SMS, making calls, and accessing communications logs — all at your expense. Attackers can send spam or rack up charges.

## How to Fix
1. **Revoke the key** in the Twilio Console immediately.
2. **All Twilio calls must be made from your backend.**
3. **For Twilio Voice SDK**, use short-lived Access Tokens fetched from your backend.

## Fixed Code Example
```java
// ❌ There is NO valid use case for a Twilio API key in a mobile app.
// ✅ For SMS verification:
apiService.sendVerificationCode(phoneNumber, callback);
// YOUR server uses Twilio with the key from env variables

// ✅ For Voice SDK — fetch a short-lived Access Token:
apiService.getTwilioAccessToken(callback);
// Access token expires in ~1 hour and has limited scope
```

## Additional Notes
- Set up Twilio spending alerts to detect unexpected usage immediately.
MD; }

    private function fix_twitterToken(): string { return <<<'MD'
## Why This Is Dangerous
Hardcoded Twitter/X OAuth credentials allow attackers to access the Twitter API under your app's identity, post tweets, read DMs, and manage your account.

## How to Fix
1. **Revoke the exposed credentials** in the Twitter Developer Portal immediately.
2. **Use OAuth 2.0 PKCE** — the Consumer Secret must stay on your server only.
3. **Consumer keys** can be in the app; **Consumer Secrets cannot.**

## Fixed Code Example
```java
// ❌ BEFORE
String consumerSecret = "AbCdEf...secret...";

// ✅ AFTER — OAuth 2.0 PKCE (no client secret needed in app)
String authUrl = "https://twitter.com/i/oauth2/authorize"
    + "?response_type=code&client_id=YOUR_CLIENT_ID"
    + "&code_challenge=" + codeChallenge + "&code_challenge_method=S256";
// Exchange code for token on YOUR backend (where the secret lives)
```

## Additional Notes
- Twitter's OAuth 2.0 PKCE flow does not require a client secret on the client side.
MD; }

    private function fix_jwt(): string { return <<<'MD'
## Why This Is Dangerous
A hardcoded JWT is essentially a hardcoded session token. Anyone who extracts it can authenticate as the associated user or service, often permanently if the token has no expiry.

## How to Fix
1. **Revoke the hardcoded JWT** immediately on your authentication server.
2. **Never hardcode JWTs** — obtain them at runtime through your authentication flow.
3. **Store obtained JWTs** in `EncryptedSharedPreferences` or Android Keystore.
4. **Set short expiry times** (15–60 minutes) and implement refresh token rotation.

## Fixed Code Example
```java
// ❌ BEFORE
String token = "eyJhbGciOiJIUzI1NiJ9...hardcoded...";

// ✅ AFTER — obtain at runtime and store securely
void login(String user, String pass) {
    authService.login(user, pass, response -> {
        String jwt = response.getToken();
        encryptedPrefs.edit().putString("jwt", jwt).apply();
    });
}
String jwt = encryptedPrefs.getString("jwt", null);
```

## Additional Notes
- Validate JWT signatures on the server — never trust client-side JWT parsing for authorization.
MD; }

    private function fix_passwordInSharedPrefs(): string { return <<<'MD'
## Why This Is Dangerous
Standard SharedPreferences are stored as plaintext XML files. On a rooted device or via ADB backup, any attacker can read them and extract stored passwords.

## How to Fix
1. **Never store raw passwords** — store only tokens obtained after authentication.
2. **Use `EncryptedSharedPreferences`** from Jetpack Security for any sensitive key-value storage.

## Fixed Code Example
```java
// build.gradle: implementation "androidx.security:security-crypto:1.1.0-alpha06"

// ❌ BEFORE
sharedPrefs.edit().putString("password", userPassword).apply();

// ✅ AFTER
MasterKey masterKey = new MasterKey.Builder(context)
    .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
    .build();
SharedPreferences securePrefs = EncryptedSharedPreferences.create(
    context, "secure_prefs", masterKey,
    EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
    EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
);
// Store a token, not the password itself
securePrefs.edit().putString("auth_token", token).apply();
```

## Additional Notes
- Test with `adb backup` to verify sensitive preferences are excluded from backups.
MD; }

    private function fix_sslDisabled(): string { return <<<'MD'
## Why This Is Dangerous
Disabling SSL/TLS validation completely removes HTTPS protection. Anyone on the same network can perform a Man-in-the-Middle attack, intercepting and modifying all traffic including credentials and payment data.

## How to Fix
1. **Remove all `TrustAllCerts`, `ALLOW_ALL_HOSTNAME_VERIFIER`**, and custom `HostnameVerifier` that returns `true`.
2. **Use the default `SSLSocketFactory`** which validates certificates properly.
3. **For custom CAs** (internal servers), use Network Security Config instead.
4. **Implement certificate pinning** for high-security endpoints.

## Fixed Code Example
```java
// ❌ BEFORE — disabling ALL SSL validation (NEVER do this)
TrustManager[] trustAll = new TrustManager[]{new X509TrustManager(){
    public void checkServerTrusted(X509Certificate[] c, String a){}
    public X509Certificate[] getAcceptedIssuers(){return new X509Certificate[]{};}
    public void checkClientTrusted(X509Certificate[] c, String a){}
}};

// ✅ AFTER — OkHttp with default SSL (validates properly out of the box)
OkHttpClient client = new OkHttpClient.Builder().build();

// ✅ For internal CAs — use Network Security Config (not custom TrustManager)
// res/xml/network_security_config.xml:
// <trust-anchors><certificates src="@raw/internal_ca"/></trust-anchors>
```

## Additional Notes
- Test with Burp Suite or mitmproxy to verify SSL validation is working correctly.
MD; }

    private function fix_weakTls(): string { return <<<'MD'
## Why This Is Dangerous
SSLv3 and TLS 1.0 have known vulnerabilities (POODLE, BEAST) that allow attackers to decrypt traffic. Both are deprecated by NIST and all major standards bodies.

## How to Fix
1. **Remove all references to `SSLv3`, `TLSv1.0`, and `TLSv1`** from your code.
2. **Configure your HTTP client to use TLS 1.2+ only.**

## Fixed Code Example
```java
// ❌ BEFORE
SSLContext ctx = SSLContext.getInstance("TLSv1"); // vulnerable

// ✅ AFTER — enforce TLS 1.2+ with modern cipher suites
ConnectionSpec spec = new ConnectionSpec.Builder(ConnectionSpec.MODERN_TLS)
    .tlsVersions(TlsVersion.TLS_1_2, TlsVersion.TLS_1_3)
    .cipherSuites(
        CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    )
    .build();
OkHttpClient client = new OkHttpClient.Builder()
    .connectionSpecs(Collections.singletonList(spec))
    .build();
```

## Additional Notes
- Android 10+ enforces TLS 1.2 by default. Ensure your `minSdkVersion` is set appropriately.
MD; }

    private function fix_commandInjection(): string { return <<<'MD'
## Why This Is Dangerous
`Runtime.getRuntime().exec()` with user-controlled input allows OS command injection. An attacker can execute arbitrary system commands with your app's permissions.

## How to Fix
1. **Avoid `Runtime.exec()` entirely** — use Android APIs instead.
2. **If exec() is necessary**, use an argument array (never string concatenation) to prevent shell injection.
3. **Validate inputs** against a strict whitelist before any system call.

## Fixed Code Example
```java
// ❌ BEFORE — command injection
String cmd = "ls " + userInput; // attacker inputs: "; rm -rf /"
Runtime.getRuntime().exec(cmd);

// ✅ AFTER — argument array (shell metacharacters are not interpreted)
if (!userInput.matches("[a-zA-Z0-9/_\\-.]+")) {
    throw new SecurityException("Invalid path");
}
String[] safeCmd = new String[]{"ls", "-la", userInput};
Process process = Runtime.getRuntime().exec(safeCmd);

// ✅ Even better — use Java File API
File[] files = new File(userInput).listFiles();
```

## Additional Notes
- Prefer high-level Android APIs (Files, PackageManager, etc.) over shell commands.
MD; }

    private function fix_sqlInjection(): string { return <<<'MD'
## Why This Is Dangerous
String concatenation in `rawQuery()` allows SQL injection. Attackers can manipulate queries to extract all data, bypass authentication, or delete records from the SQLite database.

## How to Fix
1. **Always use parameterized queries** with `selectionArgs` — never concatenate user input.
2. **Use Room ORM** which handles parameterization automatically.

## Fixed Code Example
```java
// ❌ BEFORE — SQL injection
String q = "SELECT * FROM users WHERE name = '" + name + "'";
Cursor c = db.rawQuery(q, null);

// ✅ AFTER — parameterized query
Cursor c = db.rawQuery("SELECT * FROM users WHERE name = ?", new String[]{name});

// ✅ Best — use Room DAO
@Query("SELECT * FROM users WHERE name = :name")
User findByName(String name);
```

## Additional Notes
- Parameterized queries are the single most effective defense against SQL injection.
MD; }

    private function fix_webviewJavascript(): string { return <<<'MD'
## Why This Is Dangerous
Enabling JavaScript in a WebView that loads untrusted content can lead to XSS attacks. Malicious scripts can access the JavascriptInterface, steal data, or interact with device APIs.

## How to Fix
1. **Disable JavaScript unless absolutely required**: `setJavaScriptEnabled(false)`.
2. **If required**, validate and whitelist all URLs before loading.
3. **Disable file access**: `setAllowFileAccess(false)`, `setAllowContentAccess(false)`.
4. **Use Chrome Custom Tabs** instead of WebView for opening external URLs.

## Fixed Code Example
```java
WebSettings s = webView.getSettings();
s.setJavaScriptEnabled(false);           // disable unless needed
s.setAllowFileAccess(false);
s.setAllowContentAccess(false);
s.setAllowFileAccessFromFileURLs(false);
s.setAllowUniversalAccessFromFileURLs(false);

// If JS is required — validate URLs strictly
webView.setWebViewClient(new WebViewClient() {
    public boolean shouldOverrideUrlLoading(WebView v, WebResourceRequest r) {
        Uri uri = r.getUrl();
        if ("https".equals(uri.getScheme()) && uri.getHost().endsWith("yourapp.com"))
            return false; // allow your domain only
        return true; // block everything else
    }
});
```

## Additional Notes
- Enable Safe Browsing: `WebView.setSafeBrowsingEnabled(true)` (Android 8.1+).
MD; }

    private function fix_webviewJavascriptInterface(): string { return <<<'MD'
## Why This Is Dangerous
`addJavascriptInterface()` exposes Java objects to JavaScript. On Android < 4.2, ALL public methods are accessible, enabling arbitrary code execution. Even on modern Android, improperly designed interfaces can expose sensitive functionality.

## How to Fix
1. **Annotate all exposed methods with `@JavascriptInterface`** — only annotated methods are accessible on API 17+.
2. **Never expose methods that access sensitive data, files, or system resources.**
3. **Validate all data received from JavaScript** before acting on it.

## Fixed Code Example
```java
// ❌ BEFORE — all public methods accessible on Android < 4.2
webView.addJavascriptInterface(new MyBridge(), "Android");
class MyBridge {
    public String getAuthToken() { return token; } // exposed!
}

// ✅ AFTER — only @JavascriptInterface methods accessible
webView.addJavascriptInterface(new SafeBridge(), "Android");
class SafeBridge {
    @JavascriptInterface
    public String getAppVersion() { return BuildConfig.VERSION_NAME; } // safe
    // getAuthToken() has no annotation — NOT accessible from JS
}
```

## Additional Notes
- Remove `addJavascriptInterface` entirely if not strictly necessary.
- Use `WebMessage` / `postMessage` for safer native-web communication on API 23+.
MD; }

    private function fix_cleartextTraffic(): string { return <<<'MD'
## Why This Is Dangerous
Transmitting data over HTTP allows any network observer to read and modify all traffic, including credentials and sensitive data.

## How to Fix
1. **Use HTTPS for all network communication.**
2. **Set `android:usesCleartextTraffic="false"`** in `AndroidManifest.xml`.
3. **For iOS**, remove `NSAllowsArbitraryLoads` from `Info.plist`.
4. **Use Network Security Config** to enforce HTTPS globally.

## Fixed Code Example
```xml
<!-- AndroidManifest.xml -->
<application
    android:usesCleartextTraffic="false"
    android:networkSecurityConfig="@xml/network_security_config">
```
```xml
<!-- res/xml/network_security_config.xml -->
<network-security-config>
    <base-config cleartextTrafficPermitted="false">
        <trust-anchors><certificates src="system"/></trust-anchors>
    </base-config>
</network-security-config>
```

## Additional Notes
- Test with Burp Suite or mitmproxy to verify no cleartext traffic leaks.
MD; }

    private function fix_deviceId(): string { return <<<'MD'
## Why This Is Dangerous
Collecting persistent device identifiers (IMEI, ANDROID_ID) enables cross-app user tracking, violates GDPR/CCPA, and Google Play restricts IMEI access without explicit justification.

## How to Fix
1. **Replace device identifiers with app-scoped IDs** (UUID generated once per install).
2. **Use Advertising ID** for analytics, respecting user opt-out.
3. **For fraud detection**, use Android's Play Integrity API.

## Fixed Code Example
```java
// ❌ BEFORE
String deviceId = Settings.Secure.getString(resolver, Settings.Secure.ANDROID_ID);

// ✅ AFTER — app-scoped, non-persistent ID
SharedPreferences prefs = context.getSharedPreferences("app_prefs", MODE_PRIVATE);
String appId = prefs.getString("app_instance_id", null);
if (appId == null) {
    appId = UUID.randomUUID().toString();
    prefs.edit().putString("app_instance_id", appId).apply();
}
```

## Additional Notes
- The Play Integrity API is the recommended way to verify device integrity without fingerprinting.
MD; }

    private function fix_locationData(): string { return <<<'MD'
## Why This Is Dangerous
Collecting location data without proper disclosure and consent violates GDPR, CCPA, and Google Play policies.

## How to Fix
1. **Request only the minimum permission needed** (`COARSE` vs `FINE`).
2. **Request location only when actively needed** — not always in the background.
3. **Stop location updates** as soon as they're no longer needed.

## Fixed Code Example
```java
// ✅ Show rationale before requesting
if (ActivityCompat.shouldShowRequestPermissionRationale(this, Manifest.permission.ACCESS_FINE_LOCATION)) {
    showLocationExplanationDialog();
} else {
    ActivityCompat.requestPermissions(this,
        new String[]{Manifest.permission.ACCESS_FINE_LOCATION}, REQUEST_CODE);
}

// ✅ Always stop updates when done
fusedLocationClient.removeLocationUpdates(locationCallback);
```

## Additional Notes
- Document location data usage in your privacy policy.
- Avoid `ACCESS_BACKGROUND_LOCATION` unless your app's core feature requires it.
MD; }

    private function fix_hardcodedEmail(): string { return <<<'MD'
## Why This Is Dangerous
Hardcoded email addresses can be harvested for spam, phishing, or social engineering attacks. Admin and developer emails are particularly valuable targets.

## How to Fix
1. **Load contact emails from remote configuration** (Firebase Remote Config, your backend API).
2. **For support**, use a contact form that routes through your backend.

## Fixed Code Example
```java
// ❌ BEFORE
String support = "admin@company.com";

// ✅ AFTER — load from remote config
FirebaseRemoteConfig rc = FirebaseRemoteConfig.getInstance();
String support = rc.getString("support_email");
```

## Additional Notes
- Use role-based addresses (support@, noreply@) rather than personal or admin emails.
MD; }

    private function fix_sensitiveLogging(): string { return <<<'MD'
## Why This Is Dangerous
Log output is accessible via ADB on debug builds and to apps with `READ_LOGS` permission. Logging tokens, passwords, or keys creates a persistent, readable record.

## How to Fix
1. **Remove all log statements** containing sensitive data.
2. **Use `BuildConfig.DEBUG` guards** for verbose logging.
3. **Use Timber** (Android) — automatically a no-op in release builds.
4. **Use `os_log` with `.private`** privacy level for sensitive data on iOS.

## Fixed Code Example
```java
// ❌ BEFORE
Log.d("Auth", "Token: " + authToken);

// ✅ AFTER — Timber (no-op in release)
// Application.onCreate():
if (BuildConfig.DEBUG) Timber.plant(new Timber.DebugTree());
// Usage:
Timber.d("Login attempt for user ID: %s", userId); // log ID, never the token
```

```swift
// iOS
os_log(.info, "Login attempt for: %{private}@", userId) // value redacted in prod
```

## Additional Notes
- Add a lint rule to flag `Log.*` calls containing "token", "password", "secret", or "key".
MD; }

    private function fix_debuggable(): string { return <<<'MD'
## Why This Is Dangerous
When `android:debuggable="true"` is set in production, any app on the device can attach a debugger, inspect memory, and extract sensitive data or bypass security checks via ADB.

## How to Fix
1. **Remove `android:debuggable="true"`** — the default is `false`.
2. **Let Gradle manage it** automatically per build type.
3. **Verify before publishing**: `aapt dump badging app-release.apk | grep -i debug`.

## Fixed Code Example
```xml
<!-- ❌ BEFORE -->
<application android:debuggable="true" ...>

<!-- ✅ AFTER — remove it entirely (defaults to false in release) -->
<application ...>
```
```groovy
// build.gradle
buildTypes {
    release { debuggable false; minifyEnabled true }
    debug   { debuggable true }
}
```

## Additional Notes
- Use Android Lint (`lint --check HardcodedDebugMode`) to catch this automatically.
MD; }

    private function fix_allowBackup(): string { return <<<'MD'
## Why This Is Dangerous
When `android:allowBackup="true"`, an attacker with USB access can extract your entire app data directory — including databases, SharedPreferences, and tokens — using `adb backup` without root.

## How to Fix
1. **Set `android:allowBackup="false"`** if your app stores sensitive data.
2. **If backups are needed**, use `android:fullBackupContent` rules to exclude sensitive files.

## Fixed Code Example
```xml
<!-- ❌ BEFORE -->
<application android:allowBackup="true" ...>

<!-- ✅ AFTER — disable backups -->
<application android:allowBackup="false" ...>

<!-- ✅ OR — selective backup excluding sensitive data -->
<application android:allowBackup="true"
             android:fullBackupContent="@xml/backup_rules" ...>
```
```xml
<!-- res/xml/backup_rules.xml -->
<full-backup-content>
    <exclude domain="sharedpref" path="secure_prefs.xml"/>
    <exclude domain="database"   path="user_data.db"/>
</full-backup-content>
```

## Additional Notes
- Test with `adb backup -apk com.your.package` to verify exclusions work.
MD; }

    private function fix_obfuscationDisabled(): string { return <<<'MD'
## Why This Is Dangerous
Without ProGuard/R8, your compiled code is trivially reversible using `jadx` or `apktool`. Attackers can read your business logic, discover API endpoints, and understand your security implementation.

## How to Fix
1. **Set `minifyEnabled true`** in your release build.
2. **Configure `proguard-rules.pro`** to keep only required entry points.
3. **Use R8** (default since AGP 3.4) for better shrinking and obfuscation.

## Fixed Code Example
```groovy
// ❌ BEFORE
buildTypes { release { minifyEnabled false } }

// ✅ AFTER
buildTypes {
    release {
        minifyEnabled true
        shrinkResources true
        proguardFiles getDefaultProguardFile('proguard-android-optimize.txt'), 'proguard-rules.pro'
    }
}
```

## Additional Notes
- Combine with the Play Integrity API for runtime integrity verification.
MD; }

    private function fix_firebaseDatabase(): string { return <<<'MD'
## Why This Is Dangerous
If Firebase Security Rules are misconfigured (e.g., defaulting to public read/write), anyone who finds your database URL can read, modify, or delete all data.

## How to Fix
1. **Audit your Firebase Security Rules** at console.firebase.google.com immediately.
2. **Require authentication** for all read/write operations.
3. **Use Firebase App Check** to ensure only your app can access your Firebase resources.

## Fixed Code Example
```json
// ❌ BEFORE — public read/write (dangerous default)
{ "rules": { ".read": true, ".write": true } }

// ✅ AFTER — require authentication, scope to user
{
  "rules": {
    "users": {
      "$uid": {
        ".read":  "$uid === auth.uid",
        ".write": "$uid === auth.uid"
      }
    }
  }
}
```

## Additional Notes
- Use the Firebase Rules Playground to test rules before deploying.
MD; }

    private function fix_filePermissions(): string { return <<<'MD'
## Why This Is Dangerous
`MODE_WORLD_READABLE` and `MODE_WORLD_WRITEABLE` allow any app on the device to read or write your files. This has been deprecated since API 17 and throws a `SecurityException` on Android 7.0+.

## How to Fix
1. **Replace with `MODE_PRIVATE`** for all file operations.
2. **Use `FileProvider`** to share files with other apps securely.

## Fixed Code Example
```java
// ❌ BEFORE
FileOutputStream fos = openFileOutput("data.txt", MODE_WORLD_READABLE);

// ✅ AFTER
FileOutputStream fos = openFileOutput("data.txt", MODE_PRIVATE);

// ✅ Sharing files — use FileProvider, not world-readable
Uri fileUri = FileProvider.getUriForFile(context, authority, file);
intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
```

## Additional Notes
- Encrypt sensitive file content using Android Keystore for an additional layer of protection.
MD; }

    private function fix_sensitiveSharedPrefs(): string { return <<<'MD'
## Why This Is Dangerous
Standard SharedPreferences store data as plaintext XML. On rooted devices or via ADB backup, any attacker can read these files and extract sensitive values.

## How to Fix
1. **Use `EncryptedSharedPreferences`** for all sensitive key-value data.
2. **For iOS**, use Keychain instead of `NSUserDefaults` for sensitive data.

## Fixed Code Example
```java
// ❌ BEFORE
prefs.edit().putString("auth_token", token).apply();

// ✅ AFTER
MasterKey masterKey = new MasterKey.Builder(context)
    .setKeyScheme(MasterKey.KeyScheme.AES256_GCM).build();
SharedPreferences securePrefs = EncryptedSharedPreferences.create(
    context, "secure_prefs", masterKey,
    EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
    EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM);
securePrefs.edit().putString("auth_token", token).apply();
```

## Additional Notes
- Run `adb backup` tests to verify tokens are excluded from backups.
MD; }

    private function fix_plistStorage(): string { return <<<'MD'
## Why This Is Dangerous
Plist files are stored unencrypted on the device. On a jailbroken device or via iTunes/iCloud backup, sensitive data stored in plists can be extracted.

## How to Fix
1. **Never write sensitive data to plist files.**
2. **Use iOS Keychain** for credentials, tokens, and keys.
3. **Use `NSFileProtectionComplete`** for files that must be stored on disk.

## Fixed Code Example
```swift
// ❌ BEFORE
(["auth_token": token] as NSDictionary).write(to: plistUrl, atomically: true)

// ✅ AFTER — use Keychain
func saveToKeychain(key: String, value: String) {
    let query: [String: Any] = [
        kSecClass as String:          kSecClassGenericPassword,
        kSecAttrAccount as String:    key,
        kSecValueData as String:      value.data(using: .utf8)!,
        kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly
    ]
    SecItemDelete(query as CFDictionary)
    SecItemAdd(query as CFDictionary, nil)
}
```

## Additional Notes
- Apply `NSFileProtectionComplete` to sensitive files: `try data.write(to: url, options: .completeFileProtection)`.
MD; }

    private function fix_clipboard(): string { return <<<'MD'
## Why This Is Dangerous
Data written to the iOS clipboard is accessible to all apps. Background apps can silently read it, and iOS shows a notification banner when apps access the clipboard.

## How to Fix
1. **Avoid writing sensitive data to the clipboard.**
2. **Clear the clipboard** after a short delay if sensitive data must be copied.

## Fixed Code Example
```swift
// ❌ BEFORE — token stays in clipboard indefinitely
UIPasteboard.general.string = authToken

// ✅ AFTER — clear after 30 seconds
UIPasteboard.general.string = authToken
DispatchQueue.main.asyncAfter(deadline: .now() + 30) {
    if UIPasteboard.general.string == authToken {
        UIPasteboard.general.string = nil
    }
}
```

## Additional Notes
- iOS 14+ notifies users when apps read the clipboard — avoid surprising users with clipboard reads.
MD; }

    private function fix_keychainAccessibility(): string { return <<<'MD'
## Why This Is Dangerous
Keychain items stored with `kSecAttrAccessibleAlways` or `kSecAttrAccessibleAfterFirstUnlock` (without `ThisDeviceOnly`) can be included in iCloud/iTunes backups and restored to another device, exposing credentials.

## How to Fix
1. **Use `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`** for sensitive items.
2. **Never use `kSecAttrAccessibleAlways`** for credentials or keys.

## Fixed Code Example
```swift
// ❌ BEFORE
let query: [String: Any] = [
    kSecAttrAccessible as String: kSecAttrAccessibleAlways // backed up!
]

// ✅ AFTER — device-only, requires unlock, never backed up
let query: [String: Any] = [
    kSecClass as String:          kSecClassGenericPassword,
    kSecAttrAccount as String:    "auth_token",
    kSecValueData as String:      tokenData,
    kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly
]
SecItemAdd(query as CFDictionary, nil)
```

## Additional Notes
- `ThisDeviceOnly` items use the device's hardware UID — they cannot be migrated to another device.
MD; }

    private function fix_weakHashMd5(): string { return <<<'MD'
## Why This Is Dangerous
MD5 is cryptographically broken — collisions can be generated in seconds. Using it for security-sensitive hashing (passwords, signatures, integrity checks) provides no real protection.

## How to Fix
1. **Replace `MD5` with `SHA-256`** for general hashing and integrity checks.
2. **For password hashing**, use bcrypt, scrypt, or Argon2 on your server — never raw hashes.
3. **For HMAC**, use `HmacSHA256`.

## Fixed Code Example
```java
// ❌ BEFORE
MessageDigest md = MessageDigest.getInstance("MD5");

// ✅ AFTER
MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
byte[] hash = sha256.digest(data.getBytes(StandardCharsets.UTF_8));
```
```swift
// iOS — CryptoKit
import CryptoKit
let hash = SHA256.hash(data: data)
```

## Additional Notes
- MD5 is still acceptable for non-security purposes (cache keys, deduplication).
MD; }

    private function fix_weakHashSha1(): string { return <<<'MD'
## Why This Is Dangerous
SHA-1 is vulnerable to collision attacks (SHAttered, 2017) and was deprecated by NIST in 2022 for digital signatures. It should not be used in any security-sensitive context.

## How to Fix
1. **Replace `SHA-1` with `SHA-256` or `SHA-512`.**
2. **Update certificate pinning** that uses SHA-1 fingerprints to SHA-256.

## Fixed Code Example
```java
// ❌ BEFORE
MessageDigest sha1 = MessageDigest.getInstance("SHA-1");

// ✅ AFTER
MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
byte[] hash = sha256.digest(data.getBytes(StandardCharsets.UTF_8));
```

## Additional Notes
- Update all certificate pins from SHA-1 to SHA-256 fingerprints.
MD; }

    private function fix_weakCipherDes(): string { return <<<'MD'
## Why This Is Dangerous
DES uses a 56-bit key which can be brute-forced in under 24 hours with modern hardware. Both DES and 3DES are deprecated and must not be used in new code.

## How to Fix
1. **Replace DES/3DES with AES-256-GCM** — fast, secure, and natively supported.
2. **Use Android Keystore** to generate and protect AES keys.

## Fixed Code Example
```java
// ❌ BEFORE
Cipher cipher = Cipher.getInstance("DES/CBC/PKCS5Padding");

// ✅ AFTER — AES-256-GCM via Android Keystore
KeyGenerator keyGen = KeyGenerator.getInstance(
    KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
keyGen.init(new KeyGenParameterSpec.Builder("aes_alias",
    KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
    .setKeySize(256).build());
Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
```

## Additional Notes
- GCM mode provides both confidentiality and integrity (authenticated encryption).
MD; }

    private function fix_ecbMode(): string { return <<<'MD'
## Why This Is Dangerous
ECB mode encrypts each block independently without an IV. Identical plaintext blocks produce identical ciphertext blocks, leaking data patterns — famously illustrated by the "ECB penguin" image.

## How to Fix
1. **Replace `AES/ECB/...` with `AES/GCM/NoPadding`.**
2. **Always generate a fresh random IV** for each encryption operation.
3. **Store the IV alongside the ciphertext** — it's not secret but must be unique per message.

## Fixed Code Example
```java
// ❌ BEFORE
Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");

// ✅ AFTER — GCM with random IV
Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
cipher.init(Cipher.ENCRYPT_MODE, secretKey);
byte[] iv         = cipher.getIV();       // save alongside ciphertext
byte[] ciphertext = cipher.doFinal(plaintext);

// Decryption
cipher.init(Cipher.DECRYPT_MODE, secretKey, new GCMParameterSpec(128, iv));
byte[] plaintext = cipher.doFinal(ciphertext);
```

## Additional Notes
- GCM's authentication tag detects tampering — decryption throws `AEADBadTagException` if data is modified.
MD; }

    private function fix_seededRandom(): string { return <<<'MD'
## Why This Is Dangerous
`SecureRandom` with a fixed seed produces a deterministic, predictable sequence. An attacker who knows the seed can predict all future outputs, breaking key generation, nonces, and tokens.

## How to Fix
1. **Never call `setSeed()` with a fixed value** on `SecureRandom`.
2. **Instantiate `SecureRandom` with no arguments** — the OS provides entropy automatically.

## Fixed Code Example
```java
// ❌ BEFORE — predictable!
SecureRandom random = new SecureRandom();
random.setSeed(12345L);

// ✅ AFTER — OS-provided entropy
SecureRandom random = new SecureRandom();
byte[] token = new byte[32];
random.nextBytes(token); // cryptographically unpredictable

// ✅ Highest quality
SecureRandom strong = SecureRandom.getInstanceStrong();
```

## Additional Notes
- `Math.random()` and `java.util.Random` are NOT cryptographically secure — never use them for security purposes.
MD; }

    private function fix_generic(string $title, string $severity, string $cwe, string $owasp): string
    {
        $sevNote  = match ($severity) {
            'CRITICAL' => 'This is a **CRITICAL** issue and must be remediated immediately before the next release.',
            'HIGH'     => 'This is a **HIGH** severity issue and should be addressed as a top priority.',
            'MEDIUM'   => 'This is a **MEDIUM** severity issue and should be scheduled for near-term remediation.',
            default    => 'This is a **LOW** severity issue; address it during routine security hardening.',
        };
        $owaspRef = $owasp ? "\n- **OWASP:** {$owasp}" : '';
        $cweRef   = $cwe   ? "\n- **CWE:** {$cwe}"     : '';

        return <<<MD
## Why This Is Dangerous
**{$title}** represents a security weakness that could be exploited to compromise the application or user data. {$sevNote}{$owaspRef}{$cweRef}

## How to Fix
1. **Review the flagged code location** and understand the root cause.
2. **Apply the principle of least privilege** — grant only the minimum permissions required.
3. **Validate and sanitize all inputs** — never trust data from external sources.
4. **Follow the OWASP Mobile Top 10 guidelines** for this vulnerability category.
5. **Test the fix** with unit tests and manual security testing.
6. **Perform a code review** to check for similar patterns elsewhere in the codebase.

## Fixed Code Example
```java
// General Android security best practices:

// 1. EncryptedSharedPreferences for sensitive key-value data
MasterKey masterKey = new MasterKey.Builder(context)
    .setKeyScheme(MasterKey.KeyScheme.AES256_GCM).build();
SharedPreferences securePrefs = EncryptedSharedPreferences.create(
    context, "secure_prefs", masterKey,
    EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
    EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM);

// 2. Android Keystore for cryptographic keys
// 3. BiometricPrompt for authentication
// 4. Network Security Config for TLS enforcement
```

## Additional Notes
- Consult the **OWASP Mobile Security Testing Guide (MSTG)** for detailed remediation steps.
- Use Android Lint or MobSF to scan for regressions continuously.
MD;
    }
}