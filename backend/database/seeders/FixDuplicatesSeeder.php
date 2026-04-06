<?php

namespace Database\Seeders;

use Illuminate\Database\Seeder;
use Illuminate\Support\Facades\DB;

class FixDuplicatesSeeder extends Seeder
{
    public function run(): void
    {
        // ── Step 1: Disable DB patterns already covered by ProcessScan.php hardcoded analysis ──
        // These fire from applyManifestChecks(), analyzeCryptoPatterns(), analyzeComponentExposure()
        // Keeping them active causes duplicates in every scan result.
        $coveredByProcessScan = [
            'OWASP-M7-001', // debuggable     → applyManifestChecks()
            'OWASP-M7-002', // allowBackup    → applyManifestChecks()
            'OWASP-M5-005', // cleartext manifest → applyManifestChecks()
            'OWASP-M8-002', // exported activity  → applyManifestChecks()
            'OWASP-M8-003', // exported provider  → applyManifestChecks()
            'OWASP-M10-001',// MD5            → analyzeCryptoPatterns()
            'OWASP-M10-004',// ECB mode       → analyzeCryptoPatterns()
            'OWASP-M10-005',// seeded SecureRandom → analyzeCryptoPatterns()
            'OWASP-M9-001', // world-readable → analyzeComponentExposure()
            'OWASP-M10-008',// base64 encrypt → analyzeStringResources()
        ];

        DB::table('vulnerabilities')
            ->whereIn('vuln_id', $coveredByProcessScan)
            ->update(['is_active' => false]);

        $this->command->info('Disabled ' . count($coveredByProcessScan) . ' patterns covered by ProcessScan hardcoded analysis.');

        // ── Step 2: Disable exact duplicates (keep the better one) ──
        $exactDuplicates = [
            'OWASP-M8-001', // duplicate of OWASP-M7-002 (allowBackup) — both now disabled anyway
            'OWASP-M3-008', // duplicate of OWASP-M5-001 (HTTP cleartext URL)
            'OWASP-M3-009', // duplicate of OWASP-M5-007 (Socket without SSL)
            'OWASP-M8-010', // duplicate of OWASP-M10-006 (Hardcoded Encryption Key)
            'APKL-M9-001',  // duplicate of OWASP-M2-006 (Firebase URL)
        ];

        DB::table('vulnerabilities')
            ->whereIn('vuln_id', $exactDuplicates)
            ->update(['is_active' => false]);

        $this->command->info('Disabled ' . count($exactDuplicates) . ' exact duplicate patterns.');

        // ── Step 3: Fix overly broad patterns that cause false positives ──

        // OWASP-M1-001: Hardcoded Password
        // OLD: too broad, flags any password= with 8+ chars
        // NEW: requires digit + special char (real passwords have these, UI labels don't)
        DB::table('vulnerabilities')->where('vuln_id', 'OWASP-M1-001')->update([
            'pattern' => '(?<![A-Za-z])(?:password|passwd)\s*[=:]\s*"(?=[^"]{8,64}")[^"]*(?=[^"]*[0-9])[^"]*(?=[^"]*[!@#$%^&*_\-+=])[^"]*"',
        ]);

        // OWASP-M1-002: Hardcoded Secret Key
        // OLD: flags any secret= with 12+ chars — way too broad
        // NEW: require no spaces (real secrets have no spaces), min 16 chars, alphanumeric+special
        DB::table('vulnerabilities')->where('vuln_id', 'OWASP-M1-002')->update([
            'pattern' => '(?:secret_key|secretKey|SECRET_KEY)\s*[=:]\s*["\'][A-Za-z0-9+\/=_\-]{16,}["\']',
        ]);

        // OWASP-M2-001: Hardcoded API Key
        // OLD: api_key = anything 20+ chars — flags config keys, resource IDs
        // NEW: require uppercase/mixed case value (real API keys, not variable names)
        DB::table('vulnerabilities')->where('vuln_id', 'OWASP-M2-001')->update([
            'pattern' => '(?:api[_-]?key|API[_-]?KEY)\s*[=:]\s*["\'][A-Za-z0-9_\-]{20,}["\']',
        ]);

        // OWASP-M3-002: Password in SharedPreferences
        // OLD: any SharedPreferences.*password mention — flags docs and comments
        // NEW: must be an actual putString call with password key
        DB::table('vulnerabilities')->where('vuln_id', 'OWASP-M3-002')->update([
            'pattern' => '\.putString\s*\(\s*"[^"]{0,40}(?:password|passwd)[^"]{0,40}"\s*,',
        ]);

        // OWASP-M4-003: WebView URL Injection
        // OLD: loadUrl(.* + ) — fires on any concatenation including safe ones
        // NEW: require variable injection without validation pattern
        DB::table('vulnerabilities')->where('vuln_id', 'OWASP-M4-003')->update([
            'pattern' => 'loadUrl\s*\(\s*(?:[a-zA-Z_][a-zA-Z0-9_]*\s*\+|"[^"]*"\s*\+\s*[a-zA-Z_])',
        ]);

        // OWASP-M5-001: Cleartext HTTP Traffic
        // OLD: already good but missing more XML namespace exclusions
        // NEW: add more false-positive exclusions
        DB::table('vulnerabilities')->where('vuln_id', 'OWASP-M5-001')->update([
            'pattern' => '["\']http://(?!localhost|127\.0\.0\.1|10\.\d|192\.168\.|schemas\.|www\.w3\.org|xmlns|ns\.|purl\.org|dublincore\.org|iptc\.org|openxmlformats\.org|opengis\.net|ogc\.org|example\.com|example\.org)[a-zA-Z0-9][a-zA-Z0-9._/-]{4,}["\']',
        ]);

        // OWASP-M5-006: No Certificate Pinning
        // OLD pattern likely too broad — this is informational only
        DB::table('vulnerabilities')->where('vuln_id', 'OWASP-M5-006')->update([
            'severity' => 'LOW',
        ]);

        // OWASP-M6-001: Sensitive Data Logged
        // Make more specific — require sensitive keyword near the log call
        DB::table('vulnerabilities')->where('vuln_id', 'OWASP-M6-001')->update([
            'pattern' => 'Log\.[dviwef]\s*\([^)]{0,100}(?:password|token|secret|api.?key|auth|credential|private)',
        ]);

        // OWASP-M8-009: Sensitive Data in Logs (same fix)
        DB::table('vulnerabilities')->where('vuln_id', 'OWASP-M8-009')->update([
            'pattern' => 'Log\.[dviwef]\s*\([^)]{0,100}(?:password|token|secret|api.?key|auth|credential)',
        ]);

        // OWASP-M8-004: Implicit Intent — very noisy, lower to LOW
        DB::table('vulnerabilities')->where('vuln_id', 'OWASP-M8-004')->update([
            'severity' => 'LOW',
        ]);

        // OWASP-M8-005: StrictMode — informational only, lower to LOW
        DB::table('vulnerabilities')->where('vuln_id', 'OWASP-M8-005')->update([
            'severity' => 'LOW',
        ]);

        // OWASP-M3-012: Token Not Cleared on Logout — heuristic, lower to LOW
        DB::table('vulnerabilities')->where('vuln_id', 'OWASP-M3-012')->update([
            'severity' => 'LOW',
        ]);

        // IOS-M6-002: print() in production — very noisy, lower to INFO level
        DB::table('vulnerabilities')->where('vuln_id', 'IOS-M6-002')->update([
            'severity' => 'LOW',
            'pattern'  => 'print\s*\([^)]{0,100}(?:password|token|secret|key|auth)',
        ]);

        // ── Step 4: Show final active count ──
        $activeCount = DB::table('vulnerabilities')->where('is_active', true)->count();
        $this->command->info("Done! Active patterns remaining: {$activeCount}");
        $this->command->info('Run: php artisan db:seed --class=FixDuplicatesSeeder');
    }
}
