<?php

namespace App\Jobs;

use App\Models\Scan;
use App\Mail\ScanCompleteMail;
use Illuminate\Bus\Queueable;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Bus\Dispatchable;
use Illuminate\Queue\InteractsWithQueue;
use Illuminate\Queue\SerializesModels;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Mail;
use Illuminate\Support\Str;
use Symfony\Component\Process\Process;

class ProcessScan implements ShouldQueue
{
    use Dispatchable, InteractsWithQueue, Queueable, SerializesModels;

    public $timeout = 1800;
    public $tries   = 1;
    public $backoff = 60;

    protected int     $scanId;
    protected string  $fullPath;
    protected ?string $githubRawUrl;
    protected ?string $githubRepoZipUrl;
    protected ?string $repoName;

    // ─── Third-party library path segments to ALWAYS skip ────────────
    private const THIRD_PARTY_SEGMENTS = [
        'androidx/',
        'android/support/',
        'com/android/',
        'com/google/',
        'kotlin/',
        'kotlinx/',
        'okhttp3/',
        'retrofit2/',
        'com/squareup/',
        'com/facebook/',
        'io/reactivex/',
        'org/apache/',
        'org/jetbrains/',
        'com/jakewharton/',
        'com/bumptech/',
        'io/grpc/',
        'com/crashlytics/',
        'io/fabric/',
        'com/datadog/',
        'dagger/',
        'javax/',
        'java/lang/',
        'java/util/',
    ];

    private const BINARY_EXTENSIONS = [
        '.dex', '.so', '.jar', '.aar', '.apk', '.class',
        '.bin', '.zip', '.png', '.jpg', '.jpeg', '.webp',
        '.ttf', '.otf', '.mp3', '.mp4',
    ];

    // ─── Resource/asset paths that should NEVER be scanned ───────────
    private const ASSET_SOURCE_PATHS = [
        'res/drawable/',
        'res/drawable-',
        'res/mipmap/',
        'res/mipmap-',
        'res/raw/',
        'res/font/',
        'res/anim/',
        'res/animator/',
        'res/color/',
        'res/transition/',
        'assets/images/',
        'assets/fonts/',
        'assets/audio/',
        'assets/video/',
    ];

    // ─── Well-known package prefixes that are ALWAYS third-party ─────
    private const THIRD_PARTY_PACKAGES = [
        'androidx', 'android.', 'com.google', 'com.android',
        'kotlin.', 'kotlinx.', 'okhttp3', 'retrofit2',
        'com.squareup', 'com.facebook', 'io.reactivex',
        'org.apache', 'org.jetbrains', 'javax.', 'java.',
        'com.crashlytics', 'io.fabric', 'com.datadog',
        'com.jakewharton', 'com.bumptech', 'io.grpc',
        'dagger.', 'hilt.', 'com.airbnb', 'io.coil',
    ];

    private ?string $appPackage = null;

    public function __construct(
        int     $scanId,
        string  $fullPath,
        ?string $githubRawUrl     = null,
        ?string $githubRepoZipUrl = null,
        ?string $repoName         = null
    ) {
        $this->scanId           = $scanId;
        $this->fullPath         = $fullPath;
        $this->githubRawUrl     = $githubRawUrl;
        $this->githubRepoZipUrl = $githubRepoZipUrl;
        $this->repoName         = $repoName;
    }

    // ─── Dispatch helpers ─────────────────────────────────────────────

    public static function dispatchFromGithub(int $scanId, string $rawUrl): void
    {
        $destination = storage_path('app/scans');
        if (!is_dir($destination)) mkdir($destination, 0755, true);
        $originalName = basename(parse_url($rawUrl, PHP_URL_PATH));
        $storedName   = Str::uuid()->toString() . '_' . $originalName;
        $fullPath     = $destination . '/' . $storedName;
        static::dispatch($scanId, $fullPath, $rawUrl);
    }

    public static function dispatchFromGithubRepo(int $scanId, string $zipUrl, string $repoName): void
    {
        $destination = storage_path('app/scans');
        if (!is_dir($destination)) mkdir($destination, 0755, true);
        $zipPath = $destination . '/' . Str::uuid()->toString() . '_repo.zip';
        static::dispatch($scanId, $zipPath, null, $zipUrl, $repoName);
    }

    // ─── Handle ───────────────────────────────────────────────────────

    public function handle(): void
    {
        $scan = Scan::with('user')->find($this->scanId);
        if (!$scan) return;

        if ($this->githubRepoZipUrl) {
            $this->handleRepoScan($scan);
        } else {
            $this->handleFileScan($scan);
        }
    }

    // ─── Repo source code scan ────────────────────────────────────────

    private function handleRepoScan(Scan $scan): void
    {
        $scan->update(['status' => 'uploading']);

        $ok = $this->curlStreamToDisk($this->githubRepoZipUrl, $this->fullPath, 600);

        if (!$ok || !file_exists($this->fullPath) || filesize($this->fullPath) === 0) {
            $this->failScan($scan, "Failed to download repository ZIP");
            return;
        }

        $scan->update(['status' => 'processing', 'file_size' => filesize($this->fullPath)]);

        $extractDir = storage_path('app/scans/repo_' . Str::uuid()->toString());
        if (!mkdir($extractDir, 0755, true)) {
            $this->failScan($scan, "Could not create extraction directory");
            return;
        }

        $zip = new \ZipArchive();
        if ($zip->open($this->fullPath) !== true) {
            @unlink($this->fullPath);
            $this->failScan($scan, "Could not open repository ZIP");
            return;
        }

        $zip->extractTo($extractDir);
        $zip->close();
        @unlink($this->fullPath);

        $innerDir   = $this->findInnerDir($extractDir);
        $scanTarget = $innerDir ?? $extractDir;

        $mobileCheck = $this->detectMobileAppRepo($scanTarget);
        if (!$mobileCheck['is_mobile']) {
            $this->cleanupTarget($scanTarget, $extractDir);
            $this->failScanWithMessage(
                $scan,
                "Not a mobile app repository. VulnScanner supports Android, iOS, Flutter, and React Native apps. " .
                "Detected: " . ($mobileCheck['detected'] ?? 'unknown project type')
            );
            return;
        }

        $this->runScannerAndFinish($scan, $scanTarget, $extractDir);
    }

    // ─── APK / IPA file scan ─────────────────────────────────────────

    private function handleFileScan(Scan $scan): void
    {
        if ($this->githubRawUrl) {
            $scan->update(['status' => 'uploading']);

            $isLfsPointer = $this->isLfsPointerUrl($this->githubRawUrl);

            if ($isLfsPointer) {
                $pointerText = $this->curlFetchFull($this->githubRawUrl);
                if ($pointerText === false) {
                    $this->failScan($scan, "Failed to read LFS pointer");
                    return;
                }

                preg_match('/oid sha256:([a-f0-9]+)/', $pointerText, $oidMatch);
                preg_match('/size (\d+)/', $pointerText, $sizeMatch);
                $oid     = $oidMatch[1]  ?? null;
                $lfsSize = isset($sizeMatch[1]) ? (int) $sizeMatch[1] : 0;

                preg_match(
                    '|https://raw\.githubusercontent\.com/([^/]+)/([^/]+)/([^/]+)/(.+)|',
                    $this->githubRawUrl,
                    $matches
                );
                $owner = $matches[1] ?? null;
                $repo  = $matches[2] ?? null;
                $ref   = $matches[3] ?? null;

                if (!$oid || !$owner || !$repo) {
                    $this->failScan($scan, "Failed to parse LFS pointer");
                    return;
                }

                $lfsDownloadUrl = $this->resolveLfsDownloadUrl($owner, $repo, $ref, $oid, $lfsSize);
                if (!$lfsDownloadUrl) {
                    $this->failScan($scan, "Could not resolve LFS download URL");
                    return;
                }

                $downloadTimeout = max(600, (int) ceil($lfsSize / 500000));
                $ok = $this->curlStreamToDisk($lfsDownloadUrl, $this->fullPath, $downloadTimeout);
            } else {
                $ok = $this->curlStreamToDisk($this->githubRawUrl, $this->fullPath, 600);
            }

            if (!$ok || !file_exists($this->fullPath) || filesize($this->fullPath) === 0) {
                $this->failScan($scan, "GitHub download failed or file empty");
                return;
            }

            if (!$this->isValidMobileFile($this->fullPath)) {
                @unlink($this->fullPath);
                $this->failScan($scan, "Downloaded file is not a valid APK/IPA");
                return;
            }

            $scan->update(['status' => 'processing', 'file_size' => filesize($this->fullPath)]);
        }

        $this->runScannerAndFinish($scan, $this->fullPath, null);
    }

    // ─── Common: run scanner + save results ───────────────────────────

    private function runScannerAndFinish(Scan $scan, string $target, ?string $cleanupDir): void
    {
        $script      = base_path('scanner/scanner_cli.py');
        $targetSize  = is_dir($target) ? $this->dirSize($target) : (file_exists($target) ? filesize($target) : 0);
        $scanTimeout = max(600, (int) ceil($targetSize / 200000));

        $isRepo = is_dir($target);
        $isIpa  = !$isRepo && str_ends_with(strtolower($target), '.ipa');
        $isApk  = !$isRepo && !$isIpa;

        $freshScanRecord = Scan::find($this->scanId);
        $githubRepoUrl   = $freshScanRecord?->github_repo_url;
        $githubBranch    = $freshScanRecord?->github_branch ?? 'main';

        try {
            $process = new Process(['python3', $script, $target]);
            $process->setTimeout($scanTimeout);
            $process->start();

            // Poll every 2s and stop if scan was cancelled
            while ($process->isRunning()) {
                sleep(2);
                $freshStatus = Scan::find($this->scanId)?->status ?? 'unknown';
                if ($freshStatus === 'failed') {
                    $process->stop(0);
                    $this->cleanupTarget($target, $cleanupDir ?? null);
                    Log::info("Scan cancelled by user", ['scan_id' => $this->scanId]);
                    return;
                }
            }

            $rawOutput = trim($process->getOutput());
            $stderr    = trim($process->getErrorOutput());

            Log::info("Scanner output", [
                'scan_id'    => $this->scanId,
                'exit_code'  => $process->getExitCode(),
                'stdout_len' => strlen($rawOutput),
                'stderr'     => $stderr ?: '(none)',
                'is_repo'    => $isRepo,
            ]);

            $json = $this->extractJsonFromOutput($rawOutput);

            if (!$json || isset($json['error'])) {
                $this->cleanupTarget($target, $cleanupDir);
                $this->failScan($scan, $json['error'] ?? 'No valid JSON output from scanner');
                return;
            }

            if ($isRepo && isset($json['file_info']['repo_type']) && $json['file_info']['repo_type'] === 'unknown') {
                $this->cleanupTarget($target, $cleanupDir);
                $this->failScanWithMessage($scan, "Not a mobile app repository. No Android or iOS source code was detected.");
                return;
            }

            $extractedTexts = $json['extracted_text'] ?? [];

            // ── Step 1: Detect the app's own package name ─────────────
            $this->appPackage = $this->detectAppPackage($extractedTexts, $target, $json);

            Log::info("App package detected", [
                'scan_id' => $this->scanId,
                'package' => $this->appPackage ?? 'unknown',
            ]);

            // ── Step 2: Filter to own-code texts only ─────────────────
            $ownCodeTexts = $this->filterOwnCodeTexts($extractedTexts, $isRepo);

            Log::info("Text filtering", [
                'scan_id'        => $this->scanId,
                'total'          => count($extractedTexts),
                'own_code'       => count($ownCodeTexts),
                'filtered_out'   => count($extractedTexts) - count($ownCodeTexts),
                'package_known'  => $this->appPackage !== null,
            ]);

            $dbPatterns = DB::table('vulnerabilities')
                ->where('is_active', true)
                ->when($isIpa, function ($query) {
                    $query->where(function ($q) {
                        $q->where('vuln_id', 'like', 'IOS-%')
                          ->orWhere(function ($q2) {
                              $q2->where('vuln_id', 'not like', 'IOS-%')
                                 ->where('vuln_id', 'not like', 'APKL-%');
                          });
                    });
                })
                ->when(!$isIpa && !$isRepo, function ($query) {
                    $query->where('vuln_id', 'not like', 'IOS-%');
                })
                ->when($isRepo, function ($query) {
                    $query->where('vuln_id', 'not like', 'IOS-%');
                })
                ->get()->toArray();

            $compiledPatterns = $this->compilePatterns($dbPatterns);
            $vulnerabilities  = $this->matchPatterns($ownCodeTexts, $dbPatterns, $compiledPatterns);

            $manifestVulns     = []; // Disabled: binary AXML regex unreliable, using analyzeManifestFromSource() instead
            $networkVulns      = $this->analyzeNetworkSecurityConfig($ownCodeTexts);
            $cryptoVulns       = $this->analyzeCryptoPatterns($ownCodeTexts);
            $componentVulns    = $this->analyzeComponentExposure($ownCodeTexts);
            $repoManifestVulns = $isRepo ? $this->analyzeManifestFromSource($ownCodeTexts) : [];
            $gradleVulns       = $this->analyzeGradleDependencies($ownCodeTexts);
            $secretsVulns      = $this->analyzeStringResources($ownCodeTexts);

            $allExtra = array_merge(
                $manifestVulns, $networkVulns, $cryptoVulns,
                $componentVulns, $repoManifestVulns, $gradleVulns, $secretsVulns,
            );

            $existingIds    = array_column($vulnerabilities, 'vuln_id');
            $existingTitles = array_column($vulnerabilities, 'title');

            foreach ($allExtra as $extra) {
                $isDupId    = !empty($extra['vuln_id']) && in_array($extra['vuln_id'], $existingIds, true);
                $isDupTitle = in_array($extra['title'], $existingTitles, true);
                if (!$isDupId && !$isDupTitle) {
                    $vulnerabilities[]  = $extra;
                    $existingIds[]      = $extra['vuln_id'] ?? '';
                    $existingTitles[]   = $extra['title'];
                }
            }

           // AFTER
foreach ($vulnerabilities as &$vuln) {
    $source = $vuln['file'] ?? $vuln['file_path'] ?? '';

    if (str_starts_with($source, 'repo/')) {
        // Directly from repo source files
        $vuln['finding_source'] = 'repo';
    } elseif (str_starts_with($source, 'jadx/')) {
    // JADX = always APK decompiled, regardless of whether a repo is linked.
    // Line numbers from decompiled Java ≠ original Kotlin source line numbers,
    // so we NEVER generate a GitHub link for JADX findings.
    $vuln['finding_source'] = 'apk';
} elseif (str_starts_with($source, 'jadx/')) {
        // JADX decompiled — pure APK scan, no repo linked
        $vuln['finding_source'] = 'apk';
    } elseif ($isRepo) {
        $vuln['finding_source'] = 'repo';
    } else {
        $vuln['finding_source'] = 'apk';
    }
}
unset($vuln);

            $repoFiles = $githubRepoUrl ? $this->fetchRepoFileList($githubRepoUrl, $githubBranch) : [];

            $repoSourceVulns = [];
            if ($githubRepoUrl && !empty($repoFiles)) {
                $repoSourceVulns = $this->scanRepoSourceFiles(
                    $githubRepoUrl, $githubBranch, $repoFiles, $dbPatterns, $compiledPatterns
                );
                Log::info("Repo source scan complete", [
                    'scan_id'    => $this->scanId,
                    'repo_vulns' => count($repoSourceVulns),
                ]);
            }

            if ($githubRepoUrl && !empty($repoFiles)) {
    foreach ($vulnerabilities as &$vuln) {
        $filePath   = $vuln['file_path'] ?? $vuln['file'] ?? '';
        $lineNumber = $vuln['line_number'] ?? null;
        if ($this->isThirdPartyPath($filePath)) continue;
        // ── FIX: Never generate GitHub URL for JADX/DEX paths.
        // These come from APK decompilation — line numbers won't match
        // the original Kotlin source, so the link would always be wrong.
        if (str_starts_with($filePath, 'jadx/') || preg_match('/^classes\d*\.dex/i', $filePath)) continue;
        $githubPath = $this->convertToGithubPath($filePath, $repoFiles);
        if (!$githubPath) continue;
        $url = "{$githubRepoUrl}/blob/{$githubBranch}/{$githubPath}";
        $isManifest = stripos($filePath, "androidmanifest") !== false;
        if ($lineNumber && !$isManifest) $url .= "#L{$lineNumber}";
        $vuln['github_url'] = $url;
    }
    unset($vuln);
}

            $existingTitlesNow = array_column($vulnerabilities, 'title');
            foreach ($repoSourceVulns as $rv) {
                if (!in_array($rv['title'], $existingTitlesNow, true)) {
                    $vulnerabilities[]     = $rv;
                    $existingTitlesNow[]   = $rv['title'];
                }
            }

            // ── FIX: Deduplicate all findings before splitting/sorting ─
            $vulnerabilities = $this->deduplicateFindings($vulnerabilities);

            $apkFindings  = array_values(array_filter($vulnerabilities, fn($v) => ($v['finding_source'] ?? '') === 'apk'));
            $repoFindings = array_values(array_filter($vulnerabilities, fn($v) => ($v['finding_source'] ?? '') === 'repo'));

            $apkFindings  = $this->deduplicateFindings($apkFindings);
            $repoFindings = $this->deduplicateFindings($repoFindings);

            $sevCounts = ['CRITICAL' => 0, 'HIGH' => 0, 'MEDIUM' => 0, 'LOW' => 0];
            $owaspSet  = [];
            foreach ($vulnerabilities as $v) {
                $sev = $v['severity'] ?? 'LOW';
                if (isset($sevCounts[$sev])) $sevCounts[$sev]++;
                if (!empty($v['owasp'])) $owaspSet[$v['owasp']] = true;
            }

            $order     = ['CRITICAL' => 0, 'HIGH' => 1, 'MEDIUM' => 2, 'LOW' => 3];
            $sortBySev = fn($a, $b) => ($order[$a['severity']] ?? 3) <=> ($order[$b['severity']] ?? 3);
            usort($apkFindings,     $sortBySev);
            usort($repoFindings,    $sortBySev);
            usort($vulnerabilities, $sortBySev);

            // ── FIX 3: Pass $repoFiles so convertToGithubPath works correctly ──
            $threatenedFiles = $this->buildThreatenedFiles($vulnerabilities, $githubRepoUrl, $githubBranch, $repoFiles);

            $riskScore = $this->calculateRiskScore($sevCounts);
            $riskLevel = $this->riskLevel($riskScore);

            $finalResult = [
                'status'               => 'completed',
                'scan_id'              => $json['scan_id'],
                'timestamp'            => $json['timestamp'],
                'file_info'            => $json['file_info'],
                'scan_type'            => $json['scan_type'] ?? 'apk',
                'risk_score'           => $riskScore,
                'risk_level'           => $riskLevel,
                'github_repo_url'      => $githubRepoUrl,
                'github_branch'        => $githubBranch,
                'app_package'          => $this->appPackage,
                'summary'              => [
                    'total_vulnerabilities' => count($vulnerabilities),
                    'apk_findings_count'    => count($apkFindings),
                    'repo_findings_count'   => count($repoFindings),
                    'severity_counts'       => $sevCounts,
                    'owasp_categories'      => array_keys($owaspSet),
                ],
                'permissions'           => $json['permissions'] ?? [],
                'vulnerabilities'       => $vulnerabilities,
                'apk_findings'          => $apkFindings,
                'repo_findings'         => $repoFindings,
                'most_threatened_files' => $threatenedFiles,
                'debug'                 => array_merge($json['debug'] ?? [], [
                    'app_package_detected'      => $this->appPackage ?? 'unknown',
                    'texts_total'               => count($extractedTexts),
                    'texts_own_code'            => count($ownCodeTexts),
                    'texts_filtered_out'        => count($extractedTexts) - count($ownCodeTexts),
                    'package_known'             => $this->appPackage !== null,
                    'ios_patterns_excluded'     => !$isIpa,
                    'manifest_vulns_found'      => count($manifestVulns),
                    'repo_manifest_vulns_found' => count($repoManifestVulns),
                    'network_vulns_found'        => count($networkVulns),
                    'crypto_vulns_found'         => count($cryptoVulns),
                    'component_vulns_found'      => count($componentVulns),
                    'gradle_vulns_found'         => count($gradleVulns),
                    'secrets_vulns_found'        => count($secretsVulns),
                    'repo_source_vulns_found'    => count($repoSourceVulns),
                ]),
            ];

            $scan->update([
                'status'                => 'completed',
                'scan_type'             => $finalResult['scan_type'],
                'risk_score'            => $riskScore,
                'risk_level'            => $riskLevel,
                'total_vulnerabilities' => count($vulnerabilities),
                'vulnerabilities_count' => count($vulnerabilities),
                'github_repo_url'       => $githubRepoUrl,
                'github_branch'         => $githubBranch,
                'results'               => $finalResult,
            ]);

            $this->cleanupTarget($target, $cleanupDir);

            Log::info("Scan saved to DB", [
                'scan_id'       => $scan->id,
                'app_package'   => $this->appPackage ?? 'unknown',
                'total_vulns'   => count($vulnerabilities),
                'apk_findings'  => count($apkFindings),
                'repo_findings' => count($repoFindings),
                'risk_score'    => $riskScore,
                'risk_level'    => $riskLevel,
            ]);

            try {
                $freshScan = Scan::with('user')->find($scan->id);
                if ($freshScan && $freshScan->user && $freshScan->user->email) {
                    $this->sendScanEmail($freshScan, true, $riskLevel, count($vulnerabilities));
                }
            } catch (\Throwable $mailEx) {
                Log::error("Scan email failed", ['scan_id' => $this->scanId, 'message' => $mailEx->getMessage()]);
            }

        } catch (\Throwable $e) {
            $this->cleanupTarget($target, $cleanupDir);
            $currentStatus = Scan::find($this->scanId)?->status ?? 'unknown';
            if ($currentStatus !== 'completed') {
                Scan::where('id', $this->scanId)->update(['status' => 'failed']);
                Log::error("Scan crashed", ['scan_id' => $this->scanId, 'message' => $e->getMessage()]);
                try {
                    $failedScan = Scan::with('user')->find($this->scanId);
                    if ($failedScan) $this->sendScanEmail($failedScan, false);
                } catch (\Throwable $ignored) {}
            }
        }
    }

    // ═══════════════════════════════════════════════════════════════════
    // ── DEDUPLICATION ─────────────────────────────────────────────────
    // ═══════════════════════════════════════════════════════════════════

    private function deduplicateFindings(array $findings): array
    {
        $seen = [];
        return array_values(array_filter($findings, function ($finding) use (&$seen) {
            $primaryKey = ($finding['vuln_id'] ?? $finding['title'] ?? 'unknown')
                        . '|' . ($finding['file_path'] ?? $finding['file'] ?? '')
                        . '|' . ($finding['line_number'] ?? '0');

            $locationKey = 'LOC|'
                         . ($finding['file_path'] ?? $finding['file'] ?? '')
                         . '|' . ($finding['line_number'] ?? '0')
                         . '|' . ($finding['title'] ?? '');

            if (isset($seen[$primaryKey]) || isset($seen[$locationKey])) return false;
            $seen[$primaryKey] = true;
            $seen[$locationKey] = true;
            return true;
        }));
    }

    // ═══════════════════════════════════════════════════════════════════
    // ── AUTO-DETECT APP PACKAGE NAME ──────────────────────────────────
    // ═══════════════════════════════════════════════════════════════════

    private function detectAppPackage(array $extractedTexts, string $target, array $scannerJson = []): ?string
    {
        // ── Step 0: Use package_name from scanner_cli.py (most reliable) ─
        $scannerPkg = $scannerJson['file_info']['package_name'] ?? null;
        if ($scannerPkg && $scannerPkg !== 'Unknown' && !$this->isThirdPartyPackage(strtolower($scannerPkg))) {
            Log::info("Package from scanner file_info", ['scan_id' => $this->scanId, 'package' => $scannerPkg]);
            return strtolower($scannerPkg);
        }

        // 1. Try AndroidManifest.xml from extracted texts first
        foreach ($extractedTexts as $block) {
            $source  = $block['source']  ?? '';
            $content = $block['content'] ?? '';
            if (!str_contains(strtolower($source), 'androidmanifest')) continue;
            if (preg_match('/package\s*=\s*["\']([a-zA-Z][a-zA-Z0-9_]*(?:\.[a-zA-Z][a-zA-Z0-9_]*)+)["\']/', $content, $m)) {
                $pkg = strtolower($m[1]);
                if (!$this->isThirdPartyPackage($pkg)) return $pkg;
            }
        }

        // 2. Try reading AndroidManifest.xml directly from the APK zip
        if (is_file($target)) {
            try {
                $zip = new \ZipArchive();
                if ($zip->open($target) === true) {
                    $manifest = $zip->getFromName('AndroidManifest.xml');
                    $zip->close();
                    if ($manifest) {
                        if (preg_match('/package\s*=\s*["\']([a-zA-Z][a-zA-Z0-9_]*(?:\.[a-zA-Z][a-zA-Z0-9_]*)+)["\']/', $manifest, $m)) {
                            $pkg = strtolower($m[1]);
                            if (!$this->isThirdPartyPackage($pkg)) return $pkg;
                        }
                        preg_match_all('/[ -~]{4,}/', $manifest, $strings);
                        $text = implode("\n", $strings[0]);
                        if (preg_match('/package\s*=\s*["\']([a-zA-Z][a-zA-Z0-9_]*(?:\.[a-zA-Z][a-zA-Z0-9_]*)+)["\']/', $text, $m)) {
                            $pkg = strtolower($m[1]);
                            if (!$this->isThirdPartyPackage($pkg)) return $pkg;
                        }
                        if (preg_match_all('/[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*){2,}/', $text, $pkgs)) {
                            foreach ($pkgs[0] as $pkg) {
                                if (!$this->isThirdPartyPackage($pkg)) return $pkg;
                            }
                        }
                    }
                }
            } catch (\Throwable $e) {
                Log::warning("APK manifest read failed", ['scan_id' => $this->scanId, 'error' => $e->getMessage()]);
            }
        }

        // 3. Try reading package from Kotlin/Java source files in repo
        if (is_dir($target)) {
            foreach (['app/src/main/java', 'app/src/main/kotlin', 'src/main/java', 'src/main/kotlin'] as $srcDir) {
                $fullSrcDir = $target . '/' . $srcDir;
                if (is_dir($fullSrcDir)) {
                    $package = $this->detectPackageFromDirStructure($fullSrcDir);
                    if ($package) return $package;
                }
            }
            $package = $this->detectPackageFromDirStructure($target, 0, 6);
            if ($package) return $package;
        }

        // 4. Try inferring from JADX decompiled source paths
        foreach ($extractedTexts as $block) {
            $source     = $block['source'] ?? '';
            $normalized = strtolower(str_replace('\\', '/', $source));
            if (!str_starts_with($normalized, 'jadx/sources/')) continue;
            $path  = substr($normalized, strlen('jadx/sources/'));
            $parts = explode('/', $path);
            if (count($parts) >= 3) {
                $candidate = implode('.', array_slice($parts, 0, count($parts) - 1));
                $candidate = preg_replace('/\.[a-z]+$/', '', $candidate);
                if (!$this->isThirdPartyPackage($candidate) && substr_count($candidate, '.') >= 2) {
                    return $candidate;
                }
            }
        }

        Log::warning("Could not detect app package", ['scan_id' => $this->scanId]);
        return null;
    }

    private function detectPackageFromDirStructure(string $javaDir, int $depth = 0, int $maxDepth = 5): ?string
    {
        if ($depth > $maxDepth || !is_dir($javaDir)) return null;
        $skipDirs = ['.git', 'node_modules', 'vendor', 'build', 'dist', '.gradle', 'test', 'androidTest'];
        $items = @scandir($javaDir);
        if (!$items) return null;

        foreach ($items as $item) {
            if (!str_ends_with($item, '.kt') && !str_ends_with($item, '.java')) continue;
            $content = @file_get_contents($javaDir . '/' . $item);
            if (!$content) continue;
            if (preg_match('/^package\s+([a-zA-Z][a-zA-Z0-9_]*(?:\.[a-zA-Z][a-zA-Z0-9_]*)+)/m', $content, $m)) {
                $pkg = strtolower($m[1]);
                if (!$this->isThirdPartyPackage($pkg)) return $pkg;
            }
        }

        $dirs = array_filter($items, fn($i) => $i !== '.' && $i !== '..' && is_dir($javaDir . '/' . $i) && !in_array($i, $skipDirs, true));
        foreach (array_values($dirs) as $dir) {
            $result = $this->detectPackageFromDirStructure($javaDir . '/' . $dir, $depth + 1, $maxDepth);
            if ($result) return $result;
        }

        return null;
    }

    private function isThirdPartyPackage(string $package): bool
    {
        foreach (self::THIRD_PARTY_PACKAGES as $prefix) {
            if (str_starts_with($package, $prefix)) return true;
        }
        return false;
    }

    // ═══════════════════════════════════════════════════════════════════
    // ── FILTER: Keep only OWN CODE texts (whitelist strategy) ─────────
    // ═══════════════════════════════════════════════════════════════════

    private function filterOwnCodeTexts(array $extractedTexts, bool $isRepo = false): array
    {
        $packagePath = $this->appPackage ? str_replace('.', '/', $this->appPackage) : null;
        $own = [];

        foreach ($extractedTexts as $block) {
            $source  = $block['source']  ?? '';
            $normalized = strtolower(str_replace('\\', '/', $source));

            if ($this->isAlwaysIncludedFile($normalized)) {
                $own[] = $block;
                continue;
            }

            if ($this->isThirdPartyPath($source)) continue;
            if ($this->isAssetSourcePath($source))  continue;
            if ($this->isAutoGeneratedFile($source)) continue;

            if (str_starts_with($normalized, 'repo/')) {
                $own[] = $block;
                continue;
            }

            if (str_starts_with($normalized, 'jadx/sources/')) {
                if ($packagePath !== null) {
                    if (str_contains($normalized, $packagePath)) {
                        $own[] = $block;
                    }
                } else {
                    $pathAfterSources = substr($normalized, strlen('jadx/sources/'));
                    $topSegment = strtok($pathAfterSources, '/');
                    $knownLibRoots = ['androidx','android','kotlin','kotlinx','javax','java','io','org'];
                    $isLikelyLib = in_array($topSegment, $knownLibRoots, true);
                    if (!$isLikelyLib) {
                        Log::warning("ProcessScan: package unknown, including JADX file via fallback", [
                            'scan_id' => $this->scanId, 'source' => $source,
                        ]);
                        $own[] = $block;
                    }
                }
                continue;
            }

            if (str_starts_with($normalized, 'jadx/')) {
                if ($this->isAlwaysIncludedFile($normalized)) {
                    $own[] = $block;
                }
                continue;
            }

            if ($packagePath !== null) {
                if (str_contains($normalized, $packagePath)) {
                    $own[] = $block;
                }
            } else {
                $own[] = $block;
            }
        }

        return $own;
    }

    private function isAlwaysIncludedFile(string $normalizedPath): bool
    {
        return str_contains($normalizedPath, 'androidmanifest')
            || str_contains($normalizedPath, 'network_security')
            || str_contains($normalizedPath, 'network-security')
            || str_ends_with($normalizedPath, 'build.gradle')
            || str_ends_with($normalizedPath, 'build.gradle.kts')
            || str_ends_with($normalizedPath, '.gradle')
            || str_ends_with($normalizedPath, '.gradle.kts')
            || str_contains($normalizedPath, 'gradle.properties')
            || str_contains($normalizedPath, 'local.properties');
    }

    private function isAutoGeneratedFile(string $filePath): bool
    {
        $filename = basename($filePath);
        if (preg_match('/^C\d{3,}R\.java$/i', $filename)) return true;
        if (preg_match('/^R\d*\.java$/i', $filename)) return true;
        if (preg_match('/^R\d*\.kt$/i', $filename)) return true;
        if ($filename === 'BuildConfig.java' || $filename === 'BuildConfig.kt') return true;
        if (preg_match('/Binding\.(java|kt)$/', $filename) && str_contains($filePath, 'databinding')) return true;
        return false;
    }

    private function isAssetSourcePath(string $filePath): bool
    {
        if (empty($filePath)) return false;
        $normalized = strtolower(str_replace('\\', '/', $filePath));
        foreach (self::ASSET_SOURCE_PATHS as $assetPath) {
            if (str_contains($normalized, $assetPath)) return true;
        }
        return false;
    }

    // ─── Scan actual repo source files from GitHub ────────────────────

    private function scanRepoSourceFiles(
        string $repoUrl,
        string $branch,
        array  $repoFiles,
        array  $dbPatterns,
        array  $compiledPatterns
    ): array {
        preg_match('|github\.com/([^/]+)/([^/]+)|', $repoUrl, $m);
        $owner = $m[1] ?? null;
        $repo  = $m[2] ?? null;
        if (!$owner || !$repo) return [];

        $token   = config('services.github.token');
        $headers = ['User-Agent: VulnScanner/1.0', 'Accept: application/vnd.github+json'];
        if ($token) $headers[] = "Authorization: Bearer {$token}";

        $sourcePaths = [];
        foreach ($repoFiles as $basename => $paths) {
            foreach ($paths as $path) {
                $ext = strtolower(pathinfo($path, PATHINFO_EXTENSION));
                if (!in_array($ext, ['kt', 'java', 'xml', 'gradle', 'kts', 'properties'])) continue;
                if ($this->isThirdPartyPath($path)) continue;
                if ($this->isAutoGeneratedFile($path)) continue;
                if ($this->isAssetSourcePath($path)) continue;
                $sourcePaths[] = $path;
            }
        }

        if (empty($sourcePaths)) return [];

        $extractedTexts = [];
        foreach ($sourcePaths as $path) {
            $rawUrl = "https://raw.githubusercontent.com/{$owner}/{$repo}/{$branch}/{$path}";
            $ch = curl_init($rawUrl);
            curl_setopt_array($ch, [
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_TIMEOUT        => 15,
                CURLOPT_HTTPHEADER     => $headers,
                CURLOPT_SSL_VERIFYPEER => true,
            ]);
            $content  = curl_exec($ch);
            $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
            curl_close($ch);

            if (!$content || $httpCode !== 200) continue;

            $extractedTexts[] = [
                'source'  => $path,
                'content' => $content,
            ];
        }

        if (empty($extractedTexts)) return [];

        $vulns          = $this->matchPatterns($extractedTexts, $dbPatterns, $compiledPatterns);
        $cryptoVulns    = $this->analyzeCryptoPatterns($extractedTexts);
        $componentVulns = $this->analyzeComponentExposure($extractedTexts);
        $secretsVulns   = $this->analyzeStringResources($extractedTexts);
        $gradleVulns    = $this->analyzeGradleDependencies($extractedTexts);
        $manifestVulns  = $this->analyzeManifestFromSource($extractedTexts);

        $allExtra       = array_merge($cryptoVulns, $componentVulns, $secretsVulns, $gradleVulns, $manifestVulns);
        $existingTitles = array_column($vulns, 'title');

        foreach ($allExtra as $extra) {
            if (!in_array($extra['title'], $existingTitles, true)) {
                $vulns[]          = $extra;
                $existingTitles[] = $extra['title'];
            }
        }

        foreach ($vulns as &$vuln) {
            $filePath   = $vuln['file_path'] ?? $vuln['file'] ?? '';
            $lineNumber = $vuln['line_number'] ?? null;
            if (empty($filePath)) continue;
            $url = "{$repoUrl}/blob/{$branch}/{$filePath}";
            $isManifest = stripos($filePath, "androidmanifest") !== false;
            if ($lineNumber && !$isManifest) $url .= "#L{$lineNumber}";
            $vuln['github_url']     = $url;
            $vuln['finding_source'] = 'repo';
            $vuln['file_path']      = $filePath;
            $vuln['file']           = $filePath;
        }
        unset($vuln);

        return $vulns;
    }

    // ─── Build most-threatened files summary ─────────────────────────
    // ── FIX 3: Accept $repoFiles so paths resolve correctly ──────────

    private function buildThreatenedFiles(array $vulnerabilities, ?string $repoUrl, string $branch, array $repoFiles = []): array
    {
        $fileMap = [];

        foreach ($vulnerabilities as $vuln) {
            $rawPath = $vuln['file_path'] ?? $vuln['file'] ?? '';
            if (empty($rawPath)) continue;
            if ($this->isThirdPartyPath($rawPath)) continue;

            // Use already-resolved github_url path when available,
            // otherwise resolve via convertToGithubPath with repoFiles
            $displayPath = $this->convertToGithubPath($rawPath, $repoFiles) ?? $rawPath;
            $filename    = basename($displayPath);
            $sev         = $vuln['severity'] ?? 'LOW';

            if (!isset($fileMap[$displayPath])) {
                $fileMap[$displayPath] = [
                    'file'       => $filename,
                    'file_path'  => $displayPath,
                    'github_url' => $repoUrl ? "{$repoUrl}/blob/{$branch}/{$displayPath}" : null,
                    'counts'     => ['CRITICAL' => 0, 'HIGH' => 0, 'MEDIUM' => 0, 'LOW' => 0],
                    'total'      => 0,
                ];
            }

            $fileMap[$displayPath]['counts'][$sev]++;
            $fileMap[$displayPath]['total']++;
        }

        $files = array_values($fileMap);
        usort($files, function ($a, $b) {
            foreach (['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as $sev) {
                $diff = ($b['counts'][$sev] ?? 0) - ($a['counts'][$sev] ?? 0);
                if ($diff !== 0) return $diff;
            }
            return $b['total'] - $a['total'];
        });

        return array_slice($files, 0, 10);
    }

    // ═══════════════════════════════════════════════════════════════════
    // ── Third-party / binary path guard ──────────────────────────────
    // ═══════════════════════════════════════════════════════════════════

    private function isThirdPartyPath(string $filePath): bool
    {
        if (empty($filePath)) return true;

        $normalized = strtolower(str_replace('\\', '/', $filePath));

        foreach (self::BINARY_EXTENSIONS as $ext) {
            if (str_ends_with($normalized, $ext)) return true;
        }

        foreach (self::THIRD_PARTY_SEGMENTS as $segment) {
            if (str_contains($normalized, $segment)) return true;
        }

        if ($this->isAutoGeneratedFile($filePath)) return true;

        return false;
    }

    // ─── Fetch all files in GitHub repo ──────────────────────────────

    private function fetchRepoFileList(string $repoUrl, string $branch): array
    {
        if (empty($repoUrl)) return [];

        preg_match('|github\.com/([^/]+)/([^/]+)|', $repoUrl, $m);
        $owner = $m[1] ?? null;
        $repo  = $m[2] ?? null;
        if (!$owner || !$repo) return [];

        $token   = config('services.github.token');
        $headers = ['User-Agent: VulnScanner/1.0', 'Accept: application/vnd.github+json'];
        if ($token) $headers[] = "Authorization: Bearer {$token}";

        $url = "https://api.github.com/repos/{$owner}/{$repo}/git/trees/{$branch}?recursive=1";

        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_FOLLOWLOCATION => true,
            CURLOPT_TIMEOUT        => 30,
            CURLOPT_HTTPHEADER     => $headers,
            CURLOPT_SSL_VERIFYPEER => true,
        ]);
        $body     = curl_exec($ch);
        $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);

        Log::info("fetchRepoFileList", ["scan_id"=>$this->scanId,"http"=>$httpCode,"len"=>strlen($body?:""),"url"=>$url]);
        if (!$body || $httpCode !== 200) return [];

        $data  = json_decode($body, true);
        $files = [];

        foreach ($data['tree'] ?? [] as $item) {
            if ($item['type'] !== 'blob') continue;
            $path     = $item['path'];
            $basename = strtolower(pathinfo($path, PATHINFO_FILENAME));
            $files[$basename][] = $path;
        }

        return $files;
    }

    // ─── Convert scanner path → GitHub-relative path ─────────────────
    // ── FIX 1: Manifest/res paths map to app/src/main/, NOT java/ ────
    // ── FIX 2: Fall through to direct path when no repoFiles match ───

    private function convertToGithubPath(string $filePath, array $repoFiles = []): ?string
    {
        if (empty($filePath)) return null;
        if ($this->isThirdPartyPath($filePath)) return null;

        $path = preg_replace('|^repo/|', '', $filePath);

        if (preg_match('|^jadx/sources/(.+)$|', $path, $m)) {
            // Source files live under app/src/main/java/
            $path = 'app/src/main/java/' . $m[1];
        } elseif (preg_match('|^jadx/resources/(.+)$|', $path, $m)) {
            // Resource files live under app/src/main/res/
            $path = 'app/src/main/res/' . $m[1];
         } elseif (preg_match('|^jadx/(.+)$|', $path, $m)) {
            $inner = $m[1];
            if (stripos($inner, 'AndroidManifest') !== false) {
                $path = 'app/src/main/' . $inner;
            } elseif (str_starts_with(strtolower($inner), 'res/')) {
                $path = 'app/src/main/' . $inner;
            } else {
                $path = 'app/src/main/java/' . $inner;
            }
 
        } elseif (strtolower(basename($path)) === 'androidmanifest.xml') {
            // ── FIX: Plain "AndroidManifest.xml" from analyzeManifestDeep()
            // When file has no jadx/ prefix, it comes from binary APK analysis.
            // Without this, fetchRepoFileList fallback returns bare "AndroidManifest.xml"
            // → 404. Correct path is always app/src/main/AndroidManifest.xml.
            $path = 'app/src/main/AndroidManifest.xml';
 
        } elseif (preg_match('/network.?security.?config/i', basename($path)) && str_ends_with(strtolower($path), '.xml')) {
            // network_security_config.xml → res/xml/
            $path = 'app/src/main/res/xml/network_security_config.xml';
        }
 

        if ($this->isThirdPartyPath($path)) return null;

        $filename = basename($path);
        if ($this->isAutoGeneratedFile($filename)) return null;

        // ── FIX 2: Try repoFiles match, but fall through on miss ──────
        if (!empty($repoFiles)) {
            $basenameNoExt = strtolower(pathinfo($filename, PATHINFO_FILENAME));

            if (isset($repoFiles[$basenameNoExt])) {
                $candidates = $repoFiles[$basenameNoExt];

                if (count($candidates) === 1) return $candidates[0];

                // Exact path match
                $pathLower = strtolower($path);
                foreach ($candidates as $candidate) {
                    if (strtolower($candidate) === $pathLower) return $candidate;
                }
                // Prefer Kotlin over Java
                foreach ($candidates as $candidate) {
                    if (str_ends_with(strtolower($candidate), '.kt')) return $candidate;
                }

                return $candidates[0];
            }

            // No repoFiles match — fall through to the direct path below
            // (do NOT return null here; the resolved $path is still useful)
        }

        // Normalise extension: prefer .kt over .java for direct paths
        if (str_ends_with($path, '.java')) {
            $path = substr($path, 0, -5) . '.kt';
        }

        return $path;
    }

    // ═══════════════════════════════════════════════════════════════════
    // ── Risk Score
    // ═══════════════════════════════════════════════════════════════════

    private function calculateRiskScore(array $sevCounts): int
    {
        $penalties = ['CRITICAL' => 25, 'HIGH' => 10, 'MEDIUM' => 4, 'LOW' => 1];
        $total = 0;
        foreach ($penalties as $sev => $penalty) {
            $total += (int) ($sevCounts[$sev] ?? 0) * $penalty;
        }
        return max(0, min(100, 100 - $total));
    }

    private function riskLevel(int $score): string
    {
        if ($score >= 75) return 'LOW';
        if ($score >= 50) return 'MEDIUM';
        if ($score >= 25) return 'HIGH';
        return 'CRITICAL';
    }

    // ═══════════════════════════════════════════════════════════════════
    // ── Layer 2: Deep AndroidManifest.xml Analysis
    // ═══════════════════════════════════════════════════════════════════

    private function analyzeManifestDeep(string $apkPath): array
    {
        $vulns = [];
        try {
            $zip = new \ZipArchive();
            if ($zip->open($apkPath) !== true) return [];

            $manifestText = '';
            for ($i = 0; $i < $zip->numFiles; $i++) {
                $name = $zip->getNameIndex($i);
                if (stripos($name, 'AndroidManifest') !== false && str_ends_with(strtolower($name), '.xml')) {
                    $content = $zip->getFromIndex($i);
                    if ($content && strlen($content) > strlen($manifestText)) {
                        $manifestText = $content;
                    }
                }
            }

            if (empty($manifestText)) {
                $raw = $zip->getFromName('AndroidManifest.xml');
                if ($raw) {
                    preg_match_all('/[ -~]{4,}/', $raw, $m);
                    $manifestText = implode("\n", $m[0]);
                }
            }

            $zip->close();
            if (empty($manifestText)) return [];

            $vulns = array_merge($vulns, $this->applyManifestChecks($manifestText, 'AndroidManifest.xml'));
        } catch (\Throwable $e) {
            Log::warning("Manifest deep analysis failed", ['scan_id' => $this->scanId, 'error' => $e->getMessage()]);
        }

        return $vulns;
    }

    // ═══════════════════════════════════════════════════════════════════
    // ── Layer 6: Manifest from source (REPO)
    // ═══════════════════════════════════════════════════════════════════

    private function analyzeManifestFromSource(array $extractedTexts): array
    {
        $vulns = [];
        foreach ($extractedTexts as $block) {
            $source  = $block['source']  ?? '';
            $content = $block['content'] ?? '';
            if (!str_contains(strtolower($source), 'androidmanifest')) continue;
            if (empty(trim($content))) continue;
            foreach ($this->applyManifestChecks($content, $source) as $vuln) {
                $vulns[] = $vuln;
            }
        }

        $seen = []; $unique = [];
        foreach ($vulns as $v) {
            if (!isset($seen[$v['vuln_id']])) { $seen[$v['vuln_id']] = true; $unique[] = $v; }
        }
        return $unique;
    }

    private function applyManifestChecks(string $manifestText, string $source): array
    {
        $vulns = [];

        // ── Debuggable ────────────────────────────────────────────────────
        $debugMatch = [];
        $isDebuggable = preg_match('/android:debuggable\s*=\s*["\']true["\']/i', $manifestText, $debugMatch)
            || preg_match('/android[:\s_]debuggable\s*[=:]\s*["\']?true["\']?/i', $manifestText, $debugMatch);

        if ($isDebuggable) {
            $ln = !empty($debugMatch[0]) ? $this->findMatchLine($manifestText, $debugMatch[0]) : null;
            $vulns[] = $this->makeVuln(
                'MANIFEST_DEBUGGABLE',
                'Application is Debuggable',
                'HIGH',
                'The application has android:debuggable="true". Allows attackers to attach a debugger.',
                'Set android:debuggable="false" or remove the attribute.',
                $source, 'M1: Improper Platform Usage', 'CWE-919',
                $ln, $ln ? $this->buildSnippet($manifestText, $ln) : null
            );
        }

        // ── allowBackup ───────────────────────────────────────────────────
        $backupMatch = [];
        $allowBackupTrue = preg_match(
            '/android[:\s_]allowBackup\s*[=:]\s*["\']?true["\']?/i',
            $manifestText,
            $backupMatch
        );

        if ($allowBackupTrue) {
            preg_match('/android[:\s_]allowBackup[^\n]*/i', $manifestText, $m2);
            $ln = isset($m2[0]) ? $this->findMatchLine($manifestText, $m2[0]) : null;
            $vulns[] = $this->makeVuln(
                'MANIFEST_BACKUP',
                'App Backup Allowed',
                'MEDIUM',
                'android:allowBackup="true" allows extraction of app data via adb backup.',
                'Set android:allowBackup="false" in AndroidManifest.xml.',
                $source, 'M2: Insecure Data Storage', 'CWE-530',
                $ln, $ln ? $this->buildSnippet($manifestText, $ln) : null
            );
        }

        // ── Cleartext Traffic ─────────────────────────────────────────────
        $cleartextMatch = [];
        $isCleartext = preg_match(
            '/usesCleartextTraffic\s*[=:]\s*["\']?true["\']?/i',
            $manifestText,
            $cleartextMatch
        );

        if ($isCleartext) {
            $ln = !empty($cleartextMatch[0]) ? $this->findMatchLine($manifestText, $cleartextMatch[0]) : null;
            $vulns[] = $this->makeVuln(
                'MANIFEST_CLEARTEXT',
                'Cleartext Traffic Allowed in Manifest',
                'HIGH',
                'android:usesCleartextTraffic="true" allows plaintext HTTP traffic.',
                'Set android:usesCleartextTraffic="false" and migrate all endpoints to HTTPS.',
                $source, 'M3: Insecure Communication', 'CWE-319',
                $ln, $ln ? $this->buildSnippet($manifestText, $ln) : null
            );
        }

        // ── Exported Activity Without Permission ──────────────────────────
        if (preg_match('/android:exported\s*=\s*["\']true["\']/i', $manifestText, $m)
            && !preg_match('/android:permission\s*=/i', $manifestText)
        ) {
            $ln = $this->findMatchLine($manifestText, $m[0]);
            $vulns[] = $this->makeVuln(
                'MANIFEST_EXPORTED',
                'Exported Activity Without Permission',
                'HIGH',
                'Components exported without requiring permission.',
                'Add android:permission to exported components.',
                $source, 'M1: Improper Platform Usage', 'CWE-926',
                $ln, $ln ? $this->buildSnippet($manifestText, $ln) : null
            );
        }

        // ── Tapjacking ────────────────────────────────────────────────────
        if (preg_match('/allowTaskReparenting\s*=\s*["\']true["\']/i', $manifestText, $m)) {
            $ln = $this->findMatchLine($manifestText, $m[0]);
            $vulns[] = $this->makeVuln(
                'MANIFEST_TAPJACKING',
                'Tapjacking / Task Reparenting Risk',
                'MEDIUM',
                'android:allowTaskReparenting="true" can enable tapjacking attacks.',
                'Remove allowTaskReparenting="true" unless specifically required.',
                $source, 'M1: Improper Platform Usage', 'CWE-1021',
                $ln, $ln ? $this->buildSnippet($manifestText, $ln) : null
            );
        }

        // ── Low minSdkVersion ─────────────────────────────────────────────
        if (preg_match('/minSdkVersion\s*[=:"\'\s]*(\d+)/i', $manifestText, $m)) {
            $minSdk = (int) $m[1];
            if ($minSdk > 0 && $minSdk < 21) {
                $ln = $this->findMatchLine($manifestText, $m[0]);
                $vulns[] = $this->makeVuln(
                    'MANIFEST_MINSDK',
                    'Low Minimum SDK Version',
                    'LOW',
                    "App targets Android API {$minSdk} which lacks modern security protections.",
                    'Set android:minSdkVersion to at least 21.',
                    $source, 'M1: Improper Platform Usage', 'CWE-1104',
                    $ln, $ln ? $this->buildSnippet($manifestText, $ln) : null
                );
            }
        }

        // ── Exported Broadcast Receiver ───────────────────────────────────
        if (preg_match('/<receiver[^>]*android:exported\s*=\s*["\']true["\']/i', $manifestText, $m)) {
            $ln = $this->findMatchLine($manifestText, $m[0]);
            $vulns[] = $this->makeVuln(
                'MANIFEST_BROADCAST',
                'Exported Broadcast Receiver',
                'MEDIUM',
                'An exported broadcast receiver can be triggered by any application.',
                'Add android:permission to exported receivers.',
                $source, 'M1: Improper Platform Usage', 'CWE-925',
                $ln, $ln ? $this->buildSnippet($manifestText, $ln) : null
            );
        }

        // ── Exported Content Provider ─────────────────────────────────────
        if (preg_match('/<provider[^>]*android:exported\s*=\s*["\']true["\']/i', $manifestText, $m)) {
            $ln = $this->findMatchLine($manifestText, $m[0]);
            $vulns[] = $this->makeVuln(
                'MANIFEST_PROVIDER',
                'Exported Content Provider',
                'HIGH',
                'An exported Content Provider is accessible to all applications.',
                'Add android:readPermission and android:writePermission.',
                $source, 'M2: Insecure Data Storage', 'CWE-926',
                $ln, $ln ? $this->buildSnippet($manifestText, $ln) : null
            );
        }

        return $vulns;
    }

    // ═══════════════════════════════════════════════════════════════════
    // ── Layer 3: Network Security Config
    // ═══════════════════════════════════════════════════════════════════

    private function analyzeNetworkSecurityConfig(array $extractedTexts): array
    {
        $vulns = [];
        foreach ($extractedTexts as $block) {
            $source  = $block['source']  ?? '';
            $content = $block['content'] ?? '';
            $isNsc   = str_contains(strtolower($source), 'network_security')
                    || str_contains(strtolower($source), 'network-security')
                    || str_contains($content, 'network-security-config')
                    || str_contains($content, 'cleartextTrafficPermitted');
            if (!$isNsc) continue;

            if (preg_match('/cleartextTrafficPermitted\s*=\s*["\']?true["\']?/i', $content, $m)) {
                $ln = $this->findMatchLine($content, $m[0]);
                $vulns[] = $this->makeVuln('NSC_CLEARTEXT', 'Network Security Config Allows Cleartext', 'HIGH',
                    'network_security_config.xml allows cleartext (HTTP) traffic.',
                    'Set cleartextTrafficPermitted="false" and enforce HTTPS.',
                    $source, 'M3: Insecure Communication', 'CWE-319', $ln, $ln ? $this->buildSnippet($content, $ln) : null);
            }

            if (preg_match('/<certificates\s+src\s*=\s*["\']?user["\']?/i', $content, $m)) {
                $ln = $this->findMatchLine($content, $m[0]);
                $vulns[] = $this->makeVuln('NSC_USER_CA', 'User CA Certificates Trusted', 'HIGH',
                    'network_security_config.xml trusts user-installed CA certificates.',
                    'Remove user CA trust anchors in release builds.',
                    $source, 'M3: Insecure Communication', 'CWE-295', $ln, $ln ? $this->buildSnippet($content, $ln) : null);
            }

            if (preg_match('/<debug-overrides>/i', $content, $m)) {
                $ln = $this->findMatchLine($content, $m[0]);
                $vulns[] = $this->makeVuln('NSC_DEBUG_OVERRIDE', 'Network Security Debug Overrides Present', 'MEDIUM',
                    'network_security_config.xml contains <debug-overrides> which weaken TLS validation.',
                    'Ensure debug-overrides are never included in production APKs.',
                    $source, 'M3: Insecure Communication', 'CWE-295', $ln, $ln ? $this->buildSnippet($content, $ln) : null);
            }

            if (str_contains($content, 'network-security-config') && !str_contains($content, 'pin-set') && !str_contains($content, '<pin ')) {
                $ln = $this->findMatchLine($content, 'network-security-config');
                $vulns[] = $this->makeVuln('NSC_NO_PINNING', 'No Certificate Pinning Configured', 'MEDIUM',
                    'A network_security_config.xml exists but does not configure certificate pinning.',
                    'Add <pin-set> entries for all critical domains.',
                    $source, 'M3: Insecure Communication', 'CWE-295', $ln, $ln ? $this->buildSnippet($content, $ln) : null);
            }
        }
        return $vulns;
    }

    // ═══════════════════════════════════════════════════════════════════
    // ── Layer 4: Crypto Pattern Analysis
    // ═══════════════════════════════════════════════════════════════════

    private function analyzeCryptoPatterns(array $extractedTexts): array
    {
        $vulns = []; $found = [];
        $patterns = [
            'WEAK_RANDOM'         => ['/new\s+Random\s*\(\)|Math\.random\s*\(\)/i',                                                                                    'Insecure Random Number Generator',    'HIGH',     'java.util.Random is not cryptographically secure.',                  'Use java.security.SecureRandom.',                          'M5: Insufficient Cryptography', 'CWE-330'],
            'HARDCODED_KEY_AES'   => ['/SecretKeySpec\s*\([^)]{0,80}["\'][A-Za-z0-9+\/]{16,}["\']|AES["\'\s]{0,5}[A-Za-z0-9+\/]{16,}/i',                             'Hardcoded AES Encryption Key',        'CRITICAL', 'A hardcoded AES key was found in the code.',                         'Use the Android Keystore System.',                         'M5: Insufficient Cryptography', 'CWE-321'],
            'ECB_MODE'            => ['/AES\/ECB|Cipher\.getInstance\s*\(\s*["\']AES["\'\s]*[,)]/i',                                                                   'Insecure Cipher Mode: ECB',           'HIGH',     'AES/ECB mode leaks patterns in encrypted data.',                     'Use AES/GCM/NoPadding.',                                   'M5: Insufficient Cryptography', 'CWE-327'],
            'MD5_CRYPTO'          => ['/MessageDigest\.getInstance\s*\(\s*["\']MD5["\']\s*\)|DigestUtils\.md5|\.md5\s*\(/i',                                            'Weak Hash Algorithm: MD5',            'HIGH',     'MD5 is broken for cryptographic use.',                               'Replace with SHA-256 or SHA-3.',                           'M5: Insufficient Cryptography', 'CWE-327'],
            'SHA1_CRYPTO'         => ['/MessageDigest\.getInstance\s*\(\s*["\']SHA-?1["\']\s*\)|DigestUtils\.sha1/i',                                                  'Weak Hash Algorithm: SHA-1',          'MEDIUM',   'SHA-1 is vulnerable to collision attacks.',                          'Replace with SHA-256 or SHA-3.',                           'M5: Insufficient Cryptography', 'CWE-327'],
            'SSL_ALLOW_ALL'       => ['/ALLOW_ALL_HOSTNAME_VERIFIER|allowAllSSL|TrustAllCert|X509TrustManager[\s\S]{0,300}checkServerTrusted[\s\S]{0,100}\{\s*\}/i',   'SSL Certificate Validation Disabled', 'CRITICAL', 'SSL/TLS certificate validation is disabled.',                        'Remove custom TrustManagers that accept all certificates.', 'M3: Insecure Communication', 'CWE-295'],
            'KEYSTORE_PASSWORD'   => ['/KeyStore\.load\s*\([^)]{0,100}password|storePassword\s*=\s*["\'][^"\']{3,}["\']|keyPassword\s*=\s*["\'][^"\']{3,}["\']/i',   'Keystore Password Hardcoded',         'HIGH',     'A hardcoded keystore password was detected.',                        'Store passwords in environment variables.',                'M5: Insufficient Cryptography', 'CWE-321'],
            'BASE64_ENCRYPTION'   => ['/Base64\.(encode|decode)[^;]{0,80}(password|secret|key|token|cred)/i',                                                          'Base64 Used as Encryption',           'HIGH',     'Base64 provides zero security as encryption.',                       'Use proper AES-GCM encryption.',                           'M5: Insufficient Cryptography', 'CWE-311'],
        ];

        foreach ($extractedTexts as $block) {
            $source  = $block['source']  ?? 'unknown';
            $content = $block['content'] ?? '';
            if (empty(trim($content))) continue;
            if ($this->isAssetSourcePath($source)) continue;
            foreach ($patterns as $id => [$pattern, $title, $sev, $desc, $fix, $owasp, $cwe]) {
                if (isset($found[$id])) continue;
                if (@preg_match($pattern, $content, $mr)) {
                    $found[$id] = true;
                    $ln = $this->findMatchLine($content, $mr[0] ?? '');
                    $vulns[] = $this->makeVuln($id, $title, $sev, $desc, $fix, $source, $owasp, $cwe, $ln, $ln ? $this->buildSnippet($content, $ln) : null);
                }
            }
        }
        return $vulns;
    }

    // ═══════════════════════════════════════════════════════════════════
    // ── Layer 5: Component Exposure Analysis
    // ═══════════════════════════════════════════════════════════════════

    private function analyzeComponentExposure(array $extractedTexts): array
    {
        $vulns = []; $found = [];
        $patterns = [
            'WEBVIEW_REMOTE_DEBUG'     => ['/setWebContentsDebuggingEnabled\s*\(\s*true\s*\)/i',                                                                                    'WebView Remote Debugging Enabled',      'HIGH',     'WebView remote debugging is enabled.',                            'Wrap with BuildConfig.DEBUG check.',                  'M1: Improper Platform Usage', 'CWE-919'],
            'WEBVIEW_UNIVERSAL_ACCESS' => ['/setAllowUniversalAccessFromFileURLs\s*\(\s*true\s*\)|setAllowFileAccessFromFileURLs\s*\(\s*true\s*\)/i',                               'WebView Universal File Access Enabled', 'CRITICAL', 'WebView allows universal access from file URLs.',                  'Set setAllowUniversalAccessFromFileURLs(false).',     'M1: Improper Platform Usage', 'CWE-264'],
            'DYNAMIC_CODE_LOADING'     => ['/DexClassLoader|PathClassLoader|loadDex\s*\(|BaseDexClassLoader/i',                                                                     'Dynamic Code Loading Detected',         'HIGH',     'App dynamically loads code using DexClassLoader.',                'Verify DEX integrity via cryptographic signatures.',  'M8: Code Tampering',          'CWE-829'],
            'INTENT_SCHEME'            => ['/intent:\/\/|Intent\.parseUri\s*\(/i',                                                                                                  'Intent Scheme URL Handling',            'MEDIUM',   'App handles intent:// URLs which can trigger arbitrary intents.',  'Validate all URLs in WebView.',                       'M1: Improper Platform Usage', 'CWE-940'],
            'STICKY_BROADCAST'         => ['/sendStickyBroadcast\s*\(|sendStickyOrderedBroadcast\s*\(/i',                                                                           'Sticky Broadcast Used',                 'MEDIUM',   'Sticky broadcasts can be read by any app at any time.',           'Replace with LocalBroadcastManager.',                 'M1: Improper Platform Usage', 'CWE-927'],
            'WORLD_READABLE_FILE'      => ['/MODE_WORLD_READABLE|MODE_WORLD_WRITEABLE|openFileOutput[^;]{0,60}MODE_WORLD/i',                                                        'World-Readable or World-Writable File', 'HIGH',     'Files created with MODE_WORLD_READABLE/WRITEABLE.',               'Use MODE_PRIVATE for all file operations.',           'M2: Insecure Data Storage',   'CWE-732'],
            'REFLECTION_USAGE'         => ['/Class\.forName\s*\(|\.getDeclaredMethod\s*\(|\.getDeclaredField\s*\(/i',                                                               'Reflection Usage Detected',             'LOW',      'Java reflection can bypass access controls.',                     'Minimize reflection use.',                            'M8: Code Tampering',          'CWE-470'],
        ];

        foreach ($extractedTexts as $block) {
            $source  = $block['source']  ?? 'unknown';
            $content = $block['content'] ?? '';
            if (empty(trim($content))) continue;
            if ($this->isAssetSourcePath($source)) continue;
            foreach ($patterns as $id => [$pattern, $title, $sev, $desc, $fix, $owasp, $cwe]) {
                if (isset($found[$id])) continue;
                if (@preg_match($pattern, $content, $mr)) {
                    $found[$id] = true;
                    $ln = $this->findMatchLine($content, $mr[0] ?? '');
                    $vulns[] = $this->makeVuln($id, $title, $sev, $desc, $fix, $source, $owasp, $cwe, $ln, $ln ? $this->buildSnippet($content, $ln) : null);
                }
            }
        }
        return $vulns;
    }

    // ═══════════════════════════════════════════════════════════════════
    // ── Layer 7: Gradle Dependency Scanner
    // ═══════════════════════════════════════════════════════════════════

    private function analyzeGradleDependencies(array $extractedTexts): array
    {
        $vulns = []; $found = [];

        foreach ($extractedTexts as $block) {
            $source   = $block['source']  ?? '';
            $content  = $block['content'] ?? '';
            $isGradle = str_ends_with(strtolower($source), '.gradle')
                     || str_ends_with(strtolower($source), '.gradle.kts')
                     || str_contains(strtolower($source), 'build.gradle');
            if (!$isGradle || empty(trim($content))) continue;

            if (!isset($found['GRADLE_DEBUGGABLE']) && preg_match('/buildTypes\s*\{[^}]*release\s*\{[^}]*debuggable\s+true/si', $content, $m)) {
                $found['GRADLE_DEBUGGABLE'] = true;
                $ln = $this->findMatchLine($content, $m[0]);
                $vulns[] = $this->makeVuln('GRADLE_DEBUGGABLE', 'Release Build is Debuggable', 'HIGH',
                    'The release build type has debuggable true in build.gradle.',
                    'Remove debuggable true from the release buildType block.',
                    $source, 'M1: Improper Platform Usage', 'CWE-919', $ln, $ln ? $this->buildSnippet($content, $ln) : null);
            }

            if (!isset($found['GRADLE_NO_MINIFY']) && preg_match('/buildTypes\s*\{[^}]*release\s*\{[^}]*minifyEnabled\s+false/si', $content, $m)) {
                $found['GRADLE_NO_MINIFY'] = true;
                $ln = $this->findMatchLine($content, $m[0]);
                $vulns[] = $this->makeVuln('GRADLE_NO_MINIFY', 'Code Obfuscation Disabled in Release', 'MEDIUM',
                    'minifyEnabled is false for the release build.',
                    'Set minifyEnabled true in the release buildType.',
                    $source, 'M8: Code Tampering', 'CWE-693', $ln, $ln ? $this->buildSnippet($content, $ln) : null);
            }

            if (!isset($found['GRADLE_HARDCODED_SIGNING']) && preg_match('/storePassword\s+["\'][^"\']{3,}["\']|keyPassword\s+["\'][^"\']{3,}["\']/i', $content, $m)) {
                $found['GRADLE_HARDCODED_SIGNING'] = true;
                $ln = $this->findMatchLine($content, $m[0]);
                $vulns[] = $this->makeVuln('GRADLE_HARDCODED_SIGNING', 'Hardcoded Signing Credentials in Gradle', 'HIGH',
                    'Keystore passwords are hardcoded in build.gradle.',
                    'Move signing credentials to local.properties.',
                    $source, 'M9: Insecure Data Storage', 'CWE-321', $ln, $ln ? $this->buildSnippet($content, $ln) : null);
            }
        }
        return $vulns;
    }

    // ═══════════════════════════════════════════════════════════════════
    // ── Layer 8: Secrets Scanner
    // ═══════════════════════════════════════════════════════════════════

    private function analyzeStringResources(array $extractedTexts): array
    {
        $vulns = []; $found = [];
        $patterns = [
            'SECRET_AWS_KEY'         => ['/AKIA[0-9A-Z]{16}/i',                                                                                       'Hardcoded AWS Access Key',      'CRITICAL', 'An AWS Access Key ID was found.',                  'Revoke key. Use IAM roles.',                'M9: Insecure Data Storage', 'CWE-798'],
            'SECRET_GOOGLE_API'      => ['/AIza[0-9A-Za-z\-_]{35}/i',                                                                                 'Hardcoded Google API Key',      'HIGH',     'A Google API key was found.',                      'Restrict key in Google Cloud Console.',     'M9: Insecure Data Storage', 'CWE-798'],
            'SECRET_FIREBASE_SERVER' => ['/AAAA[A-Za-z0-9_\-]{140,}/i',                                                                               'Hardcoded Firebase Server Key', 'CRITICAL', 'A Firebase Server Key was found.',                 'Rotate the Firebase server key.',           'M9: Insecure Data Storage', 'CWE-798'],
            'SECRET_PRIVATE_KEY_PEM' => ['/-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/i',                                                   'Private Key Embedded in Source','CRITICAL', 'A PEM-encoded private key was found.',             'Remove key, rotate it, add to .gitignore.', 'M9: Insecure Data Storage', 'CWE-321'],
            'SECRET_JWT_HARDCODED'   => ['/["\']eyJ[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{20,}["\']/i',                           'Hardcoded JWT Token',           'HIGH',     'A hardcoded JWT token was found.',                 'Remove token. Issue at runtime only.',      'M9: Insecure Data Storage', 'CWE-798'],
            'SECRET_STRIPE_KEY'      => ['/(sk|pk)_(live|test)_[0-9a-zA-Z]{24,}/i',                                                                   'Hardcoded Stripe API Key',      'CRITICAL', 'A Stripe API key was found.',                      'Revoke key. Never embed in mobile app.',    'M9: Insecure Data Storage', 'CWE-798'],
            'SECRET_GENERIC_PASSWORD'=> ['/(?<![A-Za-z])(?:password|passwd|api_key|api_secret|secret_key|auth_token|access_token)\s*[=:]\s*["\'][^"\']{8,}["\']/i','Hardcoded Password or Secret',  'HIGH', 'A hardcoded password or secret token was found.', 'Move all secrets to environment variables.','M9: Insecure Data Storage', 'CWE-259'],
        ];

        foreach ($extractedTexts as $block) {
            $source  = $block['source']  ?? '';
            $content = $block['content'] ?? '';
            if (empty(trim($content))) continue;
            if ($this->isAssetSourcePath($source)) continue;
            foreach ($patterns as $id => [$pattern, $title, $sev, $desc, $fix, $owasp, $cwe]) {
                if (isset($found[$id])) continue;
                if (@preg_match($pattern, $content, $mr)) {
                    $found[$id] = true;
                    $ln = $this->findMatchLine($content, $mr[0] ?? '');
                    $vulns[] = $this->makeVuln($id, $title, $sev, $desc, $fix, $source, $owasp, $cwe, $ln, $ln ? $this->buildSnippet($content, $ln) : null);
                }
            }
        }
        return $vulns;
    }

    // ═══════════════════════════════════════════════════════════════════
    // ── Mobile App Repo Detection
    // ═══════════════════════════════════════════════════════════════════

    private function detectMobileAppRepo(string $repoDir): array
    {
        $signals = []; $appType = null;
        $androidSignals = ['AndroidManifest.xml','build.gradle','build.gradle.kts','settings.gradle','gradlew','app/build.gradle','app/src/main/AndroidManifest.xml'];
        $iosSignals     = ['Podfile','Cartfile'];
        $flutterSignals = ['pubspec.yaml'];

        foreach ($androidSignals as $file) {
            if (file_exists($repoDir . '/' . $file)) { $signals[] = $file; $appType = $appType ?? 'android'; }
        }
        if ($this->findFileByExtension($repoDir, '.xcodeproj', 4) || $this->findFileByExtension($repoDir, '.xcworkspace', 4)) {
            $signals[] = 'Xcode project'; $appType = $appType ?? 'ios';
        }
        foreach ($iosSignals as $file) {
            if (file_exists($repoDir . '/' . $file)) { $signals[] = $file; $appType = $appType ?? 'ios'; }
        }
        foreach ($flutterSignals as $file) {
            if (file_exists($repoDir . '/' . $file)) { $signals[] = $file; $appType = $appType ?? 'flutter'; }
        }
        $packageJsonPath = $repoDir . '/package.json';
        if (file_exists($packageJsonPath)) {
            $pkg  = @json_decode(file_get_contents($packageJsonPath), true);
            $deps = array_merge($pkg['dependencies'] ?? [], $pkg['devDependencies'] ?? []);
            if (isset($deps['react-native'])) { $signals[] = 'react-native'; $appType = $appType ?? 'react_native'; }
        }
        if ($this->findFileByExtension($repoDir, '.swift', 6)) { $signals[] = 'Swift source files'; $appType = $appType ?? 'ios'; }
        if (empty($signals)) {
            if ($this->findFileByExtension($repoDir, '.kt', 4) || $this->findFileByExtension($repoDir, '.java', 4)) {
                $signals[] = 'Kotlin/Java source files'; $appType = $appType ?? 'android';
            }
        }
        $detected = empty($signals) ? $this->identifyNonMobileRepo($repoDir) : null;
        return ['is_mobile' => !empty($signals), 'app_type' => $appType, 'signals' => $signals, 'detected' => $detected];
    }

    private function findFileByExtension(string $dir, string $ext, int $maxDepth = 3, int $depth = 0): bool
    {
        if ($depth > $maxDepth || !is_dir($dir)) return false;
        $skipDirs = ['.git','node_modules','vendor','Pods','build','dist','.gradle'];
        try { $items = scandir($dir); } catch (\Throwable $e) { return false; }
        foreach ($items as $item) {
            if ($item === '.' || $item === '..') continue;
            $path = $dir . '/' . $item;
            if (is_dir($path)) {
                if (in_array($item, $skipDirs, true)) continue;
                if ($this->findFileByExtension($path, $ext, $maxDepth, $depth + 1)) return true;
            } elseif (str_ends_with(strtolower($item), $ext)) return true;
        }
        return false;
    }

    private function identifyNonMobileRepo(string $repoDir): string
    {
        if (file_exists($repoDir . '/package.json')) {
            $pkg  = @json_decode(file_get_contents($repoDir . '/package.json'), true);
            $deps = array_merge($pkg['dependencies'] ?? [], $pkg['devDependencies'] ?? []);
            if (isset($deps['next']))    return 'Next.js web application';
            if (isset($deps['react']))   return 'React web application';
            if (isset($deps['vue']))     return 'Vue.js web application';
            if (isset($deps['express'])) return 'Node.js/Express server';
            return 'Node.js/JavaScript project';
        }
        if (file_exists($repoDir . '/requirements.txt') || file_exists($repoDir . '/setup.py')) return 'Python project';
        if (file_exists($repoDir . '/composer.json')) return 'PHP/Composer project';
        if (file_exists($repoDir . '/go.mod'))        return 'Go project';
        if (file_exists($repoDir . '/pom.xml'))       return 'Java/Maven project (not Android)';
        return 'unknown project type';
    }

    // ─── Vuln builder ─────────────────────────────────────────────────

    private function makeVuln(string $id, string $title, string $severity, string $description, string $recommendation, string $file, string $owasp = '', string $cwe = '', ?int $lineNumber = null, ?string $codeSnippet = null): array
    {
        return [
            'vuln_id'        => $id,
            'title'          => $title,
            'name'           => $title,
            'severity'       => $severity,
            'category'       => 'Static Analysis',
            'owasp'          => $owasp,
            'owasp_title'    => $owasp,
            'description'    => $description,
            'recommendation' => $recommendation,
            'cve_id'         => null,
            'cwe_id'         => $cwe,
            'cvss_score'     => null,
            'reference_url'  => null,
            'file'           => $file,
            'file_path'      => $file,
            'files'          => [$file],
            'line_number'    => $lineNumber,
            'code_snippet'   => $codeSnippet,
            'count'          => 1,
            'source'         => 'deep_analysis',
            'github_url'     => null,
        ];
    }

    // ─── Pattern matching ─────────────────────────────────────────────

    private function compilePatterns(array $dbPatterns): array
    {
        $compiled = [];
        foreach ($dbPatterns as $vuln) {
            $raw     = preg_replace('/^\(\?i\)/', '', $vuln->pattern);
            $pattern = '~' . str_replace('~', '\~', $raw) . '~i';
            if (@preg_match($pattern, '') !== false) {
                $compiled[$vuln->vuln_id] = $pattern;
            } else {
                Log::warning("Bad regex skipped [{$vuln->vuln_id}]: {$vuln->pattern}");
            }
        }
        return $compiled;
    }

    private function matchPatterns(array $extractedTexts, array $dbPatterns, array $compiledPatterns): array
    {
        $patternIndex = [];
        foreach ($dbPatterns as $vuln) $patternIndex[$vuln->vuln_id] = $vuln;

        $matches = []; $seenPerFile = [];

        foreach ($extractedTexts as $textBlock) {
            $source  = $textBlock['source']  ?? 'unknown';
            $content = $textBlock['content'] ?? '';
            if (empty(trim($content))) continue;
            if ($this->isAssetSourcePath($source)) continue;

            foreach ($compiledPatterns as $vulnId => $pattern) {
                $fileKey = $vulnId . '_' . $source;
                if (isset($seenPerFile[$fileKey])) continue;

                if (@preg_match($pattern, $content, $matchResult)) {
                    $seenPerFile[$fileKey] = true;
                    $matchedText = $matchResult[0] ?? '';
                    $lineNumber  = $this->findMatchLine($content, $matchedText);
                    $snippet     = $lineNumber ? $this->buildSnippet($content, $lineNumber) : null;

                    if (isset($matches[$vulnId])) {
                        $matches[$vulnId]['count']++;
                        $matches[$vulnId]['files'][] = $source;
                    } else {
                        $vuln = $patternIndex[$vulnId];
                        $matches[$vulnId] = [
                            'vuln_id'        => $vuln->vuln_id,
                            'title'          => $vuln->title,
                            'name'           => $vuln->title,
                            'severity'       => $vuln->severity,
                            'category'       => $vuln->category,
                            'owasp'          => $vuln->owasp_category,
                            'owasp_title'    => $vuln->owasp_title,
                            'description'    => $vuln->description,
                            'recommendation' => $vuln->recommendation,
                            'cve_id'         => $vuln->cve_id,
                            'cwe_id'         => $vuln->cwe_id,
                            'cvss_score'     => $vuln->cvss_score,
                            'reference_url'  => $vuln->reference_url,
                            'file'           => $source,
                            'file_path'      => $source,
                            'files'          => [$source],
                            'line_number'    => $lineNumber,
                            'code_snippet'   => $snippet,
                            'count'          => 1,
                            'source'         => 'database',
                            'github_url'     => null,
                        ];
                    }
                }
            }
        }

        $order  = ['CRITICAL' => 0, 'HIGH' => 1, 'MEDIUM' => 2, 'LOW' => 3];
        $result = array_values($matches);
        usort($result, fn($a, $b) => ($order[$a['severity']] ?? 3) <=> ($order[$b['severity']] ?? 3));
        return $result;
    }

    private function findMatchLine(string $content, string $matchedText): ?int
    {
        if (empty($matchedText)) return null;
        $lines   = explode("\n", $content);
        $first30 = substr($matchedText, 0, 30);
        foreach ($lines as $index => $line) {
            if (str_contains($line, $matchedText) || str_contains($line, $first30)) return $index + 1;
        }
        $pos = strpos($content, substr($matchedText, 0, min(50, strlen($matchedText))));
        if ($pos === false) return null;
        return substr_count($content, "\n", 0, $pos) + 1;
    }

    private function buildSnippet(string $content, int $targetLine, int $context = 3): string
    {
        $lines     = explode("\n", $content);
        $total     = count($lines);
        $startLine = max(1, $targetLine - $context);
        $endLine   = min($total, $targetLine + $context);
        $snippet   = '';
        for ($i = $startLine; $i <= $endLine; $i++) {
            $lineContent = rtrim($lines[$i - 1]);
            if (strlen($lineContent) > 200) $lineContent = substr($lineContent, 0, 197) . '...';
            $lineNum = str_pad((string) $i, 4, ' ', STR_PAD_LEFT);
            $snippet .= ($i === $targetLine ? "▶ {$lineNum} | {$lineContent}\n" : "  {$lineNum} | {$lineContent}\n");
        }
        return rtrim($snippet);
    }

    // ─── Utilities ────────────────────────────────────────────────────

    private function findInnerDir(string $extractDir): ?string
    {
        $items = scandir($extractDir);
        $dirs  = array_filter($items, fn($i) => $i !== '.' && $i !== '..' && is_dir($extractDir . '/' . $i));
        $dirs  = array_values($dirs);
        return count($dirs) === 1 ? $extractDir . '/' . $dirs[0] : null;
    }

    private function dirSize(string $dir): int
    {
        $size = 0;
        $iter = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($dir, \FilesystemIterator::SKIP_DOTS));
        foreach ($iter as $file) { if ($file->isFile()) $size += $file->getSize(); }
        return $size;
    }

    private function cleanupTarget(string $target, ?string $cleanupDir): void
    {
        if (is_file($target)) @unlink($target);
        if ($cleanupDir && is_dir($cleanupDir)) $this->rmdir_recursive($cleanupDir);
    }

    private function rmdir_recursive(string $dir): void
    {
        $iter = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($dir, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST);
        foreach ($iter as $file) { $file->isDir() ? rmdir($file->getRealPath()) : unlink($file->getRealPath()); }
        rmdir($dir);
    }

    private function failScan(Scan $scan, string $reason): void
    {
        @unlink($this->fullPath);
        $scan->update(['status' => 'failed']);
        Log::error("Job: scan failed", ['scan_id' => $this->scanId, 'reason' => $reason]);
        try { if ($scan->user && $scan->user->email) $this->sendScanEmail($scan, false); } catch (\Throwable $ignored) {}
    }

    private function failScanWithMessage(Scan $scan, string $userMessage): void
    {
        $scan->update(['status' => 'failed', 'results' => ['error_message' => $userMessage]]);
        Log::error("Job: scan rejected", ['scan_id' => $this->scanId, 'reason' => $userMessage]);
        try { if ($scan->user && $scan->user->email) $this->sendScanEmail($scan, false); } catch (\Throwable $ignored) {}
    }

    private function isLfsPointerUrl(string $url): bool
    {
        $buffer = '';
        $ch = curl_init($url);
        curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => false, CURLOPT_FOLLOWLOCATION => true, CURLOPT_MAXREDIRS => 5, CURLOPT_TIMEOUT => 30, CURLOPT_USERAGENT => 'VulnScanner/1.0', CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_WRITEFUNCTION => function ($ch, $data) use (&$buffer) { $buffer .= $data; return (strlen($buffer) >= 300) ? -1 : strlen($data); },
        ]);
        curl_exec($ch); curl_close($ch);
        return str_starts_with(trim($buffer), 'version https://git-lfs.github.com');
    }

    private function isValidMobileFile(string $path): bool
    {
        if (!file_exists($path) || filesize($path) < 4) return false;
        $fh = fopen($path, 'rb'); $magic = fread($fh, 4); fclose($fh);
        return $magic === "PK\x03\x04";
    }

    private function extractJsonFromOutput(string $output): ?array
    {
        if (empty($output)) return null;
        $decoded = json_decode($output, true);
        if ($decoded !== null) return $decoded;
        $lines = array_reverse(explode("\n", $output));
        foreach ($lines as $line) {
            $line = trim($line);
            if (!$line || $line[0] !== '{') continue;
            $decoded = json_decode($line, true);
            if ($decoded !== null) return $decoded;
        }
        return null;
    }

    private function curlFetchFull(string $url, int $timeout = 30): string|false
    {
        $ch = curl_init($url);
        curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_FOLLOWLOCATION => true, CURLOPT_MAXREDIRS => 5, CURLOPT_TIMEOUT => $timeout, CURLOPT_USERAGENT => 'VulnScanner/1.0', CURLOPT_SSL_VERIFYPEER => true]);
        $result = curl_exec($ch); $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE); curl_close($ch);
        return ($result !== false && $httpCode === 200) ? $result : false;
    }

    private function curlStreamToDisk(string $url, string $destPath, int $timeout = 600): bool
    {
        $fp = @fopen($destPath, 'wb');
        if (!$fp) return false;
        $token   = config('services.github.token');
        $headers = ['User-Agent: VulnScanner/1.0'];
        if ($token && (str_contains($url, 'github.com') || str_contains($url, 'githubusercontent.com'))) {
            $headers[] = "Authorization: Bearer {$token}";
        }
        $ch = curl_init($url);
        curl_setopt_array($ch, [CURLOPT_FILE => $fp, CURLOPT_FOLLOWLOCATION => true, CURLOPT_MAXREDIRS => 10, CURLOPT_TIMEOUT => $timeout, CURLOPT_CONNECTTIMEOUT => 30, CURLOPT_USERAGENT => 'VulnScanner/1.0', CURLOPT_HTTPHEADER => $headers, CURLOPT_SSL_VERIFYPEER => true, CURLOPT_FAILONERROR => true, CURLOPT_BUFFERSIZE => 1024 * 1024]);
        $ok = curl_exec($ch); $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE); curl_close($ch); fclose($fp);
        if (!$ok || $httpCode >= 400) { @unlink($destPath); return false; }
        return true;
    }

    private function resolveLfsDownloadUrl(string $owner, string $repo, string $ref, string $oid, int $size): ?string
    {
        $batchUrl = "https://github.com/{$owner}/{$repo}.git/info/lfs/objects/batch";
        $payload  = json_encode(['operation' => 'download', 'transfers' => ['basic'], 'objects' => [['oid' => $oid, 'size' => $size]], 'ref' => ['name' => "refs/heads/{$ref}"]]);
        $ch = curl_init($batchUrl);
        curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_POST => true, CURLOPT_POSTFIELDS => $payload, CURLOPT_HTTPHEADER => ['Content-Type: application/vnd.git-lfs+json', 'Accept: application/vnd.git-lfs+json', 'User-Agent: VulnScanner/1.0'], CURLOPT_TIMEOUT => 30, CURLOPT_SSL_VERIFYPEER => true]);
        $response = curl_exec($ch); $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE); curl_close($ch);
        if (!$response || $httpCode !== 200) return null;
        $data = json_decode($response, true);
        return $data['objects'][0]['actions']['download']['href'] ?? null;
    }

    private function sendScanEmail(Scan $scan, bool $success, string $riskLevel = 'LOW', int $vulnCount = 0): void
    {
        if (!$scan->user || !$scan->user->email) return;
        Mail::to($scan->user->email)->send(new ScanCompleteMail($scan->user->name, $scan->app_name ?? $scan->filename, $success, $riskLevel, $vulnCount));
    }
}