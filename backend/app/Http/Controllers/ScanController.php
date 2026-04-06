<?php

namespace App\Http\Controllers;

use App\Models\Scan;
use App\Jobs\ProcessScan;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Str;

class ScanController extends Controller
{
    const MAX_FILE_SIZE_MB = 600;
    const MAX_FILE_SIZE_KB = self::MAX_FILE_SIZE_MB * 1024;

    // ─── Upload via File ───────────────────────────────────────────────
    public function upload(Request $request)
    {
        $request->validate([
            'file'            => 'required|file|max:' . self::MAX_FILE_SIZE_KB,
            'github_repo_url' => 'nullable|url',
        ], [
            'file.max' => 'File size exceeds the ' . self::MAX_FILE_SIZE_MB . 'MB limit.',
        ]);

        $user            = $request->user();
        $file            = $request->file('file');
        $githubRepoUrl   = $request->input('github_repo_url');
        $githubBranch    = 'main';
        $githubRepoUrlRaw = $request->input('github_repo_url');

        if ($githubRepoUrlRaw && preg_match('|github\.com/([^/]+)/([^/?#]+)|', $githubRepoUrlRaw, $gm)) {
            $ghToken   = config('services.github.token');
            $ghHeaders = ['User-Agent: VulnScanner/1.0', 'Accept: application/vnd.github+json'];
            if ($ghToken) $ghHeaders[] = "Authorization: Bearer {$ghToken}";
            $ghCh = curl_init("https://api.github.com/repos/{$gm[1]}/{$gm[2]}");
            curl_setopt_array($ghCh, [CURLOPT_RETURNTRANSFER=>true,CURLOPT_TIMEOUT=>10,CURLOPT_HTTPHEADER=>$ghHeaders,CURLOPT_SSL_VERIFYPEER=>true]);
            $ghBody = curl_exec($ghCh);
            $ghCode = curl_getinfo($ghCh, CURLINFO_HTTP_CODE);
            curl_close($ghCh);
            if ($ghBody && $ghCode === 200) {
                $ghInfo = json_decode($ghBody, true);
                $githubBranch = $ghInfo['default_branch'] ?? 'main';
            }
        }

        $ext = strtolower($file->getClientOriginalExtension());
        if (!in_array($ext, ['apk', 'ipa'])) {
            return response()->json(['error' => 'Only .apk and .ipa files are supported'], 400);
        }

        $originalName = $file->getClientOriginalName();
        $fileSize     = $file->getSize();

        if ($fileSize > self::MAX_FILE_SIZE_MB * 1024 * 1024) {
            return response()->json([
                'error' => 'File size exceeds the ' . self::MAX_FILE_SIZE_MB . 'MB limit.',
            ], 422);
        }

        if ($githubRepoUrl) {
            if (preg_match('|/tree/([^/?#]+)|', $githubRepoUrl, $bm)) {
                $githubBranch  = $bm[1];
                $githubRepoUrl = preg_replace('|/tree/[^/?#]+.*$|', '', $githubRepoUrl);
            }
            $githubRepoUrl = rtrim($githubRepoUrl, '/');
        }

        $storedName  = Str::uuid()->toString() . '_' . $originalName;
        $destination = storage_path('app/scans');
        $file->move($destination, $storedName);
        $fullPath = $destination . '/' . $storedName;

        if (!file_exists($fullPath)) {
            return response()->json(['error' => 'File could not be saved to disk'], 500);
        }

        Log::info("APK saved", [
            'path'            => $fullPath,
            'size'            => $fileSize,
            'github_repo_url' => $githubRepoUrl,
            'github_branch'   => $githubBranch,
        ]);

        $scan = Scan::create([
            'user_id'               => $user->id,
            'filename'              => $originalName,
            'app_name'              => $originalName,
            'file_size'             => $fileSize,
            'status'                => 'processing',
            'scan_type'             => $ext,
            'github_repo_url'       => $githubRepoUrl,
            'github_branch'         => $githubBranch,
            'risk_score'            => 0,
            'risk_level'            => 'LOW',
            'total_vulnerabilities' => 0,
            'vulnerabilities_count' => 0,
            'results'               => [],
        ]);

        ProcessScan::dispatch($scan->id, $fullPath);

        return response()->json([
            'scan_id'         => $scan->id,
            'status'          => 'processing',
            'message'         => 'Scan started. Poll /scan/' . $scan->id . ' for results.',
            'github_repo_url' => $githubRepoUrl,
            'github_branch'   => $githubBranch,
            'record'          => $scan,
        ]);
    }

    // ─── Validate GitHub repo URL against APK package name ────────────
    public function validateRepo(Request $request)
    {
        $request->validate([
            'github_repo_url' => 'required|url',
            'package_name'    => 'nullable|string',
        ]);

        $repoUrl     = rtrim($request->input('github_repo_url'), '/');
        $packageName = $request->input('package_name');

        if (!preg_match('|github\.com/([^/]+)/([^/?#]+)|', $repoUrl, $m)) {
            return response()->json([
                'valid'   => false,
                'warning' => 'Invalid GitHub repository URL.',
            ]);
        }

        $owner   = $m[1];
        $repo    = $m[2];
        $token   = config('services.github.token');
        $headers = ['User-Agent: VulnScanner/1.0', 'Accept: application/vnd.github+json'];
        if ($token) $headers[] = "Authorization: Bearer {$token}";

        $repoInfo = $this->githubApiGet("https://api.github.com/repos/{$owner}/{$repo}", $headers);
        if (!$repoInfo) {
            return response()->json([
                'valid'   => false,
                'warning' => "Repository \"{$owner}/{$repo}\" not found or is private.",
            ]);
        }

        $defaultBranch = $repoInfo['default_branch'] ?? 'main';
        $match         = true;
        $warning       = null;

        if ($packageName) {
            $searchUrl    = "https://api.github.com/search/code?q={$packageName}+repo:{$owner}/{$repo}";
            $searchResult = $this->githubApiGet($searchUrl, $headers);
            $found        = ($searchResult['total_count'] ?? 0) > 0;

            if (!$found) {
                $match   = false;
                $warning = "Package name \"{$packageName}\" was not found in this repository. " .
                           "Make sure you linked the correct repo for this APK.";
            }
        }

        return response()->json([
            'valid'          => true,
            'match'          => $match,
            'warning'        => $warning,
            'owner'          => $owner,
            'repo'           => $repo,
            'default_branch' => $defaultBranch,
        ]);
    }

    // ─── Update repo URL for existing scan ────────────────────────────
    public function updateRepo(Request $request, $id)
    {
        $request->validate([
            'github_repo_url' => 'required|url',
            'github_branch'   => 'nullable|string',
        ]);

        $user = $request->user();
        $scan = Scan::findOrFail($id);

        if ($scan->user_id !== $user->id) {
            return response()->json(['error' => 'Unauthorized'], 403);
        }

        $repoUrl = rtrim($request->input('github_repo_url'), '/');
        $branch  = $request->input('github_branch', 'main');

        if (preg_match('|/tree/([^/?#]+)|', $repoUrl, $bm)) {
            $branch  = $bm[1];
            $repoUrl = preg_replace('|/tree/[^/?#]+.*$|', '', $repoUrl);
        }

        $scan->update([
            'github_repo_url' => $repoUrl,
            'github_branch'   => $branch,
        ]);

        if ($scan->results && isset($scan->results['vulnerabilities'])) {
            $results                    = $scan->results;
            $results['vulnerabilities'] = $this->attachGithubUrls(
                $results['vulnerabilities'],
                $repoUrl,
                $branch
            );
            $results['github_repo_url'] = $repoUrl;
            $results['github_branch']   = $branch;
            $scan->update(['results' => $results]);
        }

        return response()->json([
            'message'         => 'Repository linked successfully.',
            'github_repo_url' => $repoUrl,
            'github_branch'   => $branch,
        ]);
    }

    // ─── Attach GitHub URLs to vulnerabilities ─────────────────────────
    private function attachGithubUrls(array $vulnerabilities, string $repoUrl, string $branch): array
    {
        // Returns grouped format: ['lowercaseBasenameNoExt' => ['path/To/File.kt', ...]]
        // IDENTICAL to ProcessScan::fetchRepoFileList()
        $repoFiles = $this->fetchRepoFileList($repoUrl, $branch);

        Log::info("attachGithubUrls: fetched repo file tree", [
            'repoUrl'         => $repoUrl,
            'branch'          => $branch,
            'unique_basenames' => count($repoFiles),
        ]);

        foreach ($vulnerabilities as &$vuln) {
            $filePath   = $vuln['file_path'] ?? $vuln['file'] ?? '';
            $lineNumber = $vuln['line_number'] ?? null;

            if (empty($filePath)) continue;

            $githubPath = $this->convertToGithubPath($filePath, $repoFiles);
            if (!$githubPath) continue;

            $url = "{$repoUrl}/blob/{$branch}/{$githubPath}";
            if ($lineNumber) $url .= "#L{$lineNumber}";
            $vuln['github_url'] = $url;
        }
        unset($vuln);

        return $vulnerabilities;
    }

    // ─── Fetch repo file tree — IDENTICAL to ProcessScan::fetchRepoFileList() ───
    // Returns: [ 'lowercaseFilenameNoExt' => ['path/To/File.kt', ...], ... ]
    private function fetchRepoFileList(string $repoUrl, string $branch): array
    {
        if (empty($repoUrl)) return [];

        if (!preg_match('|github\.com/([^/]+)/([^/]+)|', $repoUrl, $m)) return [];
        $owner = $m[1];
        $repo  = rtrim($m[2], '/');

        $token   = config('services.github.token');
        $headers = ['User-Agent: VulnScanner/1.0', 'Accept: application/vnd.github+json'];
        if ($token) $headers[] = "Authorization: Bearer {$token}";

        $url  = "https://api.github.com/repos/{$owner}/{$repo}/git/trees/{$branch}?recursive=1";
        $data = $this->githubApiGet($url, $headers);

        if (!$data || empty($data['tree'])) {
            Log::warning("fetchRepoFileList: empty tree", ['url' => $url]);
            return [];
        }

        $files = [];
        foreach ($data['tree'] as $item) {
            if (($item['type'] ?? '') !== 'blob') continue;
            $path          = $item['path'];
            $basenameNoExt = strtolower(pathinfo($path, PATHINFO_FILENAME));
            $files[$basenameNoExt][] = $path;  // ← grouped by basename, same as ProcessScan.php
        }

        Log::info("fetchRepoFileList: indexed", ['unique_basenames' => count($files)]);
        return $files;
    }

    // ─── Convert scanner path → GitHub path — IDENTICAL to ProcessScan::convertToGithubPath() ───
    private function convertToGithubPath(string $filePath, array $repoFiles = []): ?string
    {
        if (empty($filePath)) return null;

        $path = preg_replace('|^repo/|', '', $filePath);

        if (preg_match('|^jadx/sources/(.+)$|', $path, $m)) {
            $path = 'app/src/main/java/' . $m[1];

        } elseif (preg_match('|^jadx/resources/(.+)$|', $path, $m)) {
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
            // Used when "Update Repo" is clicked on an existing scan.
            // Without this, updateRepo() → attachGithubUrls() → convertToGithubPath()
            // returns bare "AndroidManifest.xml" → 404.
            $path = 'app/src/main/AndroidManifest.xml';
 
        } elseif (preg_match('/network.?security.?config/i', basename($path)) && str_ends_with(strtolower($path), '.xml')) {
            $path = 'app/src/main/res/xml/network_security_config.xml';
        }
 

        $filename      = basename($path);
        $basenameNoExt = strtolower(pathinfo($filename, PATHINFO_FILENAME));

        // ── Match against grouped repo file tree ──────────────────────
        if (!empty($repoFiles) && isset($repoFiles[$basenameNoExt])) {
            $candidates = $repoFiles[$basenameNoExt];

            if (count($candidates) === 1) return $candidates[0];

            // Exact path match (case-insensitive)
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

        // No match in repo tree — fall through to direct path (do NOT return null)
        if (str_ends_with($path, '.java')) {
            $path = substr($path, 0, -5) . '.kt';
        }

        return $path;
    }

    // ─── GitHub API GET helper ─────────────────────────────────────────
    private function githubApiGet(string $url, array $headers): ?array
    {
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_FOLLOWLOCATION => true,
            CURLOPT_MAXREDIRS      => 3,
            CURLOPT_TIMEOUT        => 15,
            CURLOPT_HTTPHEADER     => $headers,
            CURLOPT_SSL_VERIFYPEER => true,
        ]);

        $body     = curl_exec($ch);
        $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);

        if (!$body || $httpCode !== 200) return null;
        $data = json_decode($body, true);
        return is_array($data) ? $data : null;
    }

    // ─── Upload via GitHub URL ─────────────────────────────────────────
    public function uploadFromGithub(Request $request)
    {
        $request->validate([
            'github_url'      => 'required|url',
            'github_repo_url' => 'nullable|url',
        ]);

        $user          = $request->user();
        $githubUrl     = trim($request->input('github_url'));
        $githubRepoUrl = $request->input('github_repo_url');

        $rawUrl = $this->resolveGithubRawUrl($githubUrl);
        if ($rawUrl) {
            $ext = strtolower(pathinfo(parse_url($rawUrl, PHP_URL_PATH), PATHINFO_EXTENSION));
            if (!in_array($ext, ['apk', 'ipa'])) {
                return response()->json(['error' => 'URL must point to an .apk or .ipa file'], 400);
            }
            return $this->dispatchFileScan($user, $rawUrl, $githubUrl, $githubRepoUrl);
        }

        if ($this->isRepoUrl($githubUrl)) {
            return $this->dispatchRepoScan($user, $githubUrl);
        }

        $discoveredUrl = $this->discoverApkFromRepo($githubUrl);
        if ($discoveredUrl) {
            return $this->dispatchFileScan($user, $discoveredUrl, $githubUrl, $githubRepoUrl);
        }

        if (str_contains($githubUrl, 'github.com')) {
            return $this->dispatchRepoScan($user, $githubUrl);
        }

        return response()->json([
            'error' => 'Invalid GitHub URL. Please provide a repository URL or a direct .apk/.ipa link.',
        ], 400);
    }

    // ─── Dispatch a direct APK/IPA file scan ──────────────────────────
    private function dispatchFileScan($user, string $rawUrl, string $originalUrl, ?string $githubRepoUrl = null): \Illuminate\Http\JsonResponse
    {
        $originalName = basename(parse_url($rawUrl, PHP_URL_PATH));
        $githubBranch = 'main';

        if ($githubRepoUrl) {
            if (preg_match('|/tree/([^/?#]+)|', $githubRepoUrl, $bm)) {
                $githubBranch  = $bm[1];
                $githubRepoUrl = preg_replace('|/tree/[^/?#]+.*$|', '', $githubRepoUrl);
            }
            $githubRepoUrl = rtrim($githubRepoUrl, '/');
        }

        $scan = Scan::create([
            'user_id'               => $user->id,
            'filename'              => $originalName,
            'app_name'              => $originalName,
            'file_size'             => 0,
            'status'                => 'pending',
            'github_repo_url'       => $githubRepoUrl,
            'github_branch'         => $githubBranch,
            'risk_score'            => 0,
            'risk_level'            => 'LOW',
            'total_vulnerabilities' => 0,
            'vulnerabilities_count' => 0,
            'results'               => [],
        ]);

        ProcessScan::dispatchFromGithub($scan->id, $rawUrl);

        return response()->json([
            'scan_id'         => $scan->id,
            'scan_type'       => 'file',
            'status'          => 'pending',
            'message'         => 'Download started in background. Poll /scan/' . $scan->id . ' for results.',
            'filename'        => $originalName,
            'github_repo_url' => $githubRepoUrl,
            'record'          => $scan,
        ]);
    }

    // ─── Dispatch a repository source code scan ────────────────────────
    private function dispatchRepoScan($user, string $githubUrl): \Illuminate\Http\JsonResponse
    {
        if (!preg_match('|github\.com/([^/]+)/([^/?#]+)|', $githubUrl, $m)) {
            return response()->json(['error' => 'Invalid GitHub repository URL.'], 400);
        }

        $owner  = $m[1];
        $repo   = rtrim($m[2], '/');
        $branch = null;

        if (preg_match('|/tree/([^/?#]+)|', $githubUrl, $bm)) {
            $branch = $bm[1];
        }

        if (!$branch) {
            $token   = config('services.github.token');
            $headers = ['User-Agent: VulnScanner/1.0', 'Accept: application/vnd.github+json'];
            if ($token) $headers[] = "Authorization: Bearer {$token}";
            $repoInfo = $this->githubApiGet("https://api.github.com/repos/{$owner}/{$repo}", $headers);
            $branch   = $repoInfo['default_branch'] ?? 'main';
        }

        $zipUrl       = "https://github.com/{$owner}/{$repo}/archive/refs/heads/{$branch}.zip";
        $repoName     = "{$owner}/{$repo}";
        $scanName     = "{$repo}@{$branch}";
        $cleanRepoUrl = "https://github.com/{$owner}/{$repo}";

        $scan = Scan::create([
            'user_id'               => $user->id,
            'filename'              => $scanName,
            'app_name'              => $repoName,
            'file_size'             => 0,
            'status'                => 'pending',
            'scan_type'             => 'repo',
            'github_repo_url'       => $cleanRepoUrl,
            'github_branch'         => $branch,
            'risk_score'            => 0,
            'risk_level'            => 'LOW',
            'total_vulnerabilities' => 0,
            'vulnerabilities_count' => 0,
            'results'               => [],
        ]);

        ProcessScan::dispatchFromGithubRepo($scan->id, $zipUrl, $repoName);

        return response()->json([
            'scan_id'         => $scan->id,
            'scan_type'       => 'repo',
            'status'          => 'pending',
            'message'         => 'Repository download started. Poll /scan/' . $scan->id . ' for results.',
            'filename'        => $scanName,
            'github_repo_url' => $cleanRepoUrl,
            'record'          => $scan,
        ]);
    }

    public function uploadFromGithubRepo(Request $request)
    {
        return $this->uploadFromGithub($request);
    }

    private function isRepoUrl(string $url): bool
    {
        $lower = strtolower($url);
        if (str_ends_with($lower, '.apk') || str_ends_with($lower, '.ipa')) return false;
        return (bool) preg_match('|^https?://github\.com/[^/]+/[^/]+(/tree/[^/?#]*)?/?$|i', $url);
    }

    private function resolveGithubRawUrl(string $url): ?string
    {
        $lower = strtolower($url);
        if (str_contains($url, 'raw.githubusercontent.com')) return $url;
        if (preg_match('|github\.com/[^/]+/[^/]+/releases/download/|', $url)) {
            if (str_ends_with($lower, '.apk') || str_ends_with($lower, '.ipa')) return $url;
        }
        if (preg_match('|github\.com/([^/]+)/([^/]+)/blob/(.+)$|', $url, $m)) {
            if (str_ends_with($lower, '.apk') || str_ends_with($lower, '.ipa')) {
                return "https://raw.githubusercontent.com/{$m[1]}/{$m[2]}/{$m[3]}";
            }
        }
        if (preg_match('|github\.com/([^/]+)/([^/]+)/raw/(.+)$|', $url, $m)) {
            if (str_ends_with($lower, '.apk') || str_ends_with($lower, '.ipa')) {
                return "https://raw.githubusercontent.com/{$m[1]}/{$m[2]}/{$m[3]}";
            }
        }
        return null;
    }

    private function discoverApkFromRepo(string $repoUrl): ?string
    {
        if (!preg_match('|github\.com/([^/]+)/([^/?#]+)|', $repoUrl, $m)) return null;
        $owner   = $m[1];
        $repo    = rtrim($m[2], '/');
        $token   = config('services.github.token');
        $headers = ['User-Agent: VulnScanner/1.0', 'Accept: application/vnd.github+json'];
        if ($token) $headers[] = "Authorization: Bearer {$token}";

        $release = $this->githubApiGet("https://api.github.com/repos/{$owner}/{$repo}/releases/latest", $headers);
        if ($release && !empty($release['assets'])) {
            foreach ($release['assets'] as $asset) {
                $ext = strtolower(pathinfo($asset['name'], PATHINFO_EXTENSION));
                if (in_array($ext, ['apk', 'ipa'])) return $asset['browser_download_url'];
            }
        }

        $repoInfo      = $this->githubApiGet("https://api.github.com/repos/{$owner}/{$repo}", $headers);
        $defaultBranch = $repoInfo['default_branch'] ?? 'main';
        $searchDirs    = ['', 'app', 'build', 'dist', 'release', 'out', 'output', 'apk', 'bin'];

        foreach ($searchDirs as $dir) {
            $contentsUrl = "https://api.github.com/repos/{$owner}/{$repo}/contents" .
                ($dir ? "/{$dir}" : '') . "?ref={$defaultBranch}";
            $contents    = $this->githubApiGet($contentsUrl, $headers);
            if (!$contents || !is_array($contents)) continue;
            foreach ($contents as $item) {
                if (($item['type'] ?? '') !== 'file') continue;
                $ext = strtolower(pathinfo($item['name'], PATHINFO_EXTENSION));
                if (!in_array($ext, ['apk', 'ipa'])) continue;
                return $item['download_url'] ??
                    "https://raw.githubusercontent.com/{$owner}/{$repo}/{$defaultBranch}/" .
                    ltrim(($dir ? "{$dir}/" : '') . $item['name'], '/');
            }
        }

        return null;
    }

    public function history(Request $request)
    {
        $scans = Scan::where('user_id', $request->user()->id)
            ->orderBy('created_at', 'desc')
            ->get();
        return response()->json(['data' => $scans]);
    }

    public function show(Request $request, $id)
    {
        $user = $request->user();
        $scan = Scan::findOrFail($id);
        if (!$user->isAdmin() && $scan->user_id !== $user->id) {
            return response()->json(['error' => 'Unauthorized'], 403);
        }
        return response()->json(['data' => $scan->results, 'record' => $scan]);
    }

    public function cancel(Request $request, $id)
    {
        $user = $request->user();
        $scan = \App\Models\Scan::findOrFail($id);
        if (!$user->isAdmin() && $scan->user_id !== $user->id) {
            return response()->json(['error' => 'Unauthorized'], 403);
        }

        $scan->update(['status' => 'failed', 'progress' => 0]);

        $pid = shell_exec("pgrep -f 'scan_id={$id}' 2>/dev/null");
        if (!empty(trim($pid ?? ''))) {
            shell_exec("kill -9 " . trim($pid) . " 2>/dev/null");
        }
        shell_exec("pkill -f 'scan_{$id}' 2>/dev/null");

        return response()->json(['message' => 'Scan cancelled']);
    }

    public function destroy(Request $request, $id)
    {
        $user = $request->user();
        $scan = Scan::findOrFail($id);
        if (!$user->isAdmin() && $scan->user_id !== $user->id) {
            return response()->json(['error' => 'Unauthorized'], 403);
        }
        $scan->delete();
        return response()->json(['message' => 'Scan deleted']);
    }
}