<?php

namespace App\Http\Controllers;

use App\Models\User;
use App\Models\Scan;
use Illuminate\Http\Request;

class AdminController extends Controller
{
    // ─── GET /admin/users?page=1 ─────────────────────────────────
    //
    // Returns each user WITH their scan statistics attached.
    // Uses 3 aggregate queries total (not N+1) so it stays fast
    // regardless of how many users exist.
    //
    public function users(Request $request)
    {
        // 1️⃣  Paginate users with Eloquent withCount for each risk bucket
        $users = User::withCount([
            'scans as total_scans',
            'scans as completed_scans' => fn($q) => $q->where('status', 'completed'),
            'scans as active_scans'    => fn($q) => $q->whereIn('status', [
                'pending', 'queued', 'uploading', 'processing',
                'uploaded', 'running', 'scanning',
            ]),
            'scans as critical_scans'  => fn($q) => $q->where('risk_level', 'CRITICAL'),
            'scans as high_scans'      => fn($q) => $q->where('risk_level', 'HIGH'),
            'scans as medium_scans'    => fn($q) => $q->where('risk_level', 'MEDIUM'),
            'scans as low_scans'       => fn($q) => $q->where('risk_level', 'LOW'),
        ])
        ->orderBy('created_at', 'desc')
        ->paginate(20);

        // 2️⃣  Collect IDs for the current page only
        $userIds = $users->pluck('id');

        // 3️⃣  Two aggregate queries for the whole page at once
        $vulnSums = Scan::whereIn('user_id', $userIds)
            ->selectRaw('user_id, SUM(total_vulnerabilities) as total_vulns')
            ->groupBy('user_id')
            ->pluck('total_vulns', 'user_id');

        $latestScans = Scan::whereIn('user_id', $userIds)
            ->selectRaw('user_id, MAX(created_at) as latest_scan')
            ->groupBy('user_id')
            ->pluck('latest_scan', 'user_id');

        // 4️⃣  Attach aggregates to each user object
        $users->getCollection()->transform(function ($user) use ($vulnSums, $latestScans) {
            $user->total_vulns  = (int) ($vulnSums[$user->id]   ?? 0);
            $user->latest_scan  = $latestScans[$user->id]       ?? null;
            return $user;
        });

        return response()->json($users);
    }

    // ─── DELETE /admin/users/{id} ─────────────────────────────────
    public function deleteUser($id)
    {
        $user = User::findOrFail($id);

        if ($user->id === auth()->id()) {
            return response()->json(['message' => 'You cannot delete your own account.'], 403);
        }

        if ($user->role === 'admin') {
            return response()->json(['message' => 'Cannot delete another admin account.'], 403);
        }

        Scan::where('user_id', $id)->delete();
        $user->delete();

        return response()->json(['message' => 'User and all associated scans deleted successfully.']);
    }

    // ─── GET /admin/stats ─────────────────────────────────────────
    public function stats(Request $request)
    {
        $totalUsers     = User::count();
        $totalScans     = Scan::count();
        $completedScans = Scan::where('status', 'completed')->count();
        $failedScans    = Scan::where('status', 'failed')->count();
        $pendingScans   = Scan::whereIn('status', [
            'pending', 'queued', 'uploading', 'processing',
            'uploaded', 'running', 'scanning',
        ])->count();

        // Risk-level counts (used by AdminPanel & AdminDashboard)
        $criticalScans = Scan::where('risk_level', 'CRITICAL')->count();
        $highScans     = Scan::where('risk_level', 'HIGH')->count();
        $mediumScans   = Scan::where('risk_level', 'MEDIUM')->count();
        $lowScans      = Scan::where('risk_level', 'LOW')->count();

        $totalVulns = Scan::sum('total_vulnerabilities');

        // Scans per day for last 7 days (used by future charts)
        $scansPerDay = Scan::selectRaw('DATE(created_at) as date, COUNT(*) as count')
            ->where('created_at', '>=', now()->subDays(7))
            ->groupBy('date')
            ->orderBy('date')
            ->get();

        return response()->json([
            // ── aggregates ──────────────────────────────────────
            'total_users'           => $totalUsers,
            'total_scans'           => $totalScans,
            'total_vulnerabilities' => (int) $totalVulns,

            // ── scan status breakdown ───────────────────────────
            'completed_scans'       => $completedScans,
            'failed_scans'          => $failedScans,
            'pending_scans'         => $pendingScans,

            // ── risk-level breakdown ────────────────────────────
            // Keys match what AdminDashboard, AdminPanel, and AdminUsers expect
            'critical_scans'        => $criticalScans,   // AdminDashboard uses this
            'high_scans'            => $highScans,
            'medium_scans'          => $mediumScans,
            'low_scans'             => $lowScans,

            // Aliases kept for AdminPanel.js compatibility
            'critical_risk_scans'   => $criticalScans,
            'high_risk_scans'       => $highScans,

            // ── time series ─────────────────────────────────────
            'scans_per_day'         => $scansPerDay,
        ]);
    }

    // ─── GET /admin/scans?page=1 ──────────────────────────────────
    public function allScans(Request $request)
    {
        $scans = Scan::with('user')
            ->orderBy('created_at', 'desc')
            ->paginate(20);

        $scans->getCollection()->transform(
            fn($scan) => $this->formatScan($scan)
        );

        return response()->json($scans);
    }

    // ─── GET /admin/users/{userId}/scans ──────────────────────────
    // Uses get() (not paginate) so the admin sees ALL scans for a user,
    // matching what the user sees in their own Scan History page.
    public function userScans($userId)
    {
        $user = User::findOrFail($userId);

        $scans = Scan::with('user')
            ->where('user_id', $userId)
            ->orderBy('created_at', 'desc')
            ->get()
            ->map(fn($scan) => $this->formatScan($scan));

        return response()->json([
            'user' => $user,
            'data' => $scans,   // plain array, not paginator
        ]);
    }

    // ─── GET /admin/scans/{id} ────────────────────────────────────
    public function scanShow($id)
    {
        $scan = Scan::with('user')->findOrFail($id);

        return response()->json([
            'data' => $this->formatScan($scan, true),
        ]);
    }

    // ─── DELETE /admin/scans/{id} ─────────────────────────────────
    public function deleteScan($id)
    {
        $scan = Scan::findOrFail($id);
        $scan->delete();

        return response()->json(['message' => 'Scan deleted successfully.']);
    }

    // ─── Helper: decode results and format scan ───────────────────
    private function formatScan(Scan $scan, bool $includeVulnerabilities = false): array
    {
        $results = $scan->results;
        if (is_string($results)) {
            $results = json_decode($results, true) ?? [];
        }
        if (!is_array($results)) {
            $results = [];
        }

        $vulns = [];
        if ($includeVulnerabilities) {
            $vulns = $results['vulnerabilities'] ?? [];
        }

        $vulnCount = $scan->total_vulnerabilities ?? count($results['vulnerabilities'] ?? []);
        $appName   = $scan->app_name ?? $results['file_info']['name'] ?? $scan->filename;

        $formatted = [
            'id'                    => $scan->id,
            'filename'              => $scan->filename,
            'app_name'              => $appName,
            'file_size'             => $scan->file_size,
            'status'                => $scan->status,
            'risk_score'            => $scan->risk_score,
            'risk_level'            => $scan->risk_level,
            'vulnerabilities_count' => $vulnCount,
            'total_vulnerabilities' => $vulnCount,
            'severity_counts'       => $results['severity_counts'] ?? null,
            'created_at'            => $scan->created_at,
            'updated_at'            => $scan->updated_at,
            'user'                  => $scan->user ? [
                'id'         => $scan->user->id,
                'name'       => $scan->user->name,
                'email'      => $scan->user->email,
                'role'       => $scan->user->role,
                'created_at' => $scan->user->created_at,
            ] : null,
        ];

        if ($includeVulnerabilities) {
            $formatted['vulnerabilities'] = $vulns;
        }

        return $formatted;
    }
}