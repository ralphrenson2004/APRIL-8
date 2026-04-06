<?php

namespace App\Http\Controllers;

use App\Models\Notification;
use Illuminate\Http\Request;

class NotificationController extends Controller
{
    // ─── GET /notifications ───────────────────────────────────────
    // Returns latest 60 notifications (all users see the same feed)
    public function index()
    {
        $items = Notification::orderBy('created_at', 'desc')
            ->limit(60)
            ->get()
            ->map(fn($n) => [
                'id'         => $n->id,
                'type'       => $n->type,
                'title'      => $n->title,
                'detail'     => $n->detail,
                'risk_level' => $n->risk_level,
                'vuln_count' => $n->vuln_count,
                'start_time' => $n->start_time?->toISOString(),
                'end_time'   => $n->end_time?->toISOString(),
                'ts'         => $n->created_at->toISOString(),
                'user_id'    => $n->user_id,
            ]);

        return response()->json(['data' => $items]);
    }

    // ─── POST /notifications ──────────────────────────────────────
    // Called by frontend to push a new notification
    public function store(Request $request)
    {
        $validated = $request->validate([
            'type'       => 'required|string|in:started,completed,failed,deleted',
            'title'      => 'required|string|max:255',
            'detail'     => 'nullable|string|max:500',
            'risk_level' => 'nullable|string|in:CRITICAL,HIGH,MEDIUM,LOW',
            'vuln_count' => 'nullable|integer|min:0',
            'start_time' => 'nullable|date',
            'end_time'   => 'nullable|date',
        ]);

        $notif = Notification::create([
            ...$validated,
            'user_id' => $request->user()?->id,
        ]);

        return response()->json([
            'id'         => $notif->id,
            'type'       => $notif->type,
            'title'      => $notif->title,
            'detail'     => $notif->detail,
            'risk_level' => $notif->risk_level,
            'vuln_count' => $notif->vuln_count,
            'start_time' => $notif->start_time?->toISOString(),
            'end_time'   => $notif->end_time?->toISOString(),
            'ts'         => $notif->created_at->toISOString(),
        ], 201);
    }

    // ─── DELETE /notifications ────────────────────────────────────
    // Clears all notifications
    public function clear()
    {
        Notification::truncate();
        return response()->json(['message' => 'Notifications cleared']);
    }
}