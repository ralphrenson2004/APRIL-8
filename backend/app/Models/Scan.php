<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class Scan extends Model
{
    protected $table = 'scans';

    protected $fillable = [
        'user_id',
        'filename',
        'app_name',
        'file_size',
        'status',
        'scan_type',
        'github_repo_url',      // ✅ ADDED
        'github_branch',        // ✅ ADDED
        'risk_score',
        'risk_level',
        'total_vulnerabilities',
        'vulnerabilities_count',
        'results',
    ];

    protected $casts = [
        'results'    => 'array',
        'created_at' => 'datetime',
        'updated_at' => 'datetime',
    ];

    public function user()
    {
        return $this->belongsTo(User::class);
    }
}