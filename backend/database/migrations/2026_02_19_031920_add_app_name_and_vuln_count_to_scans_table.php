<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        // ✅ IMPORTANT: Check columns OUTSIDE the closure (safe + clean)
        $hasAppName = Schema::hasColumn('scans', 'app_name');
        $hasVulnCount = Schema::hasColumn('scans', 'vulnerabilities_count');

        Schema::table('scans', function (Blueprint $table) use ($hasAppName, $hasVulnCount) {
            if (!$hasAppName) {
                $table->string('app_name')->nullable()->after('filename');
            }

            if (!$hasVulnCount) {
                $table->integer('vulnerabilities_count')->default(0)->after('total_vulnerabilities');
            }
        });
    }

    public function down(): void
    {
        $hasAppName = Schema::hasColumn('scans', 'app_name');
        $hasVulnCount = Schema::hasColumn('scans', 'vulnerabilities_count');

        Schema::table('scans', function (Blueprint $table) use ($hasAppName, $hasVulnCount) {
            if ($hasAppName) {
                $table->dropColumn('app_name');
            }

            if ($hasVulnCount) {
                $table->dropColumn('vulnerabilities_count');
            }
        });
    }
};