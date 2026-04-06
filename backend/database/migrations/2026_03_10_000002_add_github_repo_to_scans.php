<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::table('scans', function (Blueprint $table) {
            $table->string('github_repo_url')->nullable()->after('scan_type');
            $table->string('github_branch')->nullable()->default('main')->after('github_repo_url');
        });
    }

    public function down(): void
    {
        Schema::table('scans', function (Blueprint $table) {
            $table->dropColumn(['github_repo_url', 'github_branch']);
        });
    }
};