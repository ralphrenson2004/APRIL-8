<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('vulnerabilities', function (Blueprint $table) {
            $table->id();
            $table->string('vuln_id')->unique();
            $table->string('title');
            $table->string('category');
            $table->string('owasp_category');
            $table->string('owasp_title');
            $table->enum('severity', ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']);
            $table->text('description');
            $table->text('recommendation');
            $table->string('pattern');
            $table->string('affected_component')->nullable();
            $table->string('cve_id')->nullable();
            $table->string('cwe_id')->nullable();
            $table->string('cvss_score')->nullable();
            $table->string('reference_url')->nullable();
            $table->boolean('is_active')->default(true);
            $table->timestamps();
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('vulnerabilities');
    }
};
