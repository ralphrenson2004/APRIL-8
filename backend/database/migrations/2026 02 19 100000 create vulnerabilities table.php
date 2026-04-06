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
            $table->string('vuln_id')->unique();        // e.g. OWASP-M1, CVE-2023-XXXX
            $table->string('title');
            $table->string('category');                  // e.g. hardcoded_credentials
            $table->string('owasp_category');            // e.g. M1, M2
            $table->string('owasp_title');               // e.g. Improper Credential Usage
            $table->enum('severity', ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']);
            $table->text('description');
            $table->text('recommendation');
            $table->string('pattern');                   // regex pattern to match
            $table->string('affected_component')->nullable(); // e.g. AndroidManifest, DEX, XML
            $table->string('cve_id')->nullable();        // CVE reference if any
            $table->string('cwe_id')->nullable();        // CWE reference
            $table->string('cvss_score')->nullable();    // CVSS score
            $table->string('reference_url')->nullable(); // OWASP/CVE link
            $table->boolean('is_active')->default(true);
            $table->timestamps();
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('vulnerabilities');
    }
};