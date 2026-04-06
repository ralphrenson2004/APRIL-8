<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('scans', function (Blueprint $table) {
            $table->id();
            $table->foreignId('user_id')->constrained()->onDelete('cascade');
            $table->string('filename');
            $table->bigInteger('file_size')->default(0);
            $table->string('status')->default('pending');
            $table->integer('risk_score')->default(0);
            $table->string('risk_level')->default('UNKNOWN');
            $table->integer('total_vulnerabilities')->default(0);
            $table->longText('results')->nullable();
            $table->timestamps();
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('scans');
    }
};