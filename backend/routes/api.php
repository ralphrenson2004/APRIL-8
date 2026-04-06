<?php

use Illuminate\Support\Facades\Route;
use App\Http\Controllers\AuthController;
use App\Http\Controllers\ScanController;
use App\Http\Controllers\AdminController;
use App\Http\Controllers\NotificationController;
use App\Http\Controllers\FixSuggestionController;

// --------------------
// Public Auth Routes (Rate Limited)
// --------------------
Route::middleware('throttle:5,1')->group(function () {
    Route::post('/auth/login', [AuthController::class, 'login']);
    Route::post('/auth/forgot-password', [AuthController::class, 'forgotPassword']);
});

Route::post('/auth/register', [AuthController::class, 'register']);

// --------------------
// Protected Routes (Requires Login)
// --------------------
Route::middleware('auth:sanctum')->group(function () {

    // Auth
    Route::post('/auth/logout', [AuthController::class, 'logout']);
    Route::get('/auth/user', [AuthController::class, 'user']);
    Route::post('/auth/change-password', [AuthController::class, 'changePassword']);
    Route::put('/auth/profile', [AuthController::class, 'updateProfile']);

    // User Scan Routes
    Route::post('/scan/upload', [ScanController::class, 'upload']);
    Route::post('/scan/upload-github', [ScanController::class, 'uploadFromGithub']);
    Route::post('/scan/upload-github-repo', [ScanController::class, 'uploadFromGithubRepo']);
    Route::get('/scan/history', [ScanController::class, 'history']);
    Route::get('/scan/{id}', [ScanController::class, 'show']);
    Route::delete('/scan/{id}', [ScanController::class, 'destroy']);
    Route::post('/scan/{id}/cancel', [ScanController::class, 'cancel']);

    // AI Fix Suggestion
    Route::post('/fix-suggestion', [FixSuggestionController::class, 'generate']);

    // Notifications (shared feed — all authenticated users read/write)
    Route::get('/notifications', [NotificationController::class, 'index']);
    Route::post('/notifications', [NotificationController::class, 'store']);
    Route::delete('/notifications', [NotificationController::class, 'clear']);

    // --------------------
    // Admin Routes
    // --------------------
    Route::middleware('admin')->prefix('admin')->group(function () {
        Route::get('/users', [AdminController::class, 'users']);
        Route::delete('/users/{id}', [AdminController::class, 'deleteUser']);
        Route::get('/stats', [AdminController::class, 'stats']);
        Route::get('/scans', [AdminController::class, 'allScans']);
        Route::get('/users/{userId}/scans', [AdminController::class, 'userScans']);
        Route::get('/scans/{id}', [AdminController::class, 'scanShow']);
        Route::delete('/scans/{id}', [AdminController::class, 'deleteScan']);
    });
});