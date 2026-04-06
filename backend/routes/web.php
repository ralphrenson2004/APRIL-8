<?php

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Route;

// ✅ Dummy login route so API auth redirect won't crash
Route::get('/login', function (Request $request) {
    return response()->json(['message' => 'Unauthenticated.'], 401);
})->name('login');

Route::get('/', function () {
    return view('welcome');
});
