/**
 * scanStorage.js
 * Call saveScanToHistory(scan) after every completed scan.
 * This attaches the current logged-in user so Admin Panel can group by user.
 */

export function saveScanToHistory(scan) {
  const currentUser = JSON.parse(localStorage.getItem("auth_user") || "null");

  const enrichedScan = {
    ...scan,
    user_email: currentUser?.name  || "unknown@unknown.com",
    user_name:  currentUser?.name  || "Unknown User",
    user_role:  currentUser?.role  || "analyst",
  };

  const existing = JSON.parse(localStorage.getItem("scan_history") || "[]");

  // Avoid duplicates by id
  const filtered = existing.filter(s => String(s.id) !== String(scan.id));
  filtered.unshift(enrichedScan); // newest first

  // Keep max 200 scans in localStorage
  const trimmed = filtered.slice(0, 200);
  localStorage.setItem("scan_history", JSON.stringify(trimmed));

  return enrichedScan;
}

export function getScanHistory() {
  const currentUser = JSON.parse(localStorage.getItem("auth_user") || "null");
  const allScans    = JSON.parse(localStorage.getItem("scan_history") || "[]");

  // Admins see everything, others see only their own
  if (currentUser?.role === "admin") return allScans;

  return allScans.filter(s =>
    !s.user_email || s.user_email === currentUser?.name
  );
}

export function deleteScan(scanId) {
  const existing = JSON.parse(localStorage.getItem("scan_history") || "[]");
  const filtered = existing.filter(s => String(s.id) !== String(scanId));
  localStorage.setItem("scan_history", JSON.stringify(filtered));
}