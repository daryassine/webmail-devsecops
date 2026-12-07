<?php
// DEMO ONLY - intentionally vulnerable code to test the pipeline

// Fake hardcoded secret (Gitleaks should catch this)
$api_key = "hLMuiHqFjwm9NMSgcnrU07WC0B8KEeg8Wy6lYzNT";

// SQL injection (Semgrep should catch this)
$conn = mysqli_connect("db", "user", "password", "app");
$result = mysqli_query($conn, "SELECT * FROM users WHERE id = " . $_GET['id']);

// XSS (Semgrep should catch this)
echo "Hello " . $_GET['name'];

// Command injection (Semgrep should catch this)
system("ping -c 1 " . $_GET['host']);
