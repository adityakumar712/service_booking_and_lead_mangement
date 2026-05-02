<?php

declare(strict_types=1);
session_start();

require_once __DIR__ . '/backend/config/database.php';

if (isset($_SESSION['user_id'])) {
    header('Location: user-dashboard.php');
    exit;
}

$error = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $fullName = trim((string) ($_POST['full_name'] ?? ''));
    $email = trim((string) ($_POST['email'] ?? ''));
    $phone = trim((string) ($_POST['phone'] ?? ''));
    $password = (string) ($_POST['password'] ?? '');
    $confirmPassword = (string) ($_POST['confirm_password'] ?? '');

    if ($fullName === '' || $email === '' || $phone === '' || $password === '' || $confirmPassword === '') {
        $error = 'All fields are required.';
    } elseif (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        $error = 'Enter a valid email address.';
    } elseif (strlen($password) < 6) {
        $error = 'Password must be at least 6 characters.';
    } elseif ($password !== $confirmPassword) {
        $error = 'Passwords do not match.';
    } else {
        try {
            $pdo = db();
            $check = $pdo->prepare('SELECT id FROM users WHERE email = :email LIMIT 1');
            $check->execute(['email' => $email]);

            if ($check->fetch()) {
                $error = 'This email is already registered. Please login.';
            } else {
                $insert = $pdo->prepare(
                    'INSERT INTO users (full_name, email, phone, password_hash, status)
                     VALUES (:full_name, :email, :phone, :password_hash, :status)'
                );

                $insert->execute([
                    'full_name' => $fullName,
                    'email' => $email,
                    'phone' => $phone,
                    'password_hash' => password_hash($password, PASSWORD_DEFAULT),
                    'status' => 'active',
                ]);

                header('Location: login.php?success=' . urlencode('Account created successfully. Please login.'));
                exit;
            }
        } catch (Throwable $e) {
            $error = 'Failed to create account. Import schema.sql first.';
        }
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Create Account | ServiceBook</title>
  <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet" />
  <link href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.min.css" rel="stylesheet" />
  <link rel="stylesheet" href="css/style.css" />
</head>
<body>
  <main class="auth-shell">
    <div class="auth-card">
      <section class="auth-side auth-register">
        <span class="eyebrow"><i class="bi bi-person-plus"></i> New user</span>
        <h1>Create your account and start booking services.</h1>
        <p>Registration connects the landing page to the login and dashboard flow in your reference, so new customers can move cleanly into booking.</p>
        <ul class="auth-points">
          <li><i class="bi bi-check2-circle"></i><span>Simple signup for new customers.</span></li>
          <li><i class="bi bi-check2-circle"></i><span>Supports future booking history and notifications.</span></li>
          <li><i class="bi bi-check2-circle"></i><span>Works with the updated service poster and booking form.</span></li>
        </ul>
      </section>

      <section class="auth-form">
        <h2>Create User Account</h2>
        <p>Register once and use the dashboard to book and track services.</p>

        <?php if ($error !== ''): ?>
          <div class="alert alert-danger"><?php echo htmlspecialchars($error); ?></div>
        <?php endif; ?>

        <form method="post" action="">
          <div class="row g-3">
            <div class="col-md-6">
              <label class="form-label">Full Name</label>
              <input type="text" name="full_name" class="form-control" required />
            </div>
            <div class="col-md-6">
              <label class="form-label">Phone</label>
              <input type="text" name="phone" class="form-control" required />
            </div>
            <div class="col-12">
              <label class="form-label">Email</label>
              <input type="email" name="email" class="form-control" required />
            </div>
            <div class="col-md-6">
              <label class="form-label">Password</label>
              <input type="password" name="password" class="form-control" required />
            </div>
            <div class="col-md-6">
              <label class="form-label">Confirm Password</label>
              <input type="password" name="confirm_password" class="form-control" required />
            </div>
            <div class="col-12">
              <button class="btn-booking" type="submit">Create Account</button>
            </div>
          </div>
        </form>

        <hr />
        <a class="btn btn-outline-success w-100 mb-2" href="login.php">Already have an account? Login</a>
        <a class="btn btn-link px-0" href="index.php">Back to Home</a>
      </section>
    </div>
  </main>
</body>
</html>
