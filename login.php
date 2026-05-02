<?php

declare(strict_types=1);
session_start();

require_once __DIR__ . '/backend/config/database.php';

if (isset($_SESSION['user_id'])) {
    header('Location: user-dashboard.php');
    exit;
}

$success = (string) ($_GET['success'] ?? '');
$error = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $email = trim((string) ($_POST['email'] ?? ''));
    $password = (string) ($_POST['password'] ?? '');

    if ($email === '' || $password === '') {
        $error = 'Email and password are required.';
    } elseif (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        $error = 'Enter a valid email address.';
    } else {
        try {
            $stmt = db()->prepare('SELECT id, full_name, email, password_hash FROM users WHERE email = :email LIMIT 1');
            $stmt->execute(['email' => $email]);
            $user = $stmt->fetch();

            if ($user && password_verify($password, (string) $user['password_hash'])) {
                $_SESSION['user_id'] = (int) $user['id'];
                $_SESSION['user_name'] = (string) $user['full_name'];
                $_SESSION['user_email'] = (string) $user['email'];

                header('Location: user-dashboard.php');
                exit;
            }

            $error = 'Invalid user credentials.';
        } catch (Throwable $e) {
            $error = 'Database not connected. Import schema.sql first.';
        }
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>User Login | ServiceBook</title>
  <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet" />
  <link href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.min.css" rel="stylesheet" />
  <link rel="stylesheet" href="css/style.css" />
</head>
<body>
  <main class="auth-shell">
    <div class="auth-card">
      <section class="auth-side auth-user">
        <span class="eyebrow"><i class="bi bi-person-check"></i> User flow</span>
        <h1>Login, browse services, and manage bookings.</h1>
        <p>Customers follow the same path as the system flow chart: login, dashboard access, service selection, booking, payment preference, and confirmation.</p>
        <ul class="auth-points">
          <li><i class="bi bi-check2-circle"></i><span>Quick access to all service categories.</span></li>
          <li><i class="bi bi-check2-circle"></i><span>Track recent bookings and statuses from one dashboard.</span></li>
          <li><i class="bi bi-check2-circle"></i><span>Continue directly into the upgraded booking experience.</span></li>
        </ul>
      </section>

      <section class="auth-form">
        <h2>User Login</h2>
        <p>Sign in to manage bookings, view updates, and book your next service.</p>

        <?php if ($success !== ''): ?>
          <div class="alert alert-success"><?php echo htmlspecialchars($success); ?></div>
        <?php endif; ?>
        <?php if ($error !== ''): ?>
          <div class="alert alert-danger"><?php echo htmlspecialchars($error); ?></div>
        <?php endif; ?>

        <form method="post" action="">
          <div class="mb-3">
            <label class="form-label">Email Address</label>
            <input type="email" name="email" class="form-control" required />
          </div>
          <div class="mb-3">
            <label class="form-label">Password</label>
            <input type="password" name="password" class="form-control" required />
          </div>
          <button class="btn-booking" type="submit">Login to Dashboard</button>
        </form>

        <div class="info-strip">
          <span class="info-chip">Demo Email: user@servicebook.local</span>
        </div>

        <hr />
        <a class="btn btn-outline-success w-100 mb-2" href="register.php">Create Account</a>
        <a class="btn btn-link px-0" href="index.php">Back to Home</a>
      </section>
    </div>
  </main>
</body>
</html>
