# Secure Login System

A secure login web application built with Flask.

## Key Features

- User registration with bcrypt password hashing
- Input validation for usernames and passwords
- SQLAlchemy ORM to protect against SQL injection
- Session management with login and logout
- Optional Two-Factor Authentication (2FA) using Gmail/email OTP

## Exact Login / 2FA Flow

1. **Register** (`/register`)
   - User submits `username`, `email`, and `password`
   - Server validates:
     - username is 3-150 characters and only contains letters, digits, `.`, `_`, `-`
     - email is a valid email address
     - password is at least 8 characters
   - Password is hashed with `bcrypt`
   - New user is stored in the database
   - User is redirected to `/login`

2. **Login** (`/login`)
   - User submits `username` and `password`
   - Server validates the credentials against the stored bcrypt hash
   - If invalid: show error message
   - If valid and 2FA is disabled:
     - `login_user(user)` is called
     - session is marked permanent
     - redirect to `/dashboard`
   - If valid and 2FA is enabled:
     - `session['pending_2fa_user_id']` is set
     - a 6-digit OTP is generated and emailed to the user's registered email address
     - redirect to `/verify_2fa`

3. **Two-Factor Verification** (`/verify_2fa`)
   - Only accessible if `pending_2fa_user_id` exists in session
   - GET request shows the 6-digit email OTP input form
   - POST request verifies the OTP against the session value before it expires
   - If valid:
     - user is logged in
     - pending OTP session keys are removed
     - session is marked permanent
     - redirect to `/dashboard`
   - If invalid: show "Invalid email OTP code"

4. **Setup 2FA** (`/setup_2fa`)
   - Requires the user to be logged in
   - Generates a 6-digit setup OTP
   - Sends the setup OTP to the user's registered email address through Gmail SMTP
   - User submits the valid setup OTP within 10 minutes
   - If valid:
     - sets `two_factor_enabled = True`
     - saves the user record
     - redirects to `/dashboard`
   - If invalid: show an error message

5. **Dashboard** (`/dashboard`)
   - Protected by `login_required`
   - Shows whether 2FA is enabled
   - Provides an option to enable 2FA if disabled

6. **Logout** (`/logout`)
   - Requires the user to be logged in
   - Calls `logout_user()`
   - Clears the session
   - Redirects to `/login`

## Expected Outcome

This application provides a secure login flow with:

- hashed passwords stored safely
- input validation before database insertion
- session-based access control
- optional Gmail/email OTP 2FA for stronger account protection

## Gmail SMTP Setup

Set these environment variables before running the app if you want real emails to be sent:

```powershell
$env:MAIL_USERNAME="your-gmail-address@gmail.com"
$env:MAIL_PASSWORD="your-gmail-app-password"
$env:MAIL_DEFAULT_SENDER="your-gmail-address@gmail.com"
```

If these variables are not set, the OTP is printed in the terminal for local testing.

## Run the App

1. Activate the virtual environment:

```powershell
cd "c:\Users\rockn\Desktop\NarasimhA\Projects\Secure_Login_System"
.\venv\Scripts\Activate.ps1
```

2. Install dependencies if needed:

```powershell
pip install -r requirements.txt
```

3. Run the app:

```powershell
python app.py
```

4. Open the browser at `http://127.0.0.1:5000`
