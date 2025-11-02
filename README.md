# FinTech Wallet Application

A secure FinTech wallet application built with Flask, featuring comprehensive security measures including password hashing, data encryption, session management, and audit logging.

## Features

### Security Features
- **Password Security**: Passwords are hashed using bcrypt
- **Password Strength Rules**: 
  - Minimum length: 10 characters
  - Must contain at least one uppercase letter
  - Must contain at least one number
  - Must contain at least one symbol
- **Input Validation**: All forms validated using WTForms
- **Session Management**: Login required decorator for protected routes
- **Data Encryption**: Sensitive profile data (secret notes) encrypted using Fernet (cryptography library)
- **Secure File Uploads**: Only allows .png, .jpg, .jpeg, and .pdf files using secure_filename

### Application Features
- **User Registration & Login**: Secure authentication system
- **Dashboard**: Overview of account balance and quick access to features
- **Profile Management**: Update full name and store encrypted secret notes
- **Fund Transfer**: Add or subtract balance from account
- **File Upload**: Upload documents securely (.png, .jpg, .pdf)
- **Audit Logging**: Comprehensive logging of all actions:
  - User registration
  - Login/Logout
  - Profile edits
  - Transfers
  - File uploads
- **Custom Error Pages**: Professional 404 and 500 error pages (no stack traces)

## Installation

### Prerequisites
- Python 3.8 or higher
- pip (Python package manager)

### Setup Instructions

1. **Clone or navigate to the project directory**
   ```bash
   cd fintech.app
   ```

2. **Create a virtual environment** (recommended)
   ```bash
   python -m venv venv
   ```

3. **Activate the virtual environment**
   - On Windows:
     ```bash
     venv\Scripts\activate
     ```
   - On macOS/Linux:
     ```bash
     source venv/bin/activate
     ```

4. **Install dependencies**
   ```bash
   pip install -r requirements.txt
   ```

5. **Run the application**
   ```bash
   python app.py
   ```

6. **Access the application**
   - Open your web browser and navigate to: `http://localhost:5000`

## Database

The application uses SQLite database (`fintech_wallet.db`) which is automatically created on first run.

### Database Tables

1. **users**
   - `id`: Primary key
   - `username`: Unique username
   - `email`: Unique email address
   - `password_hash`: Bcrypt hashed password
   - `balance`: Account balance (default: 0.0)
   - `full_name`: User's full name
   - `secret_note_encrypted`: Encrypted secret note
   - `created_at`: Account creation timestamp

2. **audit_logs**
   - `id`: Primary key
   - `user_id`: Foreign key to users table
   - `action`: Type of action (login, logout, transfer, profile_edit, etc.)
   - `details`: Additional details about the action
   - `ip_address`: IP address of the user
   - `timestamp`: When the action occurred

## Usage

### Registration
1. Navigate to the registration page
2. Enter username (4-25 characters)
3. Enter email address
4. Create a strong password meeting all requirements
5. Confirm password
6. Submit the form

### Login
1. Enter your username and password
2. Click "Login"

### Dashboard
- View your account balance
- Quick access to all features
- View account information

### Profile Update
1. Navigate to Profile page
2. Update your full name
3. Add or edit your secret note (will be encrypted)
4. Click "Update Profile"

### Transfer Funds
1. Navigate to Transfer page
2. Select transaction type (Add or Subtract)
3. Enter the amount
4. Click "Process Transfer"

### File Upload
1. Navigate to Upload page
2. Select a file (.png, .jpg, .jpeg, or .pdf)
3. Click "Upload File"

## Security Notes

- **Encryption Key**: A Fernet encryption key is automatically generated and stored in `encryption_key.key` on first run. Keep this file secure!
- **Session Security**: The application uses Flask sessions for authentication
- **Password Hashing**: All passwords are hashed using bcrypt
- **Input Validation**: All user inputs are validated using WTForms
- **File Security**: Only allowed file types can be uploaded, and filenames are sanitized using `secure_filename`
- **Audit Trail**: All sensitive actions are logged with timestamps and IP addresses

## Project Structure

```
fintech.app/
├── app.py                 # Main Flask application
├── requirements.txt       # Python dependencies
├── README.md             # This file
├── templates/            # HTML templates
│   ├── base.html        # Base template with navigation
│   ├── login.html       # Login page
│   ├── register.html    # Registration page
│   ├── dashboard.html   # User dashboard
│   ├── profile.html     # Profile update page
│   ├── transfer.html    # Fund transfer page
│   ├── upload.html      # File upload page
│   ├── 404.html         # Custom 404 error page
│   └── 500.html         # Custom 500 error page
├── uploads/             # Directory for uploaded files (created automatically)
└── fintech_wallet.db    # SQLite database (created automatically)
```

## Error Handling

The application includes custom error pages:
- **404 Not Found**: Shown when a page doesn't exist
- **500 Internal Server Error**: Shown when a server error occurs

Both pages are user-friendly and do not expose stack traces.

## Development

To run the application in development mode with debug enabled:
```bash
python app.py
```

The debug mode is enabled by default in `app.py`. For production, set `debug=False` in the `app.run()` call.

## Dependencies

- **Flask**: Web framework
- **Werkzeug**: Utilities including password hashing and secure filename
- **bcrypt**: Password hashing library
- **cryptography**: Encryption library (Fernet)
- **WTForms**: Form validation library

## License

This project is for educational purposes.

## Support

For issues or questions, please refer to the codebase documentation or contact the development team.

