# 🔐 Secure File Management System

A secure file encryption/decryption web application built with Flask and AES-256 encryption.

![Python](https://img.shields.io/badge/Python-3.8+-blue)
![Flask](https://img.shields.io/badge/Flask-3.0.0-green)
![AES-256](https://img.shields.io/badge/Encryption-AES--256-red)

## ✨ Features

- **AES-256 Encryption** - Military-grade file encryption
- **User Authentication** - Secure login/signup system
- **File Sharing** - Share encrypted files with other users
- **Activity Logs** - Track all file operations
- **Security Scanning** - Automated file security checks
- **Role-based Access** - User and Admin roles

---

## 📋 Prerequisites

Before running this project, make sure you have:

- **Python 3.8 or higher** - [Download Python](https://www.python.org/downloads/)
- **pip** - Python package manager (comes with Python)
- **Git** (optional) - For cloning the repository

---

## 🚀 Quick Start

### 1️⃣ Clone or Download the Project

```bash
cd "c:\MY Coding\Operating System Project"
```

### 2️⃣ Create a Virtual Environment (Recommended)

```bash
# Create virtual environment
python -m venv venv

# Activate virtual environment
# On Windows:
venv\Scripts\activate

# On macOS/Linux:
source venv/bin/activate
```

### 3️⃣ Install Dependencies

```bash
pip install -r requirements.txt
```

This will install:
| Package | Version | Purpose |
|---------|---------|---------|
| Flask | 3.0.0 | Web framework |
| cryptography | 41.0.0 | AES-256 encryption |
| werkzeug | 3.0.0 | Password hashing |
| Flask-SQLAlchemy | 3.1.1 | Database ORM |
| python-dotenv | 1.0.0 | Environment variables |

### 4️⃣ Set Up Environment Variables

Create a `.env` file in the project root:

```env
SECRET_KEY=your_secret_key_here_change_in_production
```

> ⚠️ **Important**: Change the `SECRET_KEY` to a secure random string in production!

### 5️⃣ Run the Application

```bash
python app.py
```

### 6️⃣ Open in Browser

Navigate to: **http://127.0.0.1:5000**

---

## 📁 Project Structure

```
Operating System Project/
├── app.py                 # Main Flask application
├── encryption_utils.py    # AES-256 encryption/decryption
├── security_utils.py      # Security scanning utilities
├── models.py              # Database models
├── requirements.txt       # Python dependencies
├── .env                   # Environment variables
├── templates/             # HTML templates
│   ├── login.html
│   ├── signup.html
│   ├── index.html
│   └── ...
├── static/                # CSS, JS, images
├── uploads/               # Temporary upload folder
├── processed/             # Encrypted/decrypted files
└── instance/              # SQLite database
```

---

## 🔧 How to Use

### Encrypt a File
1. Login or create an account
2. Click **"Choose File"** and select your file
3. Select **"Encrypt"** option
4. Click **"Process"**
5. **Save the encryption key** - you'll need it to decrypt!
6. Download your encrypted `.enc` file

### Decrypt a File
1. Upload an encrypted `.enc` file
2. Select **"Decrypt"** option
3. Enter the **encryption key**
4. Click **"Process"**
5. Download your decrypted file

---

## 🛡️ Security Features

- **AES-256-CBC Encryption** - Industry-standard encryption
- **PBKDF2 Key Derivation** - Secure key handling
- **Password Hashing** - Werkzeug secure password storage
- **Input Validation** - Protection against injection attacks
- **File Size Limits** - Prevents DoS attacks
- **Activity Logging** - All actions are logged

---

## ⚠️ Troubleshooting

| Issue | Solution |
|-------|----------|
| `ModuleNotFoundError` | Run `pip install -r requirements.txt` |
| Port 5000 in use | Stop other Flask apps or change port in `app.py` |
| Database errors | Delete `instance/users.db` and restart |
| Permission denied | Run terminal as Administrator |

---

## 📝 License

This project is created for educational purposes as part of an Operating System course assignment.

---

## 👨‍💻 Author

**Revanth*

---

Made with ❤️ for OS Assignment
