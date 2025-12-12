"""
Security Utilities for Secure File Management System
Includes: Input validation, malware detection, file scanning
"""

import os
import re
import hashlib

# Maximum file size: 50MB
MAX_FILE_SIZE = 50 * 1024 * 1024

# Maximum input length for text fields (buffer overflow protection)
MAX_INPUT_LENGTH = 1000

# Dangerous file extensions that may contain malware
DANGEROUS_EXTENSIONS = {
    '.exe', '.bat', '.cmd', '.com', '.msi', '.scr', '.pif',
    '.vbs', '.vbe', '.js', '.jse', '.ws', '.wsf', '.wsc', '.wsh',
    '.ps1', '.psm1', '.psd1', '.reg', '.inf', '.lnk', '.dll',
    '.sys', '.drv', '.bin', '.iso', '.img'
}

# Known malware file signatures (magic bytes)
# Format: (offset, bytes, description)
MALWARE_SIGNATURES = [
    # PE executables (Windows)
    (0, b'MZ', 'Windows Executable'),
    # ELF executables (Linux)
    (0, b'\x7fELF', 'Linux Executable'),
    # EICAR test signature (for testing antivirus)
    (0, b'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR', 'EICAR Test Virus'),
    # JavaScript in HTML that may be malicious
    (0, b'<script', 'Embedded Script'),
    # PHP shells
    (0, b'<?php', 'PHP Script'),
    # Macro-enabled Office documents
    (0, b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1', 'OLE Compound File (may contain macros)'),
]

# Suspicious patterns in filenames
SUSPICIOUS_PATTERNS = [
    r'\.exe\.', r'\.dll\.', r'\.bat\.', r'\.cmd\.',  # Double extensions
    r'[\x00-\x1f]',  # Control characters
    r'\.\./',  # Path traversal
    r'[<>:"|?*]',  # Invalid filename characters
]


def validate_file_size(file_size):
    """
    Validate file size against maximum limit.
    Returns: (is_valid, message)
    """
    if file_size > MAX_FILE_SIZE:
        return False, f"File size ({file_size / (1024*1024):.2f} MB) exceeds maximum allowed size ({MAX_FILE_SIZE / (1024*1024)} MB)"
    return True, "File size OK"


def validate_input_length(input_text, max_length=MAX_INPUT_LENGTH, field_name="Input"):
    """
    Validate input length to prevent buffer overflow attacks.
    Returns: (is_valid, message)
    """
    if input_text is None:
        return True, "OK"
    
    if len(input_text) > max_length:
        return False, f"{field_name} exceeds maximum length of {max_length} characters"
    return True, "OK"


def sanitize_filename(filename):
    """
    Sanitize filename to prevent path traversal and injection attacks.
    Returns sanitized filename.
    """
    if not filename:
        return "unnamed_file"
    
    # Remove path components
    filename = os.path.basename(filename)
    
    # Remove null bytes and control characters
    filename = re.sub(r'[\x00-\x1f]', '', filename)
    
    # Replace suspicious characters
    filename = re.sub(r'[<>:"|?*\\]', '_', filename)
    
    # Remove leading/trailing dots and spaces
    filename = filename.strip('. ')
    
    # Limit length
    if len(filename) > 200:
        name, ext = os.path.splitext(filename)
        filename = name[:200-len(ext)] + ext
    
    return filename if filename else "unnamed_file"


def check_suspicious_extension(filename):
    """
    Check if file has a dangerous extension.
    Returns: (is_suspicious, threat_level, message)
    """
    if not filename:
        return False, 'safe', 'No filename'
    
    _, ext = os.path.splitext(filename.lower())
    
    if ext in DANGEROUS_EXTENSIONS:
        return True, 'threat', f"Dangerous file extension detected: {ext}"
    
    # Check for double extensions (e.g., document.pdf.exe)
    parts = filename.lower().split('.')
    if len(parts) > 2:
        for part in parts[1:-1]:
            if f'.{part}' in DANGEROUS_EXTENSIONS:
                return True, 'warning', f"Suspicious double extension detected: {filename}"
    
    return False, 'safe', 'Extension OK'


def scan_file_signatures(file_path):
    """
    Scan file for known malware signatures.
    Returns: (is_threat, threat_level, details)
    """
    threats_found = []
    
    try:
        with open(file_path, 'rb') as f:
            # Read first 1KB for signature matching
            header = f.read(1024)
            
            for offset, signature, description in MALWARE_SIGNATURES:
                if len(header) > offset:
                    if header[offset:offset+len(signature)] == signature:
                        threats_found.append(description)
        
        if threats_found:
            threat_level = 'threat' if any('Executable' in t or 'Virus' in t for t in threats_found) else 'warning'
            return True, threat_level, f"Detected: {', '.join(threats_found)}"
        
        return False, 'safe', 'No malware signatures detected'
    
    except Exception as e:
        return False, 'warning', f'Could not scan file: {str(e)}'


def check_suspicious_patterns(filename):
    """
    Check filename for suspicious patterns.
    Returns: (is_suspicious, message)
    """
    for pattern in SUSPICIOUS_PATTERNS:
        if re.search(pattern, filename):
            return True, f"Suspicious pattern detected in filename"
    return False, "Filename OK"


def comprehensive_security_scan(file_path, filename, file_size):
    """
    Perform comprehensive security scan on a file.
    Returns: (security_status, security_notes)
    """
    issues = []
    highest_threat = 'safe'
    
    # Check file size
    size_valid, size_msg = validate_file_size(file_size)
    if not size_valid:
        issues.append(size_msg)
        highest_threat = 'warning'
    
    # Check extension
    ext_suspicious, ext_level, ext_msg = check_suspicious_extension(filename)
    if ext_suspicious:
        issues.append(ext_msg)
        if ext_level == 'threat':
            highest_threat = 'threat'
        elif ext_level == 'warning' and highest_threat != 'threat':
            highest_threat = 'warning'
    
    # Check filename patterns
    pattern_suspicious, pattern_msg = check_suspicious_patterns(filename)
    if pattern_suspicious:
        issues.append(pattern_msg)
        if highest_threat != 'threat':
            highest_threat = 'warning'
    
    # Scan file signatures (only if file exists)
    if os.path.exists(file_path):
        sig_threat, sig_level, sig_msg = scan_file_signatures(file_path)
        if sig_threat:
            issues.append(sig_msg)
            if sig_level == 'threat':
                highest_threat = 'threat'
            elif sig_level == 'warning' and highest_threat != 'threat':
                highest_threat = 'warning'
    
    if issues:
        return highest_threat, '; '.join(issues)
    return 'safe', 'No security issues detected'


def calculate_file_hash(file_path, algorithm='sha256'):
    """
    Calculate hash of a file for integrity checking.
    """
    hash_func = hashlib.new(algorithm)
    try:
        with open(file_path, 'rb') as f:
            for chunk in iter(lambda: f.read(8192), b''):
                hash_func.update(chunk)
        return hash_func.hexdigest()
    except Exception:
        return None
