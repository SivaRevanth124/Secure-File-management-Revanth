// Step management
let userEmail = '';

// Step 1: Email Verification
document.getElementById('emailForm').addEventListener('submit', async function(e) {
    e.preventDefault();
    
    const email = document.getElementById('email').value;
    const emailError = document.getElementById('emailError');
    
    if (!isValidEmail(email)) {
        emailError.textContent = 'Please enter a valid email address';
        return;
    }
    
    emailError.textContent = '';
    userEmail = email;
    
    // Move to password step
    document.getElementById('emailForm').style.display = 'none';
    document.getElementById('passwordForm').style.display = 'block';
    document.getElementById('stepDescription').textContent = 'Create a new password';
});

// Step 2: Password Reset
document.getElementById('passwordForm').addEventListener('submit', async function(e) {
    e.preventDefault();
    
    const newPassword = document.getElementById('newPassword').value;
    const confirmPassword = document.getElementById('confirmPassword').value;
    const passwordError = document.getElementById('passwordError');
    const confirmError = document.getElementById('confirmError');
    
    // Clear errors
    passwordError.textContent = '';
    confirmError.textContent = '';
    
    // Validate password
    if (newPassword.length < 6) {
        passwordError.textContent = 'Password must be at least 6 characters';
        return;
    }
    
    if (newPassword !== confirmPassword) {
        confirmError.textContent = 'Passwords do not match';
        return;
    }
    
    try {
        const response = await fetch('/forgot-password', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
            },
            body: JSON.stringify({ 
                email: userEmail,
                password: newPassword 
            })
        });
        
        const data = await response.json();
        
        if (data.success) {
            alert('Password reset successful! Redirecting to login...');
            window.location.href = '/';
        } else {
            confirmError.textContent = data.message || 'Failed to reset password';
        }
    } catch (error) {
        confirmError.textContent = 'An error occurred. Please try again.';
        console.error('Error:', error);
    }
});

// Password toggle function
function togglePassword(inputId, iconId) {
    const input = document.getElementById(inputId);
    const icon = document.getElementById(iconId);
    
    if (input.type === 'password') {
        input.type = 'text';
        icon.classList.remove('ph-eye');
        icon.classList.add('ph-eye-slash');
    } else {
        input.type = 'password';
        icon.classList.remove('ph-eye-slash');
        icon.classList.add('ph-eye');
    }
}

// Email validation
function isValidEmail(email) {
    const re = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    return re.test(email);
}
