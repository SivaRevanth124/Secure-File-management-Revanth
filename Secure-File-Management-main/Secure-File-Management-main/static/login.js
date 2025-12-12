function togglePassword() {
    const passwordInput = document.getElementById('password');
    const eyeIcon = document.getElementById('eyeIcon');
    
    if (passwordInput.type === 'password') {
        passwordInput.type = 'text';
        eyeIcon.classList.replace('ph-eye', 'ph-eye-slash');
    } else {
        passwordInput.type = 'password';
        eyeIcon.classList.replace('ph-eye-slash', 'ph-eye');
    }
}

function validateLogin(event) {
    event.preventDefault(); // Prevent actual submission for demo
    
    const email = document.getElementById('email');
    const password = document.getElementById('password');
    const emailError = document.getElementById('emailError');
    const passwordError = document.getElementById('passwordError');
    
    let isValid = true;
    
    // Reset errors
    emailError.textContent = '';
    passwordError.textContent = '';
    email.style.borderColor = '';
    password.style.borderColor = '';
    
    // Email Validation
    if (!email.value.trim()) {
        emailError.textContent = 'Email is required';
        email.style.borderColor = 'var(--error-color)';
        isValid = false;
    } else if (!isValidEmail(email.value)) {
        emailError.textContent = 'Please enter a valid email address';
        email.style.borderColor = 'var(--error-color)';
        isValid = false;
    }
    
    // Password Validation
    if (!password.value) {
        passwordError.textContent = 'Password is required';
        password.style.borderColor = 'var(--error-color)';
        isValid = false;
    }
    
    if (isValid) {
        const btn = document.querySelector('.btn-login');
        const originalText = btn.textContent;
        btn.textContent = 'Signing in...';
        btn.disabled = true;
        
        fetch('/', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
            },
            body: JSON.stringify({
                email: email.value,
                password: password.value
            })
        })
        .then(response => response.json())
        .then(data => {
            if (data.success) {
                window.location.href = '/dashboard';
            } else {
                alert(data.message);
                btn.textContent = originalText;
                btn.disabled = false;
            }
        })
        .catch(error => {
            console.error('Error:', error);
            alert('Login failed. Please try again.');
            btn.textContent = originalText;
            btn.disabled = false;
        });
    }
    
    return false;
}

function isValidEmail(email) {
    const re = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    return re.test(email);
}
