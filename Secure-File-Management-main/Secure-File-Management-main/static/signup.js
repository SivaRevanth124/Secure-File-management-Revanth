function togglePassword(inputId, iconId) {
    const input = document.getElementById(inputId);
    const icon = document.getElementById(iconId);
    
    if (input.type === 'password') {
        input.type = 'text';
        icon.classList.replace('ph-eye', 'ph-eye-slash');
    } else {
        input.type = 'password';
        icon.classList.replace('ph-eye-slash', 'ph-eye');
    }
}

function validateSignup(event) {
    event.preventDefault();
    
    const fullname = document.getElementById('fullname');
    const email = document.getElementById('email');
    const password = document.getElementById('password');
    const confirmPassword = document.getElementById('confirmPassword');
    
    const nameError = document.getElementById('nameError');
    const emailError = document.getElementById('emailError');
    const passwordError = document.getElementById('passwordError');
    const confirmPasswordError = document.getElementById('confirmPasswordError');
    
    let isValid = true;
    
    // Reset errors
    [nameError, emailError, passwordError, confirmPasswordError].forEach(el => el.textContent = '');
    [fullname, email, password, confirmPassword].forEach(el => el.style.borderColor = '');
    
    // Name Validation
    if (!fullname.value.trim()) {
        nameError.textContent = 'Full name is required';
        fullname.style.borderColor = 'var(--error-color)';
        isValid = false;
    }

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
    } else if (password.value.length < 6) {
        passwordError.textContent = 'Password must be at least 6 characters';
        password.style.borderColor = 'var(--error-color)';
        isValid = false;
    }
    
    // Confirm Password Validation
    if (confirmPassword.value !== password.value) {
        confirmPasswordError.textContent = 'Passwords do not match';
        confirmPassword.style.borderColor = 'var(--error-color)';
        isValid = false;
    }
    
    if (isValid) {
        const btn = document.querySelector('.btn-login');
        const originalText = btn.textContent;
        btn.textContent = 'Creating Account...';
        btn.disabled = true;
        
        const formData = {
            fullname: fullname.value,
            email: email.value,
            password: password.value
        };

        fetch('/signup', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
            },
            body: JSON.stringify(formData)
        })
        .then(response => response.json())
        .then(data => {
            if (data.success) {
                alert('Account created successfully!');
                window.location.href = '/';
            } else {
                alert(data.message);
                btn.textContent = originalText;
                btn.disabled = false;
            }
        })
        .catch(error => {
            console.error('Error:', error);
            alert('An error occurred. Please try again.');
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
