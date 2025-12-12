import os
from dotenv import load_dotenv
load_dotenv()
from flask import Flask, render_template, request, send_file, redirect, url_for, flash, session, jsonify
from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash, check_password_hash
import encryption_utils
import security_utils
from models import db, User, File, FileShare, ActivityLog
import mimetypes

app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY', os.urandom(24))

# Database Configuration
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///users.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
db.init_app(app)

# Create tables
with app.app_context():
    db.create_all()

# Configuration
UPLOAD_FOLDER = 'uploads'
PROCESSED_FOLDER = 'processed'

app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
app.config['PROCESSED_FOLDER'] = PROCESSED_FOLDER

# Ensure directories exist
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
os.makedirs(PROCESSED_FOLDER, exist_ok=True)


# ============== HELPER FUNCTIONS ==============

def log_activity(action, details=None, file_id=None, user_id=None):
    """Log user activity"""
    try:
        if user_id is None:
            user_id = session.get('user_id')
        
        log = ActivityLog(
            user_id=user_id,
            action=action,
            details=details,
            file_id=file_id,
            ip_address=request.remote_addr
        )
        db.session.add(log)
        db.session.commit()
    except Exception as e:
        print(f"Error logging activity: {e}")


# ============== AUTHENTICATION ROUTES ==============

@app.route('/', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        data = request.get_json()
        email = data.get('email')
        password = data.get('password')
        
        # Input validation
        valid, msg = security_utils.validate_input_length(email, 120, 'Email')
        if not valid:
            return jsonify({'success': False, 'message': msg})
        valid, msg = security_utils.validate_input_length(password, 200, 'Password')
        if not valid:
            return jsonify({'success': False, 'message': msg})
        
        user = User.query.filter_by(email=email).first()
        
        if user and check_password_hash(user.password, password):
            session['user_id'] = user.id
            session['user_role'] = user.role
            log_activity('login', f'User logged in: {email}', user_id=user.id)
            return jsonify({'success': True})
        else:
            log_activity('login_failed', f'Failed login attempt for: {email}')
            return jsonify({'success': False, 'message': 'Invalid email or password'})
            
    return render_template('login.html')


@app.route('/signup', methods=['GET', 'POST'])
def signup():
    if request.method == 'POST':
        data = request.get_json()
        email = data.get('email')
        password = data.get('password')
        fullname = data.get('fullname')
        
        # Input validation
        valid, msg = security_utils.validate_input_length(email, 120, 'Email')
        if not valid:
            return jsonify({'success': False, 'message': msg})
        valid, msg = security_utils.validate_input_length(fullname, 100, 'Name')
        if not valid:
            return jsonify({'success': False, 'message': msg})
        
        # Check if user already exists
        if User.query.filter_by(email=email).first():
            return jsonify({'success': False, 'message': 'Email already registered'})
        
        # Create user directly
        hashed_password = generate_password_hash(password)
        new_user = User(
            name=fullname,
            email=email,
            password=hashed_password,
            is_verified=True
        )
        
        db.session.add(new_user)
        db.session.commit()
        
        return jsonify({'success': True})
            
    return render_template('signup.html')


@app.route('/dashboard')
def dashboard():
    user_id = session.get('user_id')
    user = None
    my_files = []
    shared_files = []
    
    if user_id:
        user = User.query.get(user_id)
        my_files = File.query.filter_by(owner_id=user_id).order_by(File.created_at.desc()).all()
        shared_with_me = FileShare.query.filter_by(shared_with_user_id=user_id).all()
        shared_files = [share.file for share in shared_with_me if share.file]
    
    return render_template('index.html', user=user, my_files=my_files, shared_files=shared_files)


@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))


@app.route('/forgot-password', methods=['GET', 'POST'])
def forgot_password():
    if request.method == 'POST':
        data = request.get_json()
        email = data.get('email')
        new_password = data.get('password')
        
        # Check if user exists
        user = User.query.filter_by(email=email).first()
        if not user:
            return jsonify({'success': False, 'message': 'Email not registered'})
        
        # Update password directly
        user.password = generate_password_hash(new_password)
        db.session.commit()
        
        return jsonify({'success': True, 'message': 'Password updated successfully'})
            
    return render_template('forgot_password.html')


# ============== FILE OPERATIONS ROUTES ==============

@app.route('/process', methods=['POST'])
def process_file():
    if 'file' not in request.files:
        flash('No file part')
        return redirect(url_for('dashboard'))
    
    file = request.files['file']
    action = request.form.get('action')
    key = request.form.get('key')
    
    if file.filename == '':
        flash('No selected file')
        return redirect(url_for('dashboard'))
    
    # Sanitize filename
    original_filename = file.filename
    filename = security_utils.sanitize_filename(secure_filename(original_filename))
    
    # Check file size
    file.seek(0, 2)  # Seek to end
    file_size = file.tell()
    file.seek(0)  # Seek back to start
    
    valid, msg = security_utils.validate_file_size(file_size)
    if not valid:
        flash(msg)
        return redirect(url_for('dashboard'))
    
    # Save file
    file_path = os.path.join(app.config['UPLOAD_FOLDER'], filename)
    file.save(file_path)
    
    # Security scan
    file_type = mimetypes.guess_type(original_filename)[0] or 'application/octet-stream'
    security_status, security_notes = security_utils.comprehensive_security_scan(
        file_path, original_filename, file_size
    )
    
    try:
        if action == 'encrypt':
            # Generate a key for encryption
            if not key:
                key = encryption_utils.generate_key()
            
            output_path = encryption_utils.encrypt_file(file_path, key)
            processed_filename = os.path.basename(output_path)
            
            # Move to processed folder
            final_path = os.path.join(app.config['PROCESSED_FOLDER'], processed_filename)
            os.replace(output_path, final_path)
            
            # Save to database if user is logged in
            user_id = session.get('user_id')
            if user_id:
                new_file = File(
                    filename=processed_filename,
                    original_name=original_filename,
                    file_size=os.path.getsize(final_path),
                    file_type=file_type,
                    is_encrypted=True,
                    encryption_key_hint=key[-4:] if key else None,
                    owner_id=user_id,
                    security_status=security_status,
                    security_notes=security_notes
                )
                db.session.add(new_file)
                db.session.commit()
            
            # Clean up original
            if os.path.exists(file_path):
                os.remove(file_path)
            
            return render_template('index.html', 
                success=True, 
                filename=processed_filename, 
                action='Encrypted', 
                key=key,
                security_status=security_status,
                security_notes=security_notes,
                user=User.query.get(user_id) if user_id else None,
                my_files=File.query.filter_by(owner_id=user_id).all() if user_id else []
            )
            
        elif action == 'decrypt':
            if not key:
                flash('Key is required for decryption')
                return redirect(url_for('dashboard'))
            
            output_path = encryption_utils.decrypt_file(file_path, key)
            processed_filename = os.path.basename(output_path)
            
            # Move to processed folder
            final_path = os.path.join(app.config['PROCESSED_FOLDER'], processed_filename)
            os.replace(output_path, final_path)
            
            # Save to database if user is logged in
            user_id = session.get('user_id')
            if user_id:
                new_file = File(
                    filename=processed_filename,
                    original_name=original_filename.replace('.enc', ''),
                    file_size=os.path.getsize(final_path),
                    file_type=mimetypes.guess_type(processed_filename)[0] or 'application/octet-stream',
                    is_encrypted=False,
                    owner_id=user_id,
                    security_status=security_status,
                    security_notes=security_notes
                )
                db.session.add(new_file)
                db.session.commit()
            
            # Clean up original
            if os.path.exists(file_path):
                os.remove(file_path)
            
            return render_template('index.html', 
                success=True, 
                filename=processed_filename, 
                action='Decrypted',
                user=User.query.get(user_id) if user_id else None,
                my_files=File.query.filter_by(owner_id=user_id).all() if user_id else []
            )
        else:
            flash('Invalid action selected')
            return redirect(url_for('dashboard'))
            
    except Exception as e:
        flash(f'Error: {str(e)}')
        return redirect(url_for('dashboard'))


@app.route('/download/<filename>')
def download_file(filename):
    try:
        file_path = os.path.join(app.config['PROCESSED_FOLDER'], filename)
        if not os.path.exists(file_path):
            flash('File not found or has been deleted.')
            return redirect(url_for('dashboard'))
        return send_file(file_path, as_attachment=True)
    except Exception as e:
        flash(f'Error downloading file: {str(e)}')
        return redirect(url_for('dashboard'))


# ============== FILE MANAGEMENT API ROUTES ==============

@app.route('/api/files')
def get_files():
    """Get all files for current user"""
    user_id = session.get('user_id')
    if not user_id:
        return jsonify({'error': 'Not logged in'}), 401
    
    my_files = File.query.filter_by(owner_id=user_id).order_by(File.created_at.desc()).all()
    shared_with_me = FileShare.query.filter_by(shared_with_user_id=user_id).all()
    
    return jsonify({
        'my_files': [f.to_dict() for f in my_files],
        'shared_files': [{'file': s.file.to_dict(), 'permission': s.permission, 'shared_by': s.shared_by.name} for s in shared_with_me if s.file]
    })


@app.route('/api/files/<int:file_id>')
def get_file_details(file_id):
    """Get details for a specific file"""
    user_id = session.get('user_id')
    if not user_id:
        return jsonify({'error': 'Not logged in'}), 401
    
    file = File.query.get_or_404(file_id)
    
    # Check access
    if file.owner_id != user_id:
        share = FileShare.query.filter_by(file_id=file_id, shared_with_user_id=user_id).first()
        if not share:
            return jsonify({'error': 'Access denied'}), 403
    
    return jsonify(file.to_dict())


@app.route('/api/files/<int:file_id>/delete', methods=['POST'])
def delete_file(file_id):
    """Delete a file"""
    user_id = session.get('user_id')
    if not user_id:
        return jsonify({'error': 'Not logged in'}), 401
    
    file = File.query.get_or_404(file_id)
    
    # Only owner can delete
    if file.owner_id != user_id:
        user = User.query.get(user_id)
        if not user or user.role != 'admin':
            return jsonify({'error': 'Access denied'}), 403
    
    # Delete physical file
    file_path = os.path.join(app.config['PROCESSED_FOLDER'], file.filename)
    if os.path.exists(file_path):
        os.remove(file_path)
    
    # Delete database record
    db.session.delete(file)
    db.session.commit()
    
    return jsonify({'success': True})


@app.route('/api/files/<int:file_id>/share', methods=['POST'])
def share_file(file_id):
    """Share a file with another user"""
    user_id = session.get('user_id')
    if not user_id:
        return jsonify({'error': 'Not logged in'}), 401
    
    data = request.get_json()
    share_email = data.get('email')
    permission = data.get('permission', 'read')
    
    file = File.query.get_or_404(file_id)
    
    # Only owner can share
    if file.owner_id != user_id:
        return jsonify({'error': 'Only the file owner can share'}), 403
    
    # Find user to share with
    share_with_user = User.query.filter_by(email=share_email).first()
    if not share_with_user:
        return jsonify({'error': 'User not found'}), 404
    
    if share_with_user.id == user_id:
        return jsonify({'error': 'Cannot share with yourself'}), 400
    
    # Check if already shared
    existing_share = FileShare.query.filter_by(
        file_id=file_id, 
        shared_with_user_id=share_with_user.id
    ).first()
    
    if existing_share:
        existing_share.permission = permission
    else:
        new_share = FileShare(
            file_id=file_id,
            shared_with_user_id=share_with_user.id,
            permission=permission,
            shared_by_id=user_id
        )
        db.session.add(new_share)
    
    db.session.commit()
    
    return jsonify({'success': True, 'message': f'File shared with {share_with_user.name}'})


@app.route('/api/files/<int:file_id>/unshare', methods=['POST'])
def unshare_file(file_id):
    """Remove sharing for a file"""
    user_id = session.get('user_id')
    if not user_id:
        return jsonify({'error': 'Not logged in'}), 401
    
    data = request.get_json()
    unshare_user_id = data.get('user_id')
    
    file = File.query.get_or_404(file_id)
    
    # Only owner can unshare
    if file.owner_id != user_id:
        return jsonify({'error': 'Only the file owner can manage sharing'}), 403
    
    share = FileShare.query.filter_by(file_id=file_id, shared_with_user_id=unshare_user_id).first()
    if share:
        db.session.delete(share)
        db.session.commit()
    
    return jsonify({'success': True})


@app.route('/api/files/<int:file_id>/view')
def view_file_content(file_id):
    """View text file content"""
    user_id = session.get('user_id')
    if not user_id:
        return jsonify({'error': 'Not logged in'}), 401
    
    file = File.query.get_or_404(file_id)
    
    # Check access
    if file.owner_id != user_id:
        share = FileShare.query.filter_by(file_id=file_id, shared_with_user_id=user_id).first()
        if not share:
            return jsonify({'error': 'Access denied'}), 403
    
    file_path = os.path.join(app.config['PROCESSED_FOLDER'], file.filename)
    
    # Only allow viewing text files
    if not file.file_type or not file.file_type.startswith('text/'):
        return jsonify({'error': 'Can only view text files'}), 400
    
    try:
        with open(file_path, 'r', encoding='utf-8', errors='replace') as f:
            content = f.read(50000)  # Limit to 50KB
        return jsonify({'content': content, 'filename': file.original_name})
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/users/search')
def search_users():
    """Search users for sharing"""
    user_id = session.get('user_id')
    if not user_id:
        return jsonify({'error': 'Not logged in'}), 401
    
    query = request.args.get('q', '')
    if len(query) < 2:
        return jsonify({'users': []})
    
    users = User.query.filter(
        User.email.ilike(f'%{query}%'),
        User.id != user_id
    ).limit(10).all()
    
    return jsonify({
        'users': [{'id': u.id, 'name': u.name, 'email': u.email} for u in users]
    })


# ============== ACTIVITY LOGS ROUTES ==============

@app.route('/api/logs')
def get_activity_logs():
    """Get activity logs for current user or all (admin)"""
    user_id = session.get('user_id')
    if not user_id:
        return jsonify({'error': 'Not logged in'}), 401
    
    user = User.query.get(user_id)
    
    # Admin can see all logs, users can only see their own
    if user and user.role == 'admin':
        logs = ActivityLog.query.order_by(ActivityLog.timestamp.desc()).limit(100).all()
    else:
        logs = ActivityLog.query.filter_by(user_id=user_id).order_by(ActivityLog.timestamp.desc()).limit(50).all()
    
    return jsonify({'logs': [log.to_dict() for log in logs]})


@app.route('/logs')
def activity_logs_page():
    """Activity logs page"""
    user_id = session.get('user_id')
    if not user_id:
        return redirect(url_for('login'))
    
    user = User.query.get(user_id)
    
    # Get logs
    if user and user.role == 'admin':
        logs = ActivityLog.query.order_by(ActivityLog.timestamp.desc()).limit(100).all()
    else:
        logs = ActivityLog.query.filter_by(user_id=user_id).order_by(ActivityLog.timestamp.desc()).limit(50).all()
    
    return render_template('logs.html', user=user, logs=logs)


if __name__ == '__main__':
    app.run(debug=True)
