from flask_sqlalchemy import SQLAlchemy
from datetime import datetime

db = SQLAlchemy()


class ActivityLog(db.Model):
    """Track user activities for audit trail"""
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=True)
    action = db.Column(db.String(50), nullable=False)  # login, logout, upload, download, share, delete, encrypt, decrypt
    details = db.Column(db.String(500))  # Additional details about the action
    file_id = db.Column(db.Integer, db.ForeignKey('file.id'), nullable=True)
    ip_address = db.Column(db.String(50))
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    
    # Relationships
    user = db.relationship('User', backref='activities', foreign_keys=[user_id])
    
    def __repr__(self):
        return f'<ActivityLog {self.action} by user {self.user_id}>'
    
    def to_dict(self):
        return {
            'id': self.id,
            'user_id': self.user_id,
            'user_name': self.user.name if self.user else 'Guest',
            'action': self.action,
            'details': self.details,
            'file_id': self.file_id,
            'ip_address': self.ip_address,
            'timestamp': self.timestamp.strftime('%Y-%m-%d %H:%M:%S') if self.timestamp else None
        }

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password = db.Column(db.String(200), nullable=False)
    role = db.Column(db.String(20), default='user')  # 'admin' or 'user'
    is_verified = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    
    # Relationships
    files = db.relationship('File', backref='owner', lazy=True, foreign_keys='File.owner_id')
    shared_files = db.relationship('FileShare', backref='shared_user', lazy=True, foreign_keys='FileShare.shared_with_user_id')

    def __repr__(self):
        return f'<User {self.email}>'


class File(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    filename = db.Column(db.String(255), nullable=False)  # Stored filename
    original_name = db.Column(db.String(255), nullable=False)  # Original upload name
    file_size = db.Column(db.Integer, nullable=False)  # Size in bytes
    file_type = db.Column(db.String(100), nullable=False)  # MIME type
    is_encrypted = db.Column(db.Boolean, default=False)
    encryption_key_hint = db.Column(db.String(20))  # Last 4 chars of key for reference
    owner_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    security_status = db.Column(db.String(50), default='safe')  # 'safe', 'warning', 'threat'
    security_notes = db.Column(db.Text)  # Details about security scan
    
    # Relationships
    shares = db.relationship('FileShare', backref='file', lazy=True, cascade='all, delete-orphan')

    def __repr__(self):
        return f'<File {self.original_name}>'
    
    def to_dict(self):
        return {
            'id': self.id,
            'filename': self.filename,
            'original_name': self.original_name,
            'file_size': self.file_size,
            'file_size_formatted': self.format_size(),
            'file_type': self.file_type,
            'is_encrypted': self.is_encrypted,
            'owner_id': self.owner_id,
            'owner_name': self.owner.name if self.owner else 'Unknown',
            'created_at': self.created_at.isoformat() if self.created_at else None,
            'security_status': self.security_status,
            'security_notes': self.security_notes
        }
    
    def format_size(self):
        """Format file size for display"""
        size = self.file_size
        for unit in ['B', 'KB', 'MB', 'GB']:
            if size < 1024:
                return f"{size:.1f} {unit}"
            size /= 1024
        return f"{size:.1f} TB"


class FileShare(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    file_id = db.Column(db.Integer, db.ForeignKey('file.id'), nullable=False)
    shared_with_user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    permission = db.Column(db.String(20), default='read')  # 'read' or 'write'
    shared_at = db.Column(db.DateTime, default=datetime.utcnow)
    shared_by_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    
    # Relationship to the user who shared
    shared_by = db.relationship('User', foreign_keys=[shared_by_id])

    def __repr__(self):
        return f'<FileShare file={self.file_id} to={self.shared_with_user_id}>'
