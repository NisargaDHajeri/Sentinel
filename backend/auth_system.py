"""
Corporate Authentication System
Handles user authentication with usernames and passwords
"""

import hashlib
import json
from typing import Dict, Optional, List
from dataclasses import dataclass
from datetime import datetime, timedelta
import logging

@dataclass
class User:
    """User credentials and profile"""
    username: str
    password_hash: str
    role: str  # admin, employee, developer
    email: str
    full_name: str
    department: str
    last_login: Optional[str] = None
    failed_attempts: int = 0
    is_locked: bool = False
    lock_until: Optional[str] = None

class AuthSystem:
    """Corporate Authentication System"""
    
    def __init__(self):
        self.users = self._create_user_database()
        self.active_sessions = {}  # session_id -> user_id
        self.session_timeout = 3600  # 1 hour
        self.max_failed_attempts = 3
        self.lockout_duration = 300  # 5 minutes
        
    def _create_user_database(self) -> Dict[str, User]:
        """Create user database with predefined accounts"""
        users = {}
        
        # Admin users
        users['admin'] = User(
            username='admin',
            password_hash=self._hash_password('admin123'),
            role='admin',
            email='admin@company.com',
            full_name='System Administrator',
            department='IT'
        )
        
        users['john_admin'] = User(
            username='john_admin',
            password_hash=self._hash_password('admin123'),
            role='admin',
            email='john.doe@company.com',
            full_name='John Doe',
            department='IT Security'
        )
        
        # Employee users
        users['employee'] = User(
            username='employee',
            password_hash=self._hash_password('emp123'),
            role='employee',
            email='employee@company.com',
            full_name='Regular Employee',
            department='General'
        )
        
        users['jane_smith'] = User(
            username='jane_smith',
            password_hash=self._hash_password('emp123'),
            role='employee',
            email='jane.smith@company.com',
            full_name='Jane Smith',
            department='HR'
        )
        
        users['mike_wilson'] = User(
            username='mike_wilson',
            password_hash=self._hash_password('emp123'),
            role='employee',
            email='mike.wilson@company.com',
            full_name='Mike Wilson',
            department='Finance'
        )
        
        # Developer users
        users['developer'] = User(
            username='developer',
            password_hash=self._hash_password('dev123'),
            role='developer',
            email='developer@company.com',
            full_name='Software Developer',
            department='Engineering'
        )
        
        users['alex_dev'] = User(
            username='alex_dev',
            password_hash=self._hash_password('dev123'),
            role='developer',
            email='alex.developer@company.com',
            full_name='Alex Developer',
            department='Engineering'
        )
        
        return users
    
    def _hash_password(self, password: str) -> str:
        """Hash password using SHA-256"""
        return hashlib.sha256(password.encode()).hexdigest()
    
    def _verify_password(self, password: str, password_hash: str) -> bool:
        """Verify password against hash"""
        return self._hash_password(password) == password_hash
    
    def _is_account_locked(self, user: User) -> bool:
        """Check if account is locked"""
        if not user.is_locked:
            return False
            
        if user.lock_until:
            lock_time = datetime.strptime(user.lock_until, '%Y-%m-%d %H:%M:%S')
            if datetime.now() > lock_time:
                # Unlock account
                user.is_locked = False
                user.lock_until = None
                user.failed_attempts = 0
                return False
        
        return True
    
    def _check_failed_attempts(self, user: User) -> bool:
        """Check and update failed attempts"""
        user.failed_attempts += 1
        
        if user.failed_attempts >= self.max_failed_attempts:
            # Lock account
            user.is_locked = True
            user.lock_until = (datetime.now() + timedelta(seconds=self.lockout_duration)).strftime('%Y-%m-%d %H:%M:%S')
            return True
        
        return False
    
    def authenticate(self, username: str, password: str) -> Dict:
        """Authenticate user with username and password"""
        result = {
            'success': False,
            'user_id': None,
            'role': None,
            'message': '',
            'session_id': None
        }
        
        # Check if user exists
        if username not in self.users:
            result['message'] = 'Invalid username or password'
            return result
        
        user = self.users[username]
        
        # Check if account is locked
        if self._is_account_locked(user):
            if user.lock_until:
                result['message'] = f'Account locked until {user.lock_until}'
            else:
                result['message'] = 'Account is temporarily locked'
            return result
        
        # Verify password
        if not self._verify_password(password, user.password_hash):
            if self._check_failed_attempts(user):
                result['message'] = f'Account locked due to multiple failed attempts. Try again later.'
            else:
                remaining_attempts = self.max_failed_attempts - user.failed_attempts
                result['message'] = f'Invalid password. {remaining_attempts} attempts remaining.'
            return result
        
        # Successful authentication
        user.failed_attempts = 0  # Reset failed attempts
        user.last_login = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        
        # Create session
        session_id = self._generate_session_id()
        self.active_sessions[session_id] = {
            'user_id': username,
            'role': user.role,
            'created_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'expires_at': (datetime.now() + timedelta(seconds=self.session_timeout)).strftime('%Y-%m-%d %H:%M:%S')
        }
        
        result['success'] = True
        result['user_id'] = username
        result['role'] = user.role
        result['message'] = 'Authentication successful'
        result['session_id'] = session_id
        
        return result
    
    def _generate_session_id(self) -> str:
        """Generate unique session ID"""
        import uuid
        return str(uuid.uuid4())
    
    def validate_session(self, session_id: str) -> Dict:
        """Validate session and return user info"""
        result = {
            'valid': False,
            'user_id': None,
            'role': None,
            'message': ''
        }
        
        if session_id not in self.active_sessions:
            result['message'] = 'Invalid session'
            return result
        
        session = self.active_sessions[session_id]
        
        # Check if session expired
        expires_at = datetime.strptime(session['expires_at'], '%Y-%m-%d %H:%M:%S')
        if datetime.now() > expires_at:
            del self.active_sessions[session_id]
            result['message'] = 'Session expired'
            return result
        
        # Extend session
        session['expires_at'] = (datetime.now() + timedelta(seconds=self.session_timeout)).strftime('%Y-%m-%d %H:%M:%S')
        
        result['valid'] = True
        result['user_id'] = session['user_id']
        result['role'] = session['role']
        
        return result
    
    def logout(self, session_id: str) -> bool:
        """Logout user by removing session"""
        if session_id in self.active_sessions:
            del self.active_sessions[session_id]
            return True
        return False
    
    def get_user_profile(self, username: str) -> Optional[Dict]:
        """Get user profile information"""
        if username not in self.users:
            return None
        
        user = self.users[username]
        return {
            'username': user.username,
            'role': user.role,
            'email': user.email,
            'full_name': user.full_name,
            'department': user.department,
            'last_login': user.last_login,
            'is_locked': user.is_locked,
            'failed_attempts': user.failed_attempts
        }
    
    def get_all_users(self) -> List[Dict]:
        """Get all user profiles (for admin use)"""
        users = []
        for username, user in self.users.items():
            users.append({
                'username': username,
                'role': user.role,
                'email': user.email,
                'full_name': user.full_name,
                'department': user.department,
                'last_login': user.last_login,
                'is_locked': user.is_locked,
                'failed_attempts': user.failed_attempts
            })
        return users

# Global auth system instance
auth_system = AuthSystem()

if __name__ == "__main__":
    # Test authentication system
    auth = AuthSystem()
    
    print("=== Authentication System Test ===")
    
    # Test credentials
    test_cases = [
        ('admin', 'admin123'),  # Should succeed
        ('employee', 'emp123'),  # Should succeed
        ('developer', 'dev123'),  # Should succeed
        ('admin', 'wrong'),  # Should fail
        ('nonexistent', 'pass'),  # Should fail
    ]
    
    for username, password in test_cases:
        print(f"\nTesting: {username} / {password}")
        result = auth.authenticate(username, password)
        print(f"Success: {result['success']}")
        print(f"Message: {result['message']}")
        if result['success']:
            print(f"Session ID: {result['session_id']}")
    
    print("\n=== User Profiles ===")
    users = auth.get_all_users()
    for user in users:
        print(f"{user['username']} ({user['role']}) - {user['full_name']} - {user['department']}")
