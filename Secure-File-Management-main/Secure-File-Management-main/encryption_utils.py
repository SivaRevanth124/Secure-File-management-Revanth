import os
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
import secrets
import base64

# Constants
KEY_SIZE = 32  # 256 bits for AES-256
IV_SIZE = 16   # 128 bits for AES block size
SALT_SIZE = 16

def generate_key():
    """Generates a random 256-bit key and returns it as a hex string."""
    return secrets.token_hex(KEY_SIZE)

def get_key_bytes(key_hex):
    """Converts hex key to bytes."""
    try:
        return bytes.fromhex(key_hex)
    except ValueError:
        raise ValueError("Invalid key format")

def encrypt_file(file_path, key_hex):
    """
    Encrypts a file using AES-256-CBC.
    Returns the path to the encrypted file.
    """
    key = get_key_bytes(key_hex)
    iv = os.urandom(IV_SIZE)
    
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    
    with open(file_path, 'rb') as f:
        data = f.read()
        
    # Pad data to be multiple of block size (128 bits)
    padder = padding.PKCS7(algorithms.AES.block_size).padder()
    padded_data = padder.update(data) + padder.finalize()
    
    encrypted_data = encryptor.update(padded_data) + encryptor.finalize()
    
    # Prepend IV to the encrypted data
    final_data = iv + encrypted_data
    
    encrypted_file_path = file_path + ".enc"
    with open(encrypted_file_path, 'wb') as f:
        f.write(final_data)
        
    return encrypted_file_path

def decrypt_file(file_path, key_hex):
    """
    Decrypts a file using AES-256-CBC.
    Returns the path to the decrypted file.
    """
    key = get_key_bytes(key_hex)
    
    with open(file_path, 'rb') as f:
        file_data = f.read()
        
    if len(file_data) < IV_SIZE:
        raise ValueError("File is too short or corrupt")
        
    iv = file_data[:IV_SIZE]
    encrypted_data = file_data[IV_SIZE:]
    
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    
    padded_data = decryptor.update(encrypted_data) + decryptor.finalize()
    
    # Unpad data
    unpadder = padding.PKCS7(algorithms.AES.block_size).unpadder()
    data = unpadder.update(padded_data) + unpadder.finalize()
    
    # Determine output filename (remove .enc if present, else add .dec)
    if file_path.endswith(".enc"):
        decrypted_file_path = file_path[:-4]
    else:
        decrypted_file_path = file_path + ".dec"
        
    with open(decrypted_file_path, 'wb') as f:
        f.write(data)
        
    return decrypted_file_path
