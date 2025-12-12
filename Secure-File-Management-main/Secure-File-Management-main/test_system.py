import os
import encryption_utils

def test_encryption_decryption():
    print("Testing Encryption and Decryption...")
    
    # Create a dummy file
    test_file = "test_file.txt"
    with open(test_file, "w") as f:
        f.write("This is a secret message for the Operating System Project.")
        
    print(f"Created {test_file}")
    
    # Generate Key
    key = encryption_utils.generate_key()
    print(f"Generated Key: {key}")
    
    # Encrypt
    try:
        encrypted_file = encryption_utils.encrypt_file(test_file, key)
        print(f"Encrypted file created: {encrypted_file}")
    except Exception as e:
        print(f"Encryption failed: {e}")
        return

    # Decrypt
    try:
        decrypted_file = encryption_utils.decrypt_file(encrypted_file, key)
        print(f"Decrypted file created: {decrypted_file}")
    except Exception as e:
        print(f"Decryption failed: {e}")
        return
        
    # Verify content
    with open(decrypted_file, "r") as f:
        content = f.read()
        
    if content == "This is a secret message for the Operating System Project.":
        print("SUCCESS: Decrypted content matches original!")
    else:
        print("FAILURE: Content mismatch!")
        print(f"Expected: This is a secret message for the Operating System Project.")
        print(f"Got: {content}")

    # Cleanup
    # os.remove(test_file)
    # os.remove(encrypted_file)
    # os.remove(decrypted_file)

if __name__ == "__main__":
    test_encryption_decryption()
