import hashlib
import os
import secrets
import random
import datetime

def generate_sha256_hash(data):
    # Create a SHA-256 hash object
    sha256_hash = hashlib.sha256()
    
    # Update the hash object with the data
    sha256_hash.update(data)
    
    # Get the hexadecimal representation of the hash
    hash_hex = sha256_hash.hexdigest()
    
    return hash_hex

def hex_string_to_binary(hex_string):
    try:
        # Convert the hexadecimal string to bytes
        byte_data = bytes.fromhex(hex_string)

        # Convert bytes to binary representation
        binary_representation = ''.join(format(byte, '08b') for byte in byte_data)

        # Create a byte array from the binary representation
        byte_array = bytearray()
        for i in binary_representation:
            byte_array.append(1 if i == "1" else 0)

        return byte_array
    except ValueError:
        raise ValueError("Invalid hexadecimal string")

def generate_secret_key():
    key = ""

    for i in range(256):
        key += generate_sha256_hash(str(random.randint(0, 9999999999)).encode())

    #print(len(key))

    return key

def get_signature(input, secret_1, secret_2):
    signature = bytearray()
    main_index = 0
    for i in input:
        if (i == 0):
            signature.append(secret_1[main_index])
        else:
            signature.append(secret_2[main_index])
        main_index += 1
    
    return signature

def check_message(message, signature, pub_1, pub_2):
    # First lets check if signature is valid

    
    discover_secret_1 = bytearray()
    discover_secret_2 = bytearray()




if __name__ == "__main__":
    # Setup message to sign
    msg = "Hi"
    hash_to_sign = hex_string_to_binary(generate_sha256_hash(msg.encode()))
    #print(hash_to_sign)

    # Secret key generation
    # Setup first secret key (0)
    secret_key_one = generate_secret_key()

    print(len(hex_string_to_binary(secret_key_one)))

    # Setup second secret key (1)
    secret_key_two = generate_secret_key()

    #print(hex_string_to_binary(secret_key_two))

    # Public key generation
    # Setup of the first public key, which is the hash(secret_key_one)
    public_key_one = generate_sha256_hash(secret_key_one.encode())

    # Setup of the second public key, which is the hash(secret_key_two)
    public_key_two = generate_sha256_hash(secret_key_two.encode())

    # Signature flow
    signature = get_signature(hash_to_sign, hex_string_to_binary(secret_key_one), hex_string_to_binary(secret_key_two))
    #print(signature)

    check_message(hash_to_sign, signature, public_key_one, public_key_two)
