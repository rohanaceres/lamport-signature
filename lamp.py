import hashlib
import os
import secrets
import random
import datetime

key_size = 256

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

    for i in range(key_size):
        key += generate_sha256_hash(str(random.randint(0, 9999999999)).encode())

    #print(len(key))

    return key

def generate_public_key(priv):
    public_key = ""
    n = 64
    chunks = [priv[i : i + n] for i in range(0, len(priv), n)]
    for c in chunks:
        public_key += generate_sha256_hash(c.encode())
    
    return public_key

def get_signature(input, secret_1, secret_2):
    signature = ""
    main_index = 0

    #print(len(input))

    # Split secret key into 256 chunks of 32 bytes each
    n = 64
    secret_1_chunks = [secret_1[i : i + n] for i in range(0, len(secret_1), n)]
    secret_2_chunks = [secret_2[i : i + n] for i in range(0, len(secret_2), n)]

    #print(len(secret_1_chunks))
    #print(len(secret_2_chunks))

    # Iterate over input to select blocks from private keys depending on the 
    # input message
    for i in input:
        if (i == 0):
            signature += secret_1_chunks[main_index]
        else:
            signature += secret_2_chunks[main_index]
        main_index += 1
    
    #print(signature)
    return signature

def check_message(message, signature, pub_1, pub_2):
    # Break signature into chunks to be able to verify each block later
    n = 64
    sig_chunks = [signature[i : i + n] for i in range(0, len(signature), n)]
    pub_1_chunks = [pub_1[i : i + n] for i in range(0, len(pub_1), n)]
    pub_2_chunks = [pub_2[i : i + n] for i in range(0, len(pub_2), n)]

    main_index = 0
    success = True

    for m in message:
        selected_chunk = ""

        if (m == 0):
            selected_chunk = pub_1_chunks[main_index]
        else:
            selected_chunk = pub_2_chunks[main_index]

        temp = generate_sha256_hash(sig_chunks[main_index].encode())

        if (temp != selected_chunk):
            print(f"Signature failure. Iteration: {main_index}")
            success = False
            break

        main_index += 1

    if (success):
        print("Signature checks.")

def get_new_message_to_sign():
    msg = f"Hi {random.randint(0, 9999999999)}"
    return hex_string_to_binary(generate_sha256_hash(msg.encode()))

def compute_disclosure_of_a_secret_key(idx, signature, message, hacked):
    if hacked == "":
        hacked = hacked.rjust(len(signature), '%')

    main_index = 0

    n = 64
    sig_chunks = [signature[i : i + n] for i in range(0, len(signature), n)]
    hacked_chunks = [hacked[i : i + n] for i in range(0, len(hacked), n)]

    print(len(sig_chunks))
    print(len(hacked_chunks))

    for m in message:
        if (m == idx):
            hacked_chunks[main_index] = sig_chunks[main_index]
        
        main_index += 1

    return "".join(hacked_chunks)

if __name__ == "__main__":
    # Secret key generation
    # Setup first secret key (0)
    secret_key_one = generate_secret_key()
    print(f"Length of private key #0: {len(secret_key_one)}")

    # Setup second secret key (1)
    secret_key_two = generate_secret_key()
    print(f"Length of private key #1: {len(secret_key_two)}")

    # Public key generation
    # Setup of the first public key, which is the hash(secret_key_one)
    public_key_one = generate_public_key(secret_key_one)
    print(f"Length of public key #0: {len(public_key_one)}")

    # Setup of the second public key, which is the hash(secret_key_two)
    public_key_two = generate_public_key(secret_key_two)
    print(f"Length of public key #1: {len(public_key_two)}")

    # Hack signature flow
    # Setup message to sign
    hacked_secret_key_one = ""
    hacked_secret_key_two = ""
    full_disclosure = False
    i = 0
    while (full_disclosure == False):
        hash_to_sign = get_new_message_to_sign()
        
        # Setup signature
        signature = get_signature(hash_to_sign, secret_key_one, secret_key_two)
        print(f"Length of signature: {len(signature)}")

        check_message(hash_to_sign, signature, public_key_one, public_key_two)

        hacked_secret_key_one = compute_disclosure_of_a_secret_key(0, signature, hash_to_sign, hacked_secret_key_one)
        hacked_secret_key_two = compute_disclosure_of_a_secret_key(1, signature, hash_to_sign, hacked_secret_key_two)

        #print(hacked_secret_key_one)
        #print(hacked_secret_key_two)

        i += 1
        print(f"Iteration {i}")

        if (hacked_secret_key_one == secret_key_one and hacked_secret_key_two == secret_key_two):
            print("Secret keys disclosured!")
            full_disclosure = True
