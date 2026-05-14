import boto3
import os
import csv
import struct
import base64
from datetime import datetime
from cryptography.fernet import Fernet

# ⚙️ YOUR CONFIG
BUCKET = 'secure-vault-yourname'   # ← change this to your exact S3 bucket name
KMS_KEY_ID = 'arn:aws:kms:us-east-1:471112727083:key/fa0314a9-2d75-4cf3-9b8f-d99160357147'

s3  = boto3.client('s3',  region_name='us-east-1')
kms = boto3.client('kms', region_name='us-east-1')
LOG_FILE = 'audit_log.csv'

def log_action(action, filename):
    with open(LOG_FILE, 'a', newline='') as f:
        writer = csv.writer(f)
        writer.writerow([datetime.now(), action, filename])
    print(f"📋 Logged: {action} → {filename}")

def base64_key(raw_key):
    return base64.urlsafe_b64encode(raw_key[:32])

def encrypt_and_upload(filepath):
    filepath = filepath.strip().strip('"')
    if not os.path.isfile(filepath):
        print(f"❌ File not found: {filepath}")
        return

    with open(filepath, 'rb') as f:
        data = f.read()

    print("🔑 Requesting data key from KMS...")
    response = kms.generate_data_key(KeyId=KMS_KEY_ID, KeySpec='AES_256')
    plain_key     = response['Plaintext']
    encrypted_key = response['CiphertextBlob']

    print("🔒 Encrypting file locally...")
    fernet = Fernet(base64_key(plain_key))
    encrypted_data = fernet.encrypt(data)

    key_len = len(encrypted_key)
    payload = struct.pack('>I', key_len) + encrypted_key + encrypted_data

    filename = os.path.basename(filepath)
    print(f"☁️  Uploading to S3 bucket: {BUCKET}...")
    s3.put_object(Bucket=BUCKET, Key=filename, Body=payload)
    print(f"✅ Encrypted & Uploaded: {filename}")
    log_action('UPLOAD', filename)

def download_and_decrypt(filename):
    filename = filename.strip().strip('"')
    print(f"⬇️  Downloading {filename} from S3...")
    try:
        obj = s3.get_object(Bucket=BUCKET, Key=filename)
    except Exception:
        print(f"❌ File '{filename}' not found in vault.")
        return

    payload = obj['Body'].read()

    key_len        = struct.unpack('>I', payload[:4])[0]
    encrypted_key  = payload[4: 4 + key_len]
    encrypted_data = payload[4 + key_len:]

    print("🔑 Decrypting key with KMS...")
    plain_key = kms.decrypt(CiphertextBlob=encrypted_key)['Plaintext']

    print("🔓 Decrypting file locally...")
    fernet = Fernet(base64_key(plain_key))
    decrypted_data = fernet.decrypt(encrypted_data)

    output = f"decrypted_{filename}"
    with open(output, 'wb') as f:
        f.write(decrypted_data)
    print(f"✅ Saved decrypted file as: {output}")
    log_action('DOWNLOAD', filename)

def list_files():
    response = s3.list_objects_v2(Bucket=BUCKET)
    if 'Contents' not in response:
        print("🪣 Vault is empty.")
        return
    print("\n📦 Files in your Vault:")
    for obj in response['Contents']:
        print(f"  - {obj['Key']}  ({obj['Size']} bytes)")

if __name__ == "__main__":
    print("\n🔐 Secure File Vault")
    print("1. Upload & Encrypt a file")
    print("2. Download & Decrypt a file")
    print("3. List files in vault")
    choice = input("\nChoose (1/2/3): ")

    if choice == '1':
        path = input("Enter file path to upload: ")
        encrypt_and_upload(path)
    elif choice == '2':
        name = input("Enter filename to download: ")
        download_and_decrypt(name)
    elif choice == '3':
        list_files()
    else:
        print("❌ Invalid choice.")