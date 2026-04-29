# verify_logs.py - Check where logs are being written
import os
import sys
import django

# Setup Django
os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'HoneypotsCybersecurity.settings')
django.setup()

import logging

print("=" * 60)
print("Log File Verification")
print("=" * 60)

# Check if you have these variables defined in your views.py
try:
    from users.views import security_log_file, attack_log_file
    print(f"\n✓ Found log file variables:")
    print(f"  security_log_file: {security_log_file}")
    print(f"  attack_log_file: {attack_log_file}")
    
    # Check if files exist
    print(f"\n📁 File Status:")
    print(f"  security_log_file exists: {os.path.exists(security_log_file)}")
    print(f"  attack_log_file exists: {os.path.exists(attack_log_file)}")
    
    # Check file sizes
    if os.path.exists(security_log_file):
        size = os.path.getsize(security_log_file)
        print(f"  security_log_file size: {size} bytes")
        
        # Show first few lines
        if size > 0:
            print(f"\n📄 First 10 lines of security_log_file:")
            with open(security_log_file, 'r', encoding='utf-8') as f:
                for i, line in enumerate(f):
                    if i >= 10:
                        break
                    print(f"    {i+1}. {line.rstrip()}")
        else:
            print(f"  ⚠️  security_log_file is EMPTY!")
    else:
        print(f"  ⚠️  security_log_file does NOT EXIST!")
    
    if os.path.exists(attack_log_file):
        size = os.path.getsize(attack_log_file)
        print(f"\n  attack_log_file size: {size} bytes")
        
        if size > 0:
            print(f"\n📄 First 10 lines of attack_log_file:")
            with open(attack_log_file, 'r') as f:
                for i, line in enumerate(f):
                    if i >= 10:
                        break
                    print(f"    {i+1}. {line.rstrip()}")
        else:
            print(f"  ⚠️  attack_log_file is EMPTY!")
    else:
        print(f"  ⚠️  attack_log_file does NOT EXIST!")
    
except ImportError as e:
    print(f"\n⚠️  Could not import log file variables: {e}")
    print("   Please check where these are defined in your code")
except Exception as e:
    print(f"\n❌ Error: {e}")

print("\n" + "=" * 60)

# Also check where Python logging is configured
print("\n🔍 Checking Python logging configuration:")
print(f"   Current logging level: {logging.root.level}")
print(f"   Current logging handlers: {len(logging.root.handlers)} handler(s)")

for i, handler in enumerate(logging.root.handlers):
    print(f"\n   Handler {i+1}: {type(handler).__name__}")
    if isinstance(handler, logging.FileHandler):
        print(f"      ✓ File: {handler.baseFilename}")
    if hasattr(handler, 'formatter') and handler.formatter:
        print(f"      Format: {handler.formatter._fmt if hasattr(handler.formatter, '_fmt') else 'Unknown'}")

print("\n" + "=" * 60)