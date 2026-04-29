# check_simulation.py - Verify your simulation code is updated correctly
import os
import sys
import django

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'HoneypotsCybersecurity.settings')
django.setup()

print("=" * 60)
print("Checking Simulation Code")
print("=" * 60)

# Read the views.py file
views_file = 'users/views.py'

try:
    with open(views_file, 'r', encoding='utf-8') as f:
        content = f.read()
    
    print(f"\n✓ Found {views_file}")
    print("\n🔍 Checking for key indicators:\n")
    
    checks = {
        "✓ IDPS returns dict": "detection_result = idps.inspect_traffic(packet" in content,
        "✓ Checks 'suspicious' key": "detection_result.get('suspicious'" in content,
        "✓ Uses firewall.block_ip()": "firewall.block_ip(src_ip)" in content,
        "✓ Uses soc_soar.trigger_incident()": "soc_soar.trigger_incident(" in content,
        "✓ Passes threat_type": "'threat_type'" in content,
        "✓ Passes detection to SIEM": "'detection': detection_result" in content,
    }
    
    old_patterns = {
        "✗ OLD: if idps.inspect_traffic(packet):": "if idps.inspect_traffic(packet):" in content,
        "✗ OLD: firewall.update_rules()": "firewall.update_rules(" in content,
        "✗ OLD: soc_soar.trigger_response()": "soc_soar.trigger_response(" in content,
        "✗ OLD: log_attack_to_file() call": "log_attack_to_file(src_ip, packet)" in content and "# log_attack_to_file" not in content,
    }
    
    all_good = True
    
    for check, passed in checks.items():
        if passed:
            print(f"  {check}")
        else:
            print(f"  ✗ MISSING: {check}")
            all_good = False
    
    print()
    for check, found in old_patterns.items():
        if found:
            print(f"  {check} - NEEDS UPDATE!")
            all_good = False
    
    if all_good:
        print("\n" + "=" * 60)
        print("✅ Simulation code looks CORRECT!")
        print("=" * 60)
        print("\nNow run the simulation from your web interface:")
        print("1. Go to http://localhost:8000/start_simulation/")
        print("2. Wait for it to complete")
        print("3. Check the dashboard at http://localhost:8000/dashboard/")
        print("\nYou should see logs with [IDPS], [FIREWALL], [SOC-SOAR], [SIEM]")
    else:
        print("\n" + "=" * 60)
        print("⚠️  Simulation code needs updates!")
        print("=" * 60)
        print("\nPlease update your simulate_attack() function in views.py")
        print("Make sure it matches the 'Fixed Simulation Function' artifact")
    
    # Show a snippet of the simulate_attack function
    print("\n" + "=" * 60)
    print("📄 Current simulate_attack() function snippet:")
    print("=" * 60)
    
    if "def simulate_attack(" in content:
        start = content.find("def simulate_attack(")
        end = content.find("\n\ndef ", start + 1)
        if end == -1:
            end = start + 1500
        snippet = content[start:end]
        lines = snippet.split('\n')[:30]  # First 30 lines
        for i, line in enumerate(lines, 1):
            print(f"{i:3}. {line}")
    else:
        print("⚠️  Could not find simulate_attack() function!")
        
except FileNotFoundError:
    print(f"❌ Could not find {views_file}")
except Exception as e:
    print(f"❌ Error: {e}")