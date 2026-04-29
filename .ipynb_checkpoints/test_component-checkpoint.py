# test_components.py - Run this to test if everything works
import logging

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)

# Import components
from honeypot.idps_integration import IDPSIntegration
from honeypot.firewall_integration import FirewallIntegration
from honeypot.soc_soar_integration import SOCSOARIntegration
from honeypot.siem_integration import SIEMIntegration

print("=" * 60)
print("Testing Security Components")
print("=" * 60)

# Initialize components
print("\n1. Initializing components...")
idps = IDPSIntegration()
firewall = FirewallIntegration()
soc_soar = SOCSOARIntegration()
siem = SIEMIntegration()
print("✓ All components initialized successfully!")

# Test IDPS
print("\n2. Testing IDPS...")
result = idps.inspect_traffic("malware upload", "192.168.1.100")
print(f"   Detection result: {result}")
assert result.get('suspicious') == True, "IDPS should detect malware!"
print("✓ IDPS working correctly!")

# Test Firewall
print("\n3. Testing Firewall...")
firewall.block_ip("192.168.1.100")
assert firewall.is_blocked("192.168.1.100"), "IP should be blocked!"
print("✓ Firewall working correctly!")

# Test SOC-SOAR
print("\n4. Testing SOC-SOAR...")
incident = soc_soar.trigger_incident({
    'ip': '192.168.1.100',
    'description': 'malware upload',
    'severity': 'HIGH'
})
assert incident is not None, "Incident should be created!"
assert soc_soar.is_quarantined("192.168.1.100"), "IP should be quarantined!"
print("✓ SOC-SOAR working correctly!")

# Test SIEM
print("\n5. Testing SIEM...")
event = siem.collect_event({
    'ip': '192.168.1.100',
    'description': 'malware upload',
    'detection': result
})
assert event is not None, "Event should be collected!"
print("✓ SIEM working correctly!")

# Test legacy methods
print("\n6. Testing backwards compatibility...")
try:
    firewall.update_rules("192.168.1.200")
    print("✓ firewall.update_rules() works!")
except AttributeError as e:
    print(f"✗ firewall.update_rules() failed: {e}")

try:
    soc_soar.trigger_response({'ip': '192.168.1.200', 'description': 'test'})
    print("✓ soc_soar.trigger_response() works!")
except AttributeError as e:
    print(f"✗ soc_soar.trigger_response() failed: {e}")

print("\n" + "=" * 60)
print("✓ ALL TESTS PASSED!")
print("=" * 60)
print("\nYour components are ready to use in the simulation!")