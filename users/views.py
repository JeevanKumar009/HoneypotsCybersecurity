# Create your views here.
from django.shortcuts import render, HttpResponse
from django.contrib import messages
from .forms import UserRegistrationForm
from .models import UserRegistrationModel, TokenCountModel, UserFilesModel
from django.conf import settings
from django.core.files.storage import FileSystemStorage
from datetime import datetime, timedelta
from jose import JWTError, jwt
import numpy as np
import os
from logging.handlers import RotatingFileHandler
import threading
import logging
import time
import random

SECRET_KEY = "ce9941882f6e044f9809bcee90a2992b4d9d9c21235ab7c537ad56517050f26b"
ALGORITHM = "HS256"

import socket


def get_ipv4_address():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception as e:
        return f"Error: {e}"


def create_access_token(data: dict):
    to_encode = data.copy()
    expire = datetime.utcnow() + timedelta(minutes=15)
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt


def verify_token(token: str):
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        return payload
    except JWTError:
        raise HttpResponse(
            status_code=HttpResponse(status=204),
            detail="Could not validate credentials",
        )


def UserRegisterActions(request):
    if request.method == 'POST':
        form = UserRegistrationForm(request.POST)
        if form.is_valid():
            print('Data is Valid')
            loginId = form.cleaned_data['loginid']
            TokenCountModel.objects.create(loginid=loginId, count=0)
            form.save()
            messages.success(request, 'You have been successfully registered')
            form = UserRegistrationForm()
            return render(request, 'UserRegistrations.html', {'form': form})
        else:
            messages.success(request, 'Email or Mobile Already Existed')
            print("Invalid form")
    else:
        form = UserRegistrationForm()
    return render(request, 'UserRegistrations.html', {'form': form})


def UserLoginCheck(request):
    if request.method == "POST":
        loginid = request.POST.get('loginid')
        pswd = request.POST.get('pswd')
        print("Login ID = ", loginid, ' Password = ', pswd)
        try:
            check = UserRegistrationModel.objects.get(loginid=loginid, password=pswd)
            status = check.status
            print('Status is = ', status)
            if status == "activated":
                request.session['id'] = check.id
                request.session['loggeduser'] = check.name
                request.session['loginid'] = loginid
                request.session['email'] = check.email
                data = {'loginid': loginid}
                token_jwt = create_access_token(data)
                request.session['token'] = token_jwt
                print("User id At", check.id, status)
                return render(request, 'users/UserHomePage.html', {'ip': get_ipv4_address()})
            else:
                messages.success(request, 'Your Account Not at activated')
                return render(request, 'UserLogin.html')
        except Exception as e:
            print('Exception is ', str(e))
            pass
        messages.success(request, 'Invalid Login id and password')
    return render(request, 'UserLogin.html', {})

# Add these views to users/views.py

from django.shortcuts import render, redirect
from django.contrib import messages
from .models import UserRegistrationModel

def profile(request):
    """Display user profile"""
    if 'loginid' not in request.session:
        return redirect('login')
    
    try:
        user = UserRegistrationModel.objects.get(loginid=request.session['loginid'])
        return render(request, 'users/profile.html', {'user': user})
    except UserRegistrationModel.DoesNotExist:
        messages.error(request, "User not found")
        return redirect('login')


def update_profile(request):
    """Update user profile"""
    if 'loginid' not in request.session:
        return redirect('login')
    
    try:
        user = UserRegistrationModel.objects.get(loginid=request.session['loginid'])
        
        if request.method == 'POST':
            # Get form data
            name = request.POST.get('name')
            mobile = request.POST.get('mobile')
            email = request.POST.get('email')
            locality = request.POST.get('locality')
            address = request.POST.get('address')
            city = request.POST.get('city')
            state = request.POST.get('state')
            
            # Validate unique fields (mobile and email)
            # Check if mobile is being changed and if it's already taken by another user
            if mobile != user.mobile:
                if UserRegistrationModel.objects.filter(mobile=mobile).exclude(loginid=user.loginid).exists():
                    messages.error(request, "Mobile number already registered by another user")
                    return render(request, 'users/update_profile.html', {'user': user})
            
            # Check if email is being changed and if it's already taken by another user
            if email != user.email:
                if UserRegistrationModel.objects.filter(email=email).exclude(loginid=user.loginid).exists():
                    messages.error(request, "Email already registered by another user")
                    return render(request, 'users/update_profile.html', {'user': user})
            
            # Update user information
            user.name = name
            user.mobile = mobile
            user.email = email
            user.locality = locality
            user.address = address
            user.city = city
            user.state = state
            user.save()
            
            messages.success(request, "Profile updated successfully!")
            return redirect('profile')
        
        return render(request, 'users/update_profile.html', {'user': user})
        
    except UserRegistrationModel.DoesNotExist:
        messages.error(request, "User not found")
        return redirect('login')


def change_password(request):
    """Change user password"""
    if 'loginid' not in request.session:
        return redirect('login')
    
    try:
        user = UserRegistrationModel.objects.get(loginid=request.session['loginid'])
        
        if request.method == 'POST':
            current_password = request.POST.get('current_password')
            new_password = request.POST.get('new_password')
            confirm_password = request.POST.get('confirm_password')
            
            # Verify current password
            if user.password != current_password:
                messages.error(request, "Current password is incorrect")
                return render(request, 'users/change_password.html', {'user': user})
            
            # Check if new passwords match
            if new_password != confirm_password:
                messages.error(request, "New passwords do not match")
                return render(request, 'users/change_password.html', {'user': user})
            
            # Check password length
            if len(new_password) < 6:
                messages.error(request, "Password must be at least 6 characters long")
                return render(request, 'users/change_password.html', {'user': user})
            
            # Update password
            user.password = new_password
            user.save()
            
            messages.success(request, "Password changed successfully!")
            return redirect('profile')
        
        return render(request, 'users/change_password.html', {'user': user})
        
    except UserRegistrationModel.DoesNotExist:
        messages.error(request, "User not found")
        return redirect('login')

def UserHome(request):
    return render(request, 'users/UserHomePage.html', {'ip': get_ipv4_address()})


def DatasetView(request):
    return render(request, 'users/viewdataset.html', {})

# ====================================
# LOGGING SETUP
# ====================================
import os
import logging
from datetime import datetime
from django.conf import settings

# Define both log files
attack_log_file = os.path.join(settings.BASE_DIR, 'attack_logs.txt')
security_log_file = os.path.join(settings.BASE_DIR, 'security_simulation.log')

# Configure Python logging to write to security_simulation.log
# This will be used by all components (IDPS, Firewall, SOC-SOAR, SIEM)
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s",
    handlers=[
        logging.FileHandler(security_log_file, encoding='utf-8'),
        logging.StreamHandler()  # Also print to console
    ]
)


def log_attack_to_file(ip, description):
    """
    DEPRECATED: This function is no longer needed as we log through components.
    Kept for backwards compatibility only.
    
    The proper logging flow is:
    1. IDPS detects threat -> logs to security_simulation.log
    2. Firewall blocks IP -> logs to security_simulation.log  
    3. SOC-SOAR creates incident -> logs to security_simulation.log
    4. SIEM collects event -> logs to security_simulation.log
    """
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    # Only log to attack_logs.txt for backwards compatibility
    with open(attack_log_file, "a") as f:
        f.write(f"[{timestamp}] Attack detected from {ip}: {description}\n")
    
    # Don't write to security_simulation.log here because the components already do it
    # This prevents duplicate entries in the dashboard

# ====================================
# FIXED SIMULATION
# ====================================
from honeypot.basic_honeypot import BasicHoneypot
from honeypot.idps_integration import IDPSIntegration
from honeypot.firewall_integration import FirewallIntegration
from honeypot.soc_soar_integration import SOCSOARIntegration
from honeypot.siem_integration import SIEMIntegration
from honeypot.ai_ml_module import AIMLModule
import random
import time
import threading
import logging


def simulate_attack(idps, firewall, soc_soar, siem, attacker_ips):
    """
    This function should call the actual components!
    """
    payloads = [
        "normal login", "ddos attempt", "phishing payload", "exploit SQL injection",
        "safe browsing", "malware upload", "reconnaissance scan", "port scan attempt", "hacked shell"
    ]
    
    for _ in range(30):
        packet = random.choice(payloads)
        src_ip = random.choice(attacker_ips)
        
        # Log incoming packet
        logging.info(f"[SIMULATION] Incoming packet: '{packet}' from {src_ip}")

        # ⚠️ THIS IS THE KEY PART - Call the actual components!
        detection_result = idps.inspect_traffic(packet, src_ip)  # ← Returns dict
        
        if detection_result.get('suspicious', False):  # ← Check if suspicious
            firewall.block_ip(src_ip)  # ← This logs [FIREWALL] ...
            
            incident_detail = {
                "ip": src_ip,
                "description": packet,
                "threat_type": detection_result.get('threat_type', 'unknown'),
                "category": detection_result.get('category', 'Unknown'),
                "severity": detection_result.get('severity', 'MEDIUM'),
            }
            soc_soar.trigger_incident(incident_detail)  # ← This logs [SOC-SOAR] ...
            
            siem.collect_event({
                "ip": src_ip,
                "description": packet,
                "detection": detection_result
            })  # ← This logs [SIEM] ...
            
            # ⚠️ DON'T call log_attack_to_file() - it's redundant!

        time.sleep(random.uniform(0.1, 0.5))

def start_simulation(request):
    """Enhanced simulation function with proper component integration"""
    
    # Clear and reconfigure logging
    for handler in logging.root.handlers[:]:
        logging.root.removeHandler(handler)
    
    # Configure logging to write to security_simulation.log
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(levelname)s - %(message)s',
        handlers=[
            logging.FileHandler(security_log_file, mode='w', encoding='utf-8'),
            logging.StreamHandler()
        ],
        force=True
    )
    
    logging.info(f"[SIMULATION] ========================================")
    logging.info(f"[SIMULATION] Security Simulation Started")
    logging.info(f"[SIMULATION] Log file: {security_log_file}")
    logging.info(f"[SIMULATION] Timestamp: {datetime.now()}")
    logging.info(f"[SIMULATION] ========================================")
    
    # Clear attack log file
    with open(attack_log_file, 'w') as file:
        file.write('')
    
    # Initialize all security components
    honeypot = BasicHoneypot()
    idps = IDPSIntegration()
    firewall = FirewallIntegration()
    soc_soar = SOCSOARIntegration()
    siem = SIEMIntegration()
    ai_ml = AIMLModule()
    
    # Start honeypot in background
    threading.Thread(target=honeypot.start_honeypot, daemon=True).start()
    time.sleep(2)

    # Simulated attacker IPs
    attacker_ips = [
        "192.168.1.10", "192.168.1.15", "192.168.1.20",
        "192.168.1.25", "192.168.1.50", "192.168.1.100", "192.168.1.200"
    ]

    # Run the attack simulation
    logging.info("[SIMULATION] Starting attack simulation...")
    simulate_attack(idps, firewall, soc_soar, siem, attacker_ips)
    logging.info("[SIMULATION] Attack simulation completed")

    # Analyze collected events in SIEM
    try:
        siem.get_statistics()
    except AttributeError:
        # If analyze_events doesn't exist, use get_statistics
        pass
    
    # AI/ML Analysis (if available)
    try:
        ai_ml.train_and_predict()
    except Exception as e:
        logging.warning(f"[AI-ML] Could not run analysis: {str(e)}")
    
    # Read attack log for display
    try:
        with open(attack_log_file, 'r') as file:
            lines = file.readlines()
        lines = [line.strip() for line in lines]
    except FileNotFoundError:
        lines = []

    return render(request, "users/simulation_results.html", {
        "data": lines,
        'ip': get_ipv4_address(),
        'total_attacks': len(lines),
        'simulation_complete': True
    })

def threat_probability(request):
    """Enhanced threat probability function with proper component integration"""
    
    # Clear and reconfigure logging
    for handler in logging.root.handlers[:]:
        logging.root.removeHandler(handler)
    
    # Configure logging to write to security_simulation.log
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(levelname)s - %(message)s',
        handlers=[
            logging.FileHandler(security_log_file, mode='w', encoding='utf-8'),
            logging.StreamHandler()
        ],
        force=True
    )
    
    logging.info(f"[SIMULATION] ========================================")
    logging.info(f"[SIMULATION] Threat Probability Analysis Started")
    logging.info(f"[SIMULATION] Log file: {security_log_file}")
    logging.info(f"[SIMULATION] Timestamp: {datetime.now()}")
    logging.info(f"[SIMULATION] ========================================")
    
    # Initialize all security components
    honeypot = BasicHoneypot()
    idps = IDPSIntegration()
    firewall = FirewallIntegration()
    soc_soar = SOCSOARIntegration()
    siem = SIEMIntegration()
    ai_ml = AIMLModule()

    # Start honeypot in background
    threading.Thread(target=honeypot.start_honeypot, daemon=True).start()
    time.sleep(2)

    # Simulated attacker IPs
    attacker_ips = [
        "192.168.1.10", "192.168.1.15", "192.168.1.20",
        "192.168.1.25", "192.168.1.50", "192.168.1.100", "192.168.1.200"
    ]

    # Run the attack simulation with proper component integration
    logging.info("[SIMULATION] Running attack simulation...")
    simulate_attack(idps, firewall, soc_soar, siem, attacker_ips)
    logging.info("[SIMULATION] Attack simulation completed")

    # Analyze collected events in SIEM
    try:
        siem.get_statistics()
    except AttributeError:
        # If analyze_events doesn't exist, use get_statistics
        pass

    # AI/ML Analysis
    logging.info("[AI-ML] Starting AI/ML analysis...")
    
    # Train Isolation Forest for anomaly detection
    logging.info("[AI-ML] Training Isolation Forest model...")
    X_train = np.random.normal(0, 1, (100, 2))
    ai_ml.train_isolation_forest(X_train)

    # Test anomaly detection
    logging.info("[AI-ML] Predicting anomalies...")
    X_test = np.random.normal(3, 1, (20, 2))
    anomalies = ai_ml.predict_anomaly(X_test)
    logging.info(f"[AI-ML] Anomaly detection results: {anomalies}")

    # Train Neural Network for threat classification
    logging.info("[AI-ML] Training Neural Network...")
    X_train_nn = np.random.rand(50, 2)
    y_train_nn = np.random.randint(0, 2, 50)
    ai_ml.train_simple_nn(X_train_nn, y_train_nn)

    # Predict threat levels
    logging.info("[AI-ML] Predicting threat level...")
    X_new = np.random.rand(10, 2)
    threat_probs = ai_ml.predict_threat_level(X_new)
    logging.info(f"[AI-ML] Threat prediction probabilities: {threat_probs}")

    logging.info("=" * 60)
    logging.info("🚀 Full attack simulation with AI/ML analysis completed!")
    logging.info("=" * 60)
    
    return render(request, "users/threat_prob.html", {
        "data": threat_probs, 
        'ip': get_ipv4_address(),
        'anomalies_detected': int(np.sum(anomalies == -1)),
        'simulation_complete': True
    })

def dashboard(request):
    """
    Dashboard view to display real-time security metrics and statistics
    """
    try:
        # Use security_simulation.log for dashboard
        log_file_path = security_log_file
        
        # Check if file exists, create if not
        if not os.path.exists(log_file_path):
            with open(log_file_path, 'w', encoding='utf-8') as f:
                f.write(f"# Security Simulation Log - Created {datetime.now()}\n")
        
        # Read all logs
        all_logs = []
        if os.path.exists(log_file_path):
            with open(log_file_path, 'r', encoding='utf-8') as file:
                all_logs = [line.strip() for line in file.readlines() 
                           if line.strip() and not line.startswith('#')]
        
        # If security_simulation.log is empty, try reading from attack_logs.txt
        if not all_logs and os.path.exists(attack_log_file):
            with open(attack_log_file, 'r') as file:
                attack_lines = [line.strip() for line in file.readlines() if line.strip()]
                # Convert attack_logs format to security_simulation format
                for line in attack_lines:
                    all_logs.append(f"WARNING - {line}")
        
        # Initialize counters
        total_attacks = 0
        total_info_events = 0
        attack_types = {}
        attacker_ips = {}
        
        # Component-wise separation
        firewall_blocks = []
        idps_detections = []
        soc_incidents = []
        siem_events = []
        quarantine_actions = []
        
        # Severity-wise separation
        warning_logs = []
        info_logs = []
        
        # Debug: Print first few logs to understand format
        if all_logs:
            print(f"[DEBUG] Total logs found: {len(all_logs)}")
            print(f"[DEBUG] First 3 logs:")
            for i, log in enumerate(all_logs[:3]):
                print(f"  {i+1}. {log}")
        
        for log_entry in all_logs:
            # Separate by severity
            if 'WARNING' in log_entry or 'ERROR' in log_entry:
                warning_logs.append(log_entry)
                total_attacks += 1
            elif 'INFO' in log_entry:
                info_logs.append(log_entry)
                total_info_events += 1
            
            # Separate by component (more flexible matching)
            if '[FIREWALL]' in log_entry:
                if 'Blocking' in log_entry or 'Block' in log_entry or 'Blocked' in log_entry:
                    firewall_blocks.append(log_entry)
            
            if '[IDPS]' in log_entry:
                if 'Suspicious' in log_entry or 'detected' in log_entry or 'THREAT' in log_entry:
                    idps_detections.append(log_entry)
            
            if '[SOC-SOAR]' in log_entry:
                if 'Incident triggered' in log_entry or 'Incident' in log_entry:
                    soc_incidents.append(log_entry)
                elif 'Auto-quarantine' in log_entry or 'quarantine' in log_entry.lower():
                    quarantine_actions.append(log_entry)
            
            if '[SIEM]' in log_entry:
                if 'Event collected' in log_entry or 'Event' in log_entry:
                    siem_events.append(log_entry)
            
            # Extract attack information (only for WARNING logs)
            if any(keyword in log_entry for keyword in 
                   ['WARNING', 'Attack detected', 'Suspicious', 'Blocking', 'Incident',
                    'ddos', 'exploit', 'malware', 'phishing', 'scan']):
                
                # Extract IP addresses
                words = log_entry.split()
                for word in words:
                    # Check for IP patterns
                    if any(word.startswith(prefix) for prefix in ['192.168.', '10.0.', '172.16.']):
                        ip = word.rstrip(',.:;')
                        attacker_ips[ip] = attacker_ips.get(ip, 0) + 1
                        break
                
                # Count attack types
                log_lower = log_entry.lower()
                if 'ddos' in log_lower:
                    attack_types['DDoS Attack'] = attack_types.get('DDoS Attack', 0) + 1
                elif 'sql' in log_lower and 'injection' in log_lower:
                    attack_types['SQL Injection'] = attack_types.get('SQL Injection', 0) + 1
                elif 'malware' in log_lower:
                    attack_types['Malware'] = attack_types.get('Malware', 0) + 1
                elif 'exploit' in log_lower:
                    attack_types['Exploit'] = attack_types.get('Exploit', 0) + 1
                elif 'phishing' in log_lower:
                    attack_types['Phishing'] = attack_types.get('Phishing', 0) + 1
                elif 'brute force' in log_lower or 'brute' in log_lower:
                    attack_types['Brute Force'] = attack_types.get('Brute Force', 0) + 1
                elif 'xss' in log_lower:
                    attack_types['XSS Attack'] = attack_types.get('XSS Attack', 0) + 1
                elif 'scan' in log_lower or 'reconnaissance' in log_lower:
                    attack_types['Reconnaissance'] = attack_types.get('Reconnaissance', 0) + 1
                elif 'port scan' in log_lower:
                    attack_types['Port Scan'] = attack_types.get('Port Scan', 0) + 1
                elif 'hacked' in log_lower:
                    attack_types['Hacked/Shell Access'] = attack_types.get('Hacked/Shell Access', 0) + 1
                else:
                    attack_types['Other'] = attack_types.get('Other', 0) + 1
        
        # Debug: Print component counts
        print(f"[DEBUG] Component counts:")
        print(f"  Firewall blocks: {len(firewall_blocks)}")
        print(f"  IDPS detections: {len(idps_detections)}")
        print(f"  SOC incidents: {len(soc_incidents)}")
        print(f"  Quarantine actions: {len(quarantine_actions)}")
        print(f"  SIEM events: {len(siem_events)}")
        print(f"  Warning logs: {len(warning_logs)}")
        print(f"  Info logs: {len(info_logs)}")
        
        # Get top 5 attacker IPs
        top_attackers = sorted(attacker_ips.items(), key=lambda x: x[1], reverse=True)[:5]
        
        # Calculate threat level
        if total_attacks == 0:
            threat_level, threat_color = "Low", "low"
        elif total_attacks < 20:
            threat_level, threat_color = "Medium", "medium"
        else:
            threat_level, threat_color = "High", "high"
        
        context = {
            'total_attacks': total_attacks,
            'total_info_events': total_info_events,
            'attack_types': attack_types,
            'top_attackers': top_attackers,
            
            # Component-wise data
            'firewall_blocks': firewall_blocks[-10:][::-1],
            'firewall_count': len(firewall_blocks),
            'idps_detections': idps_detections[-10:][::-1],
            'idps_count': len(idps_detections),
            'soc_incidents': soc_incidents[-10:][::-1],
            'soc_count': len(soc_incidents),
            'quarantine_actions': quarantine_actions[-10:][::-1],
            'quarantine_count': len(quarantine_actions),
            'siem_events': siem_events[-10:][::-1],
            'siem_count': len(siem_events),
            
            # Severity-wise data
            'warning_logs': warning_logs[-20:][::-1],
            'info_logs': info_logs[-20:][::-1],
            'recent_attacks': warning_logs[-20:][::-1] if warning_logs else [],
            
            'threat_level': threat_level,
            'threat_color': threat_color,
            'ip': get_ipv4_address(),
            'log_file_path': log_file_path,
            'log_file_exists': os.path.exists(log_file_path),
            'total_log_lines': len(all_logs)
        }
        
        return render(request, 'users/dashboard.html', context)
        
    except Exception as e:
        import traceback
        print(f"Dashboard error: {str(e)}")
        print(traceback.format_exc())
        logging.error(f"Dashboard error: {str(e)}")
        
        return render(request, 'users/dashboard.html', {
            'error': str(e),
            'total_attacks': 0,
            'total_info_events': 0,
            'attack_types': {},
            'top_attackers': [],
            'firewall_blocks': [],
            'firewall_count': 0,
            'idps_detections': [],
            'idps_count': 0,
            'soc_incidents': [],
            'soc_count': 0,
            'quarantine_actions': [],
            'quarantine_count': 0,
            'siem_events': [],
            'siem_count': 0,
            'warning_logs': [],
            'info_logs': [],
            'recent_attacks': [],
            'threat_level': 'Unknown',
            'threat_color': 'low',
            'ip': get_ipv4_address(),
            'log_file_path': security_log_file,
            'log_file_exists': False,
            'total_log_lines': 0
        })