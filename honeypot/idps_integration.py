# honeypot/idps_integration.py
import logging
from datetime import datetime

class IDPSIntegration:
    def __init__(self):
        # Categorized threat patterns
        self.threat_patterns = {
            'malware': {
                'keywords': ['malware', 'virus', 'trojan', 'ransomware', 'worm', 'rootkit'],
                'severity': 'HIGH',
                'category': 'Malware Detection'
            },
            'exploit': {
                'keywords': ['exploit', 'injection', 'sql injection', 'xss', 'overflow', 'vulnerability'],
                'severity': 'CRITICAL',
                'category': 'Exploit Attempt'
            },
            'ddos': {
                'keywords': ['ddos', 'dos', 'flood', 'amplification'],
                'severity': 'CRITICAL',
                'category': 'DDoS Attack'
            },
            'intrusion': {
                'keywords': ['hacked', 'backdoor', 'shell', 'reverse shell', 'webshell'],
                'severity': 'CRITICAL',
                'category': 'Intrusion Attempt'
            },
            'reconnaissance': {
                'keywords': ['scan', 'probe', 'reconnaissance', 'enumeration', 'discovery'],
                'severity': 'MEDIUM',
                'category': 'Reconnaissance'
            },
            'brute_force': {
                'keywords': ['brute force', 'brute', 'password attack', 'dictionary attack'],
                'severity': 'HIGH',
                'category': 'Brute Force Attack'
            },
            'phishing': {
                'keywords': ['phishing', 'spoof', 'fake login', 'credential harvest'],
                'severity': 'HIGH',
                'category': 'Phishing Attempt'
            },
            'data_exfiltration': {
                'keywords': ['exfiltration', 'data leak', 'unauthorized transfer', 'data theft'],
                'severity': 'CRITICAL',
                'category': 'Data Exfiltration'
            }
        }
        
        # Normal traffic patterns
        self.normal_patterns = [
            'safe browsing', 'normal login', 'legitimate request', 
            'authorized access', 'regular traffic', 'standard operation'
        ]
        
        self.detection_count = 0
        self.normal_count = 0
        
        # Keep old suspicious_keywords for backwards compatibility
        self.suspicious_keywords = ["malware", "attack", "exploit", "ddos", "hacked"]

    def inspect_traffic(self, packet_data, source_ip=None):
        """
        Inspect network traffic for suspicious patterns
        
        Args:
            packet_data (str): The packet data to inspect
            source_ip (str): Source IP address of the packet
            
        Returns:
            dict: Detection result with details
            OR
            bool: True if suspicious (for backwards compatibility)
        """
        packet_lower = packet_data.lower()
        
        # Check if it's normal traffic first
        if any(pattern in packet_lower for pattern in self.normal_patterns):
            self.normal_count += 1
            logging.info(f"[IDPS] Normal traffic detected from {source_ip or 'unknown'}")
            return {
                'suspicious': False,
                'category': 'Normal Traffic',
                'severity': 'NONE',
                'details': packet_data
            }
        
        # Check for suspicious patterns
        for threat_type, threat_info in self.threat_patterns.items():
            for keyword in threat_info['keywords']:
                if keyword in packet_lower:
                    self.detection_count += 1
                    
                    detection_details = {
                        'suspicious': True,
                        'threat_type': threat_type,
                        'category': threat_info['category'],
                        'severity': threat_info['severity'],
                        'keyword': keyword,
                        'source_ip': source_ip,
                        'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                        'details': packet_data
                    }
                    
                    # Log with appropriate severity
                    if threat_info['severity'] == 'CRITICAL':
                        logging.error(
                            f"[IDPS] CRITICAL THREAT - {threat_info['category']} detected: "
                            f"keyword '{keyword}' from {source_ip or 'unknown'}"
                        )
                    elif threat_info['severity'] == 'HIGH':
                        logging.warning(
                            f"[IDPS] HIGH THREAT - {threat_info['category']} detected: "
                            f"keyword '{keyword}' from {source_ip or 'unknown'}"
                        )
                    else:
                        logging.warning(
                            f"[IDPS] MEDIUM THREAT - {threat_info['category']} detected: "
                            f"keyword '{keyword}' from {source_ip or 'unknown'}"
                        )
                    
                    return detection_details
        
        # If no pattern matched, log as unknown traffic
        self.normal_count += 1
        logging.info(f"[IDPS] Unknown traffic pattern from {source_ip or 'unknown'}: {packet_data[:50]}")
        return {
            'suspicious': False,
            'category': 'Unknown Pattern',
            'severity': 'NONE',
            'details': packet_data
        }

    def get_statistics(self):
        """
        Get IDPS detection statistics
        
        Returns:
            dict: Statistics about detections
        """
        total = self.detection_count + self.normal_count
        detection_rate = (self.detection_count / total * 100) if total > 0 else 0
        
        return {
            'total_inspections': total,
            'suspicious_detected': self.detection_count,
            'normal_traffic': self.normal_count,
            'detection_rate': f"{detection_rate:.2f}%"
        }

    def add_custom_pattern(self, threat_type, keywords, severity='MEDIUM', category=None):
        """
        Add custom threat pattern
        
        Args:
            threat_type (str): Type identifier for the threat
            keywords (list): List of keywords to detect
            severity (str): Severity level (LOW, MEDIUM, HIGH, CRITICAL)
            category (str): Category description
        """
        if category is None:
            category = threat_type.replace('_', ' ').title()
            
        self.threat_patterns[threat_type] = {
            'keywords': keywords,
            'severity': severity,
            'category': category
        }
        logging.info(f"[IDPS] Added custom pattern: {threat_type} with {len(keywords)} keywords")

    def reset_statistics(self):
        """Reset detection counters"""
        self.detection_count = 0
        self.normal_count = 0
        logging.info("[IDPS] Statistics reset")