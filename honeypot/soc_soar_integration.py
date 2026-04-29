# honeypot/soc_soar_integration.py
import logging
from datetime import datetime

class SOCSOARIntegration:
    def __init__(self):
        self.incidents = []
        self.incident_count = 0
        self.quarantined_ips = set()
        self.responses = []

    def trigger_response(self, incident_data):
        """
        Legacy method - Trigger automated response to security incident
        This calls trigger_incident for backwards compatibility
        
        Args:
            incident_data (dict): Incident information including ip, description, etc.
        """
        return self.trigger_incident(incident_data)

    def trigger_incident(self, incident_data):
        """
        Trigger a security incident
        
        Args:
            incident_data (dict): Incident information including ip, description, etc.
        """
        self.incident_count += 1
        
        incident = {
            'id': self.incident_count,
            'timestamp': datetime.now(),
            'data': incident_data
        }
        self.incidents.append(incident)
        
        # Log the incident
        logging.warning(
            f"[SOC-SOAR] Incident triggered: "
            f"{incident_data}"
        )
        
        # Automatically quarantine the IP
        ip_address = incident_data.get('ip', 'unknown')
        if ip_address and ip_address != 'unknown':
            self.auto_quarantine(ip_address)
        
        return incident

    def auto_quarantine(self, ip_address):
        """
        Automatically quarantine an IP address
        
        Args:
            ip_address (str): IP address to quarantine
        """
        if ip_address and ip_address != 'unknown':
            if ip_address not in self.quarantined_ips:
                self.quarantined_ips.add(ip_address)
                logging.info(f"[SOC-SOAR] Action taken: Auto-quarantine {ip_address}")
            else:
                logging.info(f"[SOC-SOAR] {ip_address} already quarantined")

    def release_quarantine(self, ip_address):
        """
        Release an IP from quarantine
        
        Args:
            ip_address (str): IP address to release
        """
        if ip_address in self.quarantined_ips:
            self.quarantined_ips.remove(ip_address)
            logging.info(f"[SOC-SOAR] Released from quarantine: {ip_address}")
            return True
        return False

    def is_quarantined(self, ip_address):
        """
        Check if IP is quarantined
        
        Args:
            ip_address (str): IP address to check
            
        Returns:
            bool: True if quarantined, False otherwise
        """
        return ip_address in self.quarantined_ips

    def get_incidents(self, limit=10):
        """
        Get recent incidents
        
        Args:
            limit (int): Maximum number of incidents to return
            
        Returns:
            list: List of recent incidents
        """
        return self.incidents[-limit:] if self.incidents else []

    def get_quarantined_ips(self):
        """
        Get list of all quarantined IPs
        
        Returns:
            list: List of quarantined IP addresses
        """
        return list(self.quarantined_ips)

    def clear_quarantine(self):
        """Clear all quarantined IPs"""
        count = len(self.quarantined_ips)
        self.quarantined_ips.clear()
        logging.info(f"[SOC-SOAR] Cleared {count} quarantined IPs")

    def get_statistics(self):
        """
        Get SOC-SOAR statistics
        
        Returns:
            dict: Statistics about incidents and quarantine
        """
        return {
            'total_incidents': self.incident_count,
            'quarantined_ips': len(self.quarantined_ips),
            'active_incidents': len(self.incidents)
        }