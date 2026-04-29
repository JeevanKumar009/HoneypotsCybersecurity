# honeypot/siem_integration.py
import logging
from datetime import datetime
from collections import defaultdict

class SIEMIntegration:
    def __init__(self):
        self.events = []
        self.event_count = 0
        self.suspicious_events = 0
        self.events_by_ip = defaultdict(list)

    def collect_event(self, event_data):
        """
        Collect a security event
        
        Args:
            event_data (dict): Event information
        """
        self.event_count += 1
        
        event = {
            'id': self.event_count,
            'timestamp': datetime.now(),
            'data': event_data
        }
        self.events.append(event)
        
        # Track events by IP
        ip = event_data.get('ip', 'unknown')
        self.events_by_ip[ip].append(event)
        
        # Check if suspicious
        if event_data.get('detection', {}).get('suspicious', False):
            self.suspicious_events += 1
        
        # Log the event collection
        logging.info(
            f"[SIEM] Event collected: "
            f"{event_data}"
        )
        
        return event

    def get_events_by_ip(self, ip_address):
        """
        Get all events for a specific IP
        
        Args:
            ip_address (str): IP address to query
            
        Returns:
            list: List of events for that IP
        """
        return self.events_by_ip.get(ip_address, [])

    def get_recent_events(self, limit=10):
        """
        Get recent events
        
        Args:
            limit (int): Maximum number of events to return
            
        Returns:
            list: List of recent events
        """
        return self.events[-limit:]

    def analyze_patterns(self):
        """
        Analyze event patterns
        
        Returns:
            dict: Analysis results
        """
        # Count events per IP
        ip_counts = {ip: len(events) for ip, events in self.events_by_ip.items()}
        
        # Find top offenders
        top_ips = sorted(ip_counts.items(), key=lambda x: x[1], reverse=True)[:5]
        
        return {
            'total_unique_ips': len(self.events_by_ip),
            'top_offending_ips': top_ips,
            'average_events_per_ip': sum(ip_counts.values()) / len(ip_counts) if ip_counts else 0
        }

    def get_statistics(self):
        """
        Get SIEM statistics
        
        Returns:
            dict: Statistics about collected events
        """
        logging.info(f"[SIEM] Total suspicious events: {self.suspicious_events}")
        
        return {
            'total_events': self.event_count,
            'suspicious_events': self.suspicious_events,
            'normal_events': self.event_count - self.suspicious_events,
            'unique_ips': len(self.events_by_ip)
        }

    def clear_old_events(self, max_age_hours=24):
        """
        Clear events older than specified hours
        
        Args:
            max_age_hours (int): Maximum age in hours
        """
        current_time = datetime.now()
        cutoff_time = current_time.timestamp() - (max_age_hours * 3600)
        
        self.events = [
            event for event in self.events
            if event['timestamp'].timestamp() > cutoff_time
        ]
        
        logging.info(f"[SIEM] Cleared events older than {max_age_hours} hours")