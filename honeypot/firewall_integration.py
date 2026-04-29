# honeypot/firewall_integration.py
import logging

class FirewallIntegration:
    def __init__(self):
        self.blocked_ips = set()
        self.block_count = 0

    def update_rules(self, ip_address):
        """
        Legacy method - calls block_ip for backwards compatibility
        
        Args:
            ip_address (str): IP address to block
        """
        return self.block_ip(ip_address)

    def block_ip(self, ip_address):
        """
        Block an IP address
        
        Args:
            ip_address (str): IP address to block
        """
        if ip_address not in self.blocked_ips:
            self.blocked_ips.add(ip_address)
            self.block_count += 1
            logging.warning(f"[FIREWALL] Blocking IP address: {ip_address}")
        else:
            logging.info(f"[FIREWALL] IP {ip_address} already blocked")
        
        return True

    def unblock_ip(self, ip_address):
        """
        Unblock an IP address
        
        Args:
            ip_address (str): IP address to unblock
        """
        if ip_address in self.blocked_ips:
            self.blocked_ips.remove(ip_address)
            logging.info(f"[FIREWALL] Unblocking IP address: {ip_address}")
            return True
        return False

    def is_blocked(self, ip_address):
        """
        Check if IP is blocked
        
        Args:
            ip_address (str): IP address to check
            
        Returns:
            bool: True if blocked, False otherwise
        """
        return ip_address in self.blocked_ips

    def get_blocked_ips(self):
        """
        Get list of all blocked IPs
        
        Returns:
            list: List of blocked IP addresses
        """
        return list(self.blocked_ips)

    def clear_all(self):
        """Clear all blocked IPs"""
        count = len(self.blocked_ips)
        self.blocked_ips.clear()
        self.block_count = 0
        logging.info(f"[FIREWALL] Cleared {count} blocked IPs")

    def get_statistics(self):
        """
        Get firewall statistics
        
        Returns:
            dict: Statistics about firewall
        """
        return {
            'currently_blocked': len(self.blocked_ips),
            'total_blocks': self.block_count
        }