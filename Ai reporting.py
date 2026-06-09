import os
import hashlib
import requests
import re
from datetime import datetime
from urllib.parse import urlparse
import tkinter as tk
from tkinter import filedialog, scrolledtext, messagebox
from tkinter import ttk
import threading
import socket
import ssl
from urllib.request import urlopen, Request
import json

class MalwareAnalysisTool:
    def __init__(self, root):
        self.root = root
        self.root.title("Malware & Website Security Analyzer")
        self.root.geometry("950x750")
        
        # VirusTotal API key (your key)
        self.vt_api_key = "9619ad348dc998e9e30285a3aa351fb1a7eb292b4b5cf788b5c5537b6100e259"
        
        # Setup GUI
        self.setup_gui()
        
    def setup_gui(self):
        # Main frame
        main_frame = ttk.Frame(self.root, padding="10")
        main_frame.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        
        # Title
        ttk.Label(main_frame, text="Malware & Website Security Analyzer", 
                 font=('Arial', 16, 'bold')).grid(row=0, column=0, columnspan=2, pady=10)
        
        # Notebook for tabs
        self.notebook = ttk.Notebook(main_frame)
        self.notebook.grid(row=1, column=0, columnspan=3, pady=10, sticky=(tk.W, tk.E, tk.N, tk.S))
        
        # Tab 1: Website Analysis
        website_frame = ttk.Frame(self.notebook)
        self.notebook.add(website_frame, text="Website Analysis")
        
        # Website input
        ttk.Label(website_frame, text="Enter Website URL:", font=('Arial', 10, 'bold')).grid(row=0, column=0, sticky=tk.W, pady=10, padx=5)
        self.url_input = tk.StringVar()
        ttk.Entry(website_frame, textvariable=self.url_input, width=70).grid(row=0, column=1, padx=5, pady=10)
        
        # Tab 2: File Analysis
        file_frame = ttk.Frame(self.notebook)
        self.notebook.add(file_frame, text="File Analysis")
        
        # File input
        ttk.Label(file_frame, text="Select File:", font=('Arial', 10, 'bold')).grid(row=0, column=0, sticky=tk.W, pady=10, padx=5)
        self.input_path = tk.StringVar()
        ttk.Entry(file_frame, textvariable=self.input_path, width=60).grid(row=0, column=1, padx=5, pady=10)
        ttk.Button(file_frame, text="Browse", command=self.browse_file).grid(row=0, column=2, padx=5, pady=10)
        
        # Buttons
        button_frame = ttk.Frame(main_frame)
        button_frame.grid(row=2, column=0, columnspan=3, pady=10)
        
        self.analyze_btn = ttk.Button(button_frame, text="Generate Report", 
                                      command=self.start_analysis, width=20)
        self.analyze_btn.pack(side=tk.LEFT, padx=5)
        
        ttk.Button(button_frame, text="Clear", command=self.clear_all, width=10).pack(side=tk.LEFT, padx=5)
        
        # Progress bar
        self.progress = ttk.Progressbar(main_frame, mode='indeterminate')
        self.progress.grid(row=3, column=0, columnspan=3, sticky=(tk.W, tk.E), pady=5)
        
        # Results area
        ttk.Label(main_frame, text="Analysis Report:", font=('Arial', 12, 'bold')).grid(row=4, column=0, sticky=tk.W, pady=5)
        
        self.result_text = scrolledtext.ScrolledText(main_frame, width=110, height=35, wrap=tk.WORD)
        self.result_text.grid(row=5, column=0, columnspan=3, pady=5)
        
    def browse_file(self):
        filename = filedialog.askopenfilename()
        if filename:
            self.input_path.set(filename)
            
    def clear_all(self):
        self.input_path.set("")
        self.url_input.set("")
        self.result_text.delete(1.0, tk.END)
        
    def start_analysis(self):
        # Run analysis in separate thread
        thread = threading.Thread(target=self.analyze)
        thread.daemon = True
        thread.start()
        
    def analyze(self):
        self.progress.start()
        self.analyze_btn.config(state=tk.DISABLED)
        self.result_text.delete(1.0, tk.END)
        
        try:
            current_tab = self.notebook.index(self.notebook.select())
            
            if current_tab == 0:  # Website tab
                url = self.url_input.get()
                if url:
                    self.analyze_website(url)
                else:
                    messagebox.showwarning("Input Error", "Please enter a website URL")
            else:  # File tab
                filepath = self.input_path.get()
                if filepath and os.path.exists(filepath):
                    self.analyze_file(filepath)
                else:
                    messagebox.showwarning("Input Error", "Please select a valid file")
        except Exception as e:
            self.result_text.insert(tk.END, f"Error: {str(e)}\n")
        finally:
            self.progress.stop()
            self.analyze_btn.config(state=tk.NORMAL)
    
    def analyze_website(self, url):
        """Comprehensive website analysis"""
        report = []
        
        # Ensure URL has protocol
        if not url.startswith(('http://', 'https://')):
            url = 'https://' + url
        
        report.append("=" * 80)
        report.append("WEBSITE SECURITY ANALYSIS REPORT")
        report.append(f"URL: {url}")
        report.append(f"Analysis Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        report.append("=" * 80)
        
        # Parse URL
        parsed = urlparse(url)
        domain = parsed.netloc or parsed.path
        
        # 1. Basic Information
        report.append("\n[+] BASIC INFORMATION")
        report.append(f"Domain: {domain}")
        report.append(f"Protocol: {parsed.scheme or 'http'}")
        
        # 2. SSL/TLS Check
        report.append("\n[+] SSL/TLS SECURITY")
        ssl_result = self.check_ssl(domain)
        report.extend(ssl_result)
        
        # 3. VirusTotal Reputation Check
        report.append("\n[+] VIRUSTOTAL REPUTATION CHECK")
        vt_result = self.check_virustotal_domain(domain)
        report.extend(vt_result)
        
        # 4. URL Pattern Analysis
        report.append("\n[+] SUSPICIOUS PATTERN ANALYSIS")
        patterns = self.analyze_url_patterns(url)
        if patterns:
            report.extend(patterns)
        else:
            report.append("  No suspicious patterns detected")
        
        # 5. Website Behavior Prediction
        report.append("\n[+] PREDICTED BEHAVIOR")
        behaviors = self.predict_website_behavior(url)
        report.extend(behaviors)
        
        # 6. Risk Assessment
        report.append("\n[+] RISK ASSESSMENT")
        risk_score, risk_level = self.calculate_website_risk(url, domain, vt_result)
        report.append(f"Risk Score: {risk_score}/100")
        report.append(f"Risk Level: {risk_level}")
        
        # 7. Recommendations
        report.append("\n[+] RECOMMENDATIONS")
        recommendations = self.get_website_recommendations(risk_score, ssl_result)
        report.extend(recommendations)
        
        # Display report
        self.result_text.insert(tk.END, "\n".join(report))
        
        # Show warning for high risk sites
        if risk_score >= 50:
            messagebox.showwarning("Security Alert", 
                                 f"⚠ HIGH RISK WEBSITE DETECTED!\n\n"
                                 f"Risk Score: {risk_score}/100\n"
                                 f"Risk Level: {risk_level}\n\n"
                                 f"It is recommended to avoid this website!")
    
    def check_ssl(self, domain):
        """Check SSL certificate"""
        results = []
        try:
            context = ssl.create_default_context()
            with socket.create_connection((domain, 443), timeout=5) as sock:
                with context.wrap_socket(sock, server_hostname=domain) as ssock:
                    cert = ssock.getpeercert()
                    
                    # Check expiration
                    expire_date = datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
                    days_left = (expire_date - datetime.now()).days
                    
                    results.append(f"  SSL Certificate: Valid")
                    results.append(f"  Expires in: {days_left} days")
                    
                    if days_left < 30:
                        results.append(f"  ⚠ Warning: Certificate expires soon!")
                    
        except socket.timeout:
            results.append("  ⚠ Connection timeout - Website may be down")
        except ConnectionRefusedError:
            results.append("  ⚠ Connection refused - Website not accessible")
        except Exception as e:
            results.append(f"  ⚠ No HTTPS/SSL: {str(e)[:50]}")
        
        return results
    
    def check_virustotal_domain(self, domain):
        """Check domain with VirusTotal API"""
        results = []
        
        if not self.vt_api_key or self.vt_api_key == "YOUR_VIRUSTOTAL_API_KEY":
            results.append("  VirusTotal API key not configured")
            return results
        
        try:
            # Try to get domain report
            url = f"https://www.virustotal.com/api/v3/domains/{domain}"
            headers = {"x-apikey": self.vt_api_key}
            response = requests.get(url, headers=headers, timeout=10)
            
            if response.status_code == 200:
                data = response.json()
                attributes = data.get('data', {}).get('attributes', {})
                
                # Get detection stats
                stats = attributes.get('last_analysis_stats', {})
                malicious = stats.get('malicious', 0)
                suspicious = stats.get('suspicious', 0)
                
                results.append(f"  VirusTotal Analysis:")
                results.append(f"    - Malicious detections: {malicious}")
                results.append(f"    - Suspicious: {suspicious}")
                
                if malicious > 0:
                    results.append(f"    ⚠ WARNING: Domain flagged as malicious!")
                elif suspicious > 0:
                    results.append(f"    ⚠ CAUTION: Suspicious indicators found")
                else:
                    results.append(f"    ✓ No malicious detections found")
                    
            elif response.status_code == 404:
                results.append("  Domain not found in VirusTotal database")
            else:
                results.append(f"  VirusTotal API error: {response.status_code}")
                
        except requests.exceptions.Timeout:
            results.append("  VirusTotal check timeout")
        except Exception as e:
            results.append(f"  VirusTotal check failed: {str(e)[:50]}")
        
        return results
    
    def analyze_url_patterns(self, url):
        """Analyze URL for suspicious patterns"""
        suspicious = []
        url_lower = url.lower()
        
        # Check for suspicious patterns
        if re.search(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', url):
            suspicious.append("  ⚠ Uses IP address instead of domain name")
        
        if re.search(r'bit\.ly|tinyurl|goo\.gl|short\.link', url_lower):
            suspicious.append("  ⚠ Uses URL shortener (obscures destination)")
        
        if re.search(r'\.tk$|\.ml$|\.ga$|\.cf$|\.xyz$', url_lower):
            suspicious.append("  ⚠ Suspicious domain extension")
        
        if re.search(r'login|signin|verify|secure|account|password', url_lower):
            suspicious.append("  ⚠ May be a phishing page")
        
        if '%' in url:
            suspicious.append("  ⚠ Contains URL encoding (possible obfuscation)")
        
        # Check for typosquatting
        popular_domains = ['google', 'facebook', 'amazon', 'microsoft', 'apple', 'paypal']
        for domain in popular_domains:
            if domain in url_lower and not url_lower.startswith(f'https://{domain}'):
                suspicious.append(f"  ⚠ Potential typosquatting targeting {domain}.com")
        
        return suspicious
    
    def predict_website_behavior(self, url):
        """Predict potential malicious behavior"""
        behaviors = []
        url_lower = url.lower()
        
        if any(x in url_lower for x in ['download', 'get', 'file', 'setup', '.exe', '.zip']):
            behaviors.append("  • Potential drive-by download site")
        
        if any(x in url_lower for x in ['login', 'signin', 'auth', 'verify']):
            behaviors.append("  • May attempt to steal credentials (phishing)")
        
        if any(x in url_lower for x in ['free', 'crack', 'keygen', 'serial']):
            behaviors.append("  • High risk - Often distributes malware")
        
        if any(x in url_lower for x in ['bitcoin', 'wallet', 'crypto', 'investment']):
            behaviors.append("  • Potential cryptocurrency scam")
        
        if len(behaviors) == 0:
            behaviors.append("  • No specific malicious behaviors predicted")
        
        behaviors.append("\n  General Capabilities:")
        behaviors.append("  • May execute drive-by downloads")
        behaviors.append("  • Could perform browser fingerprinting")
        behaviors.append("  • Might redirect to malicious sites")
        
        return behaviors
    
    def calculate_website_risk(self, url, domain, vt_result):
        """Calculate risk score"""
        risk_score = 0
        
        # Check HTTPS
        if not url.startswith('https'):
            risk_score += 20
        
        # Check for suspicious patterns
        if re.search(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', url):
            risk_score += 25
        
        suspicious_tlds = ['.tk', '.ml', '.ga', '.cf', '.xyz', '.top']
        if any(domain.endswith(tld) for tld in suspicious_tlds):
            risk_score += 15
        
        # Check VirusTotal results
        for line in vt_result:
            if 'malicious detections:' in line:
                try:
                    malicious = int(re.search(r'\d+', line.split(':')[1]).group())
                    risk_score += min(malicious * 10, 30)
                except:
                    pass
            elif 'flagged as malicious' in line:
                risk_score += 30
        
        # Determine risk level
        if risk_score >= 70:
            risk_level = "CRITICAL - DANGEROUS"
        elif risk_score >= 50:
            risk_level = "HIGH RISK"
        elif risk_score >= 30:
            risk_level = "MEDIUM RISK"
        elif risk_score >= 10:
            risk_level = "LOW RISK"
        else:
            risk_level = "UNKNOWN"
        
        return min(risk_score, 100), risk_level
    
    def get_website_recommendations(self, risk_score, ssl_result):
        """Get security recommendations"""
        recommendations = []
        
        if risk_score >= 70:
            recommendations.append("  🚨 DO NOT VISIT this website!")
            recommendations.append("  • Block this domain immediately")
            recommendations.append("  • Report to security team if in corporate environment")
        elif risk_score >= 50:
            recommendations.append("  ⚠ Exercise extreme caution")
            recommendations.append("  • Do not download any files")
            recommendations.append("  • Do not enter personal information")
            recommendations.append("  • Use a sandboxed browser if you must visit")
        elif risk_score >= 30:
            recommendations.append("  • Proceed with caution")
            recommendations.append("  • Enable ad-blocker and script blocker")
            recommendations.append("  • Avoid clicking on ads or popups")
        else:
            recommendations.append("  • Website appears relatively safe")
            recommendations.append("  • Still practice safe browsing habits")
        
        # Check SSL recommendation
        if any('No HTTPS' in str(x) for x in ssl_result):
            recommendations.append("  • Avoid entering sensitive information (no HTTPS)")
        
        return recommendations
    
    def analyze_file(self, filepath):
        """Analyze file for malware"""
        report = []
        
        report.append("=" * 80)
        report.append("FILE MALWARE ANALYSIS REPORT")
        report.append(f"File: {os.path.basename(filepath)}")
        report.append(f"Analysis Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        report.append("=" * 80)
        
        # Basic file information
        report.append("\n[+] BASIC FILE INFORMATION")
        file_size = os.path.getsize(filepath)
        report.append(f"File Size: {file_size} bytes ({file_size/1024:.2f} KB)")
        
        # File extension
        ext = os.path.splitext(filepath)[1].lower()
        report.append(f"File Extension: {ext if ext else 'No extension'}")
        
        # Calculate file hashes
        report.append("\n[+] FILE HASHES")
        hashes = self.calculate_file_hashes(filepath)
        for hash_name, hash_value in hashes.items():
            report.append(f"{hash_name.upper()}: {hash_value}")
        
        # Check VirusTotal
        report.append("\n[+] VIRUSTOTAL SCAN")
        vt_result = self.check_virustotal_file(hashes['md5'])
        report.extend(vt_result)
        
        # Analyze file type risk
        report.append("\n[+] FILE TYPE RISK ANALYSIS")
        risk_info = self.analyze_file_type_risk(ext)
        report.extend(risk_info)
        
        # Spread mechanisms
        report.append("\n[+] SPREAD MECHANISMS")
        spread_info = self.analyze_spread_methods(ext)
        report.extend(spread_info)
        
        # Danger assessment
        report.append("\n[+] DANGER ASSESSMENT")
        danger_score, danger_level = self.calculate_file_danger(ext, vt_result)
        report.append(f"Danger Score: {danger_score}/100")
        report.append(f"Danger Level: {danger_level}")
        
        # Recommendations
        report.append("\n[+] RECOMMENDATIONS")
        recommendations = self.get_file_recommendations(danger_level, ext)
        report.extend(recommendations)
        
        # Display report
        self.result_text.insert(tk.END, "\n".join(report))
        
        # Show warning for dangerous files
        if danger_score >= 50:
            messagebox.showwarning("Security Alert", 
                                 f"⚠ POTENTIALLY MALICIOUS FILE DETECTED!\n\n"
                                 f"File: {os.path.basename(filepath)}\n"
                                 f"Danger Level: {danger_level}\n"
                                 f"Risk Score: {danger_score}/100\n\n"
                                 f"Do NOT execute this file!")
    
    def calculate_file_hashes(self, filepath):
        """Calculate file hashes"""
        hashes = {}
        BUF_SIZE = 65536
        
        md5 = hashlib.md5()
        sha1 = hashlib.sha1()
        sha256 = hashlib.sha256()
        
        with open(filepath, 'rb') as f:
            while True:
                data = f.read(BUF_SIZE)
                if not data:
                    break
                md5.update(data)
                sha1.update(data)
                sha256.update(data)
        
        hashes['md5'] = md5.hexdigest()
        hashes['sha1'] = sha1.hexdigest()
        hashes['sha256'] = sha256.hexdigest()
        
        return hashes
    
    def check_virustotal_file(self, file_hash):
        """Check file with VirusTotal"""
        results = []
        
        if not self.vt_api_key or self.vt_api_key == "YOUR_VIRUSTOTAL_API_KEY":
            results.append("  VirusTotal API key not configured")
            return results
        
        try:
            url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
            headers = {"x-apikey": self.vt_api_key}
            response = requests.get(url, headers=headers, timeout=10)
            
            if response.status_code == 200:
                data = response.json()
                attributes = data.get('data', {}).get('attributes', {})
                
                stats = attributes.get('last_analysis_stats', {})
                malicious = stats.get('malicious', 0)
                suspicious = stats.get('suspicious', 0)
                
                results.append(f"  VirusTotal Results:")
                results.append(f"    - Malicious: {malicious}")
                results.append(f"    - Suspicious: {suspicious}")
                
                if malicious > 0:
                    results.append(f"    ⚠ WARNING: File flagged as malicious!")
                elif suspicious > 0:
                    results.append(f"    ⚠ CAUTION: Suspicious indicators found")
                else:
                    results.append(f"    ✓ No detections found")
                    
            elif response.status_code == 404:
                results.append("  File not found in VirusTotal database")
            else:
                results.append(f"  VirusTotal API error: {response.status_code}")
                
        except Exception as e:
            results.append(f"  VirusTotal check failed: {str(e)[:50]}")
        
        return results
    
    def analyze_file_type_risk(self, extension):
        """Analyze risk based on file type"""
        results = []
        
        high_risk = ['.exe', '.scr', '.bat', '.cmd', '.ps1', '.vbs', '.js', '.jar']
        medium_risk = ['.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx', '.pdf', '.zip', '.rar']
        low_risk = ['.txt', '.jpg', '.png', '.gif', '.mp3', '.mp4']
        
        if extension in high_risk:
            results.append(f"  File Type: HIGH RISK")
            results.append(f"  • Executable/script file - Can run malicious code")
            results.append(f"  • May contain viruses, trojans, or ransomware")
        elif extension in medium_risk:
            results.append(f"  File Type: MEDIUM RISK")
            results.append(f"  • Document/archive file - May contain macros or exploits")
            results.append(f"  • Can be used for phishing or malware delivery")
        elif extension in low_risk:
            results.append(f"  File Type: LOW RISK")
            results.append(f"  • Media/text file - Generally safe")
            results.append(f"  • Still verify source before opening")
        else:
            results.append(f"  File Type: UNKNOWN RISK")
            results.append(f"  • Unknown file type - Exercise caution")
        
        return results
    
    def analyze_spread_methods(self, extension):
        """Analyze how malware might spread"""
        results = []
        
        spread_methods = [
            "  • Email attachments",
            "  • USB drives (autorun feature)",
            "  • Network shares",
            "  • Drive-by downloads",
            "  • Phishing campaigns"
        ]
        
        if extension in ['.exe', '.scr', '.com']:
            results.append("  This executable could spread through:")
            results.extend(spread_methods)
            results.append("  • May self-replicate to other systems")
        elif extension in ['.doc', '.docx', '.xls', '.pdf']:
            results.append("  This document could spread through:")
            results.append("  • Phishing emails with malicious macros")
            results.append("  • Exploiting document reader vulnerabilities")
        else:
            results.append("  Potential spread methods:")
            results.extend(spread_methods[:3])
        
        return results
    
    def calculate_file_danger(self, extension, vt_result):
        """Calculate danger score for file"""
        danger_score = 0
        
        # Base score from file type
        high_risk = ['.exe', '.scr', '.bat', '.cmd', '.ps1', '.vbs']
        medium_risk = ['.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx', '.pdf']
        
        if extension in high_risk:
            danger_score += 40
        elif extension in medium_risk:
            danger_score += 20
        
        # Add VirusTotal score
        for line in vt_result:
            if 'Malicious:' in line:
                try:
                    malicious = int(re.search(r'\d+', line).group())
                    danger_score += min(malicious * 5, 30)
                except:
                    pass
            elif 'flagged as malicious' in line:
                danger_score += 30
        
        # Determine danger level
        if danger_score >= 70:
            danger_level = "CRITICAL - DO NOT EXECUTE"
        elif danger_score >= 50:
            danger_level = "HIGH - Dangerous"
        elif danger_score >= 30:
            danger_level = "MEDIUM - Caution advised"
        elif danger_score >= 10:
            danger_level = "LOW - Probably safe"
        else:
            danger_level = "UNKNOWN"
        
        return min(danger_score, 100), danger_level
    
    def get_file_recommendations(self, danger_level, extension):
        """Get recommendations for file"""
        recommendations = []
        
        if "CRITICAL" in danger_level or "HIGH" in danger_level:
            recommendations.append("  🚨 DO NOT OPEN or EXECUTE this file!")
            recommendations.append("  • Delete the file immediately")
            recommendations.append("  • Run full antivirus scan")
            recommendations.append("  • Quarantine the file if possible")
        elif "MEDIUM" in danger_level:
            recommendations.append("  ⚠ Exercise caution with this file")
            recommendations.append("  • Scan with updated antivirus first")
            recommendations.append("  • Open in a sandbox or VM if necessary")
            recommendations.append("  • Verify source of the file")
        else:
            recommendations.append("  • File appears relatively safe")
            recommendations.append("  • Still scan with antivirus before opening")
            recommendations.append("  • Only open files from trusted sources")
        
        return recommendations

def main():
    root = tk.Tk()
    app = MalwareAnalysisTool(root)
    root.mainloop()

if __name__ == "__main__":
    print("=" * 50)
    print("Malware & Website Security Analyzer")
    print("=" * 50)
    print("\nStarting application...")
    print("\nFeatures:")
    print("  • Website security analysis with VirusTotal")
    print("  • File malware detection")
    print("  • SSL certificate validation")
    print("  • Risk scoring (0-100)")
    print("\nNote: Make sure you have internet connection for VirusTotal checks")
    print("=" * 50)
    
    main()