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

class MalwareAnalysisTool:
    def __init__(self, root):
        self.root = root
        self.root.title("🛡️ Malware Security Analyzer")
        self.root.geometry("1000x750")
        self.root.configure(bg='#1e1e2e')
        
        # VirusTotal API key
        self.vt_api_key = "9619ad348dc998e9e30285a3aa351fb1a7eb292b4b5cf788b5c5537b6100e259"
        
        # Setup GUI
        self.setup_gui()
        
    def setup_gui(self):
        # Colors
        bg_dark = '#1e1e2e'
        bg_medium = '#2a2a3a'
        accent_blue = '#89b4fa'
        accent_green = '#a6e3a1'
        accent_red = '#f38ba8'
        text_primary = '#cdd6f4'
        
        # Main frame
        main_frame = tk.Frame(self.root, bg=bg_dark)
        main_frame.pack(fill=tk.BOTH, expand=True, padx=20, pady=20)
        
        # Title
        title = tk.Label(main_frame, text="🛡️ ADVANCED MALWARE SECURITY ANALYZER", 
                        font=('Arial', 18, 'bold'), fg=accent_blue, bg=bg_dark)
        title.pack(pady=10)
        
        subtitle = tk.Label(main_frame, text="Real-time Threat Intelligence & Analysis", 
                           font=('Arial', 10), fg=text_primary, bg=bg_dark)
        subtitle.pack(pady=(0, 20))
        
        # Create Notebook (Tabs)
        style = ttk.Style()
        style.configure('TNotebook', background=bg_dark)
        style.configure('TNotebook.Tab', padding=[10, 5], font=('Arial', 10, 'bold'))
        
        self.notebook = ttk.Notebook(main_frame)
        self.notebook.pack(fill=tk.BOTH, expand=True, pady=10)
        
        # Tab 1: Website Analysis
        self.website_frame = tk.Frame(self.notebook, bg=bg_medium)
        self.notebook.add(self.website_frame, text="🌐 Website Analysis")
        self.setup_website_tab()
        
        # Tab 2: File Analysis
        self.file_frame = tk.Frame(self.notebook, bg=bg_medium)
        self.notebook.add(self.file_frame, text="📁 File Analysis")
        self.setup_file_tab()
        
        # Status bar
        self.status_bar = tk.Label(main_frame, text="✅ Ready", font=('Arial', 9), 
                                   fg=text_primary, bg=bg_dark, anchor=tk.W)
        self.status_bar.pack(fill=tk.X, pady=(10, 0))
        
    def setup_website_tab(self):
        bg_medium = '#2a2a3a'
        bg_light = '#313244'
        accent_green = '#a6e3a1'
        text_primary = '#cdd6f4'
        
        # Input frame
        input_frame = tk.Frame(self.website_frame, bg=bg_medium)
        input_frame.pack(fill=tk.X, padx=20, pady=20)
        
        tk.Label(input_frame, text="Enter Website URL:", font=('Arial', 11, 'bold'),
                fg=text_primary, bg=bg_medium).pack(anchor=tk.W, pady=5)
        
        url_frame = tk.Frame(input_frame, bg=bg_medium)
        url_frame.pack(fill=tk.X, pady=5)
        
        self.url_input = tk.Entry(url_frame, font=('Arial', 10), bg=bg_light, 
                                  fg=text_primary, relief=tk.FLAT)
        self.url_input.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 10))
        
        self.analyze_btn = tk.Button(url_frame, text="🔍 Analyze Website", 
                                     command=self.analyze_website,
                                     bg=accent_green, fg='#1e1e2e', 
                                     font=('Arial', 10, 'bold'), padx=20)
        self.analyze_btn.pack(side=tk.RIGHT)
        
        # Progress bar
        self.website_progress = ttk.Progressbar(self.website_frame, mode='indeterminate')
        self.website_progress.pack(fill=tk.X, padx=20, pady=10)
        self.website_progress.pack_forget()
        
        # Results
        self.website_result = scrolledtext.ScrolledText(self.website_frame, wrap=tk.WORD,
                                                        font=('Consolas', 9), bg='#1e1e2e',
                                                        fg=text_primary, padx=10, pady=10)
        self.website_result.pack(fill=tk.BOTH, expand=True, padx=20, pady=(0, 20))
        
        # Configure text tags for colors
        self.website_result.tag_config('danger', foreground='#f38ba8', font=('Consolas', 9, 'bold'))
        self.website_result.tag_config('warning', foreground='#fab387')
        self.website_result.tag_config('success', foreground='#a6e3a1')
        self.website_result.tag_config('info', foreground='#89b4fa')
        
    def setup_file_tab(self):
        bg_medium = '#2a2a3a'
        bg_light = '#313244'
        accent_green = '#a6e3a1'
        text_primary = '#cdd6f4'
        
        # Input frame
        input_frame = tk.Frame(self.file_frame, bg=bg_medium)
        input_frame.pack(fill=tk.X, padx=20, pady=20)
        
        tk.Label(input_frame, text="Select File to Analyze:", font=('Arial', 11, 'bold'),
                fg=text_primary, bg=bg_medium).pack(anchor=tk.W, pady=5)
        
        file_frame = tk.Frame(input_frame, bg=bg_medium)
        file_frame.pack(fill=tk.X, pady=5)
        
        self.file_path = tk.Entry(file_frame, font=('Arial', 10), bg=bg_light,
                                  fg=text_primary, relief=tk.FLAT)
        self.file_path.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 10))
        
        tk.Button(file_frame, text="📁 Browse", command=self.browse_file,
                 bg='#89b4fa', fg='#1e1e2e', font=('Arial', 10, 'bold'),
                 padx=15).pack(side=tk.RIGHT)
        
        # Analyze button
        self.analyze_file_btn = tk.Button(input_frame, text="🔍 Analyze File",
                                          command=self.analyze_file,
                                          bg=accent_green, fg='#1e1e2e',
                                          font=('Arial', 10, 'bold'), padx=20)
        self.analyze_file_btn.pack(pady=10)
        
        # Progress bar
        self.file_progress = ttk.Progressbar(self.file_frame, mode='indeterminate')
        self.file_progress.pack(fill=tk.X, padx=20, pady=10)
        self.file_progress.pack_forget()
        
        # Results
        self.file_result = scrolledtext.ScrolledText(self.file_frame, wrap=tk.WORD,
                                                     font=('Consolas', 9), bg='#1e1e2e',
                                                     fg=text_primary, padx=10, pady=10)
        self.file_result.pack(fill=tk.BOTH, expand=True, padx=20, pady=(0, 20))
        
        # Configure text tags
        self.file_result.tag_config('danger', foreground='#f38ba8', font=('Consolas', 9, 'bold'))
        self.file_result.tag_config('warning', foreground='#fab387')
        self.file_result.tag_config('success', foreground='#a6e3a1')
        self.file_result.tag_config('info', foreground='#89b4fa')
        
    def browse_file(self):
        filename = filedialog.askopenfilename()
        if filename:
            self.file_path.delete(0, tk.END)
            self.file_path.insert(0, filename)
    
    def analyze_website(self):
        url = self.url_input.get()
        if not url:
            messagebox.showwarning("Input Error", "Please enter a website URL")
            return
        
        # Run in thread
        thread = threading.Thread(target=self._analyze_website_thread, args=(url,))
        thread.daemon = True
        thread.start()
    
    def _analyze_website_thread(self, url):
        self.analyze_btn.config(state=tk.DISABLED)
        self.website_progress.pack(fill=tk.X, padx=20, pady=10)
        self.website_progress.start()
        self.website_result.delete(1.0, tk.END)
        self.status_bar.config(text="🔄 Analyzing website...")
        
        try:
            # Ensure URL has protocol
            if not url.startswith(('http://', 'https://')):
                url = 'https://' + url
            
            parsed = urlparse(url)
            domain = parsed.netloc or parsed.path
            
            # Build report
            self._insert_colored_text(self.website_result, "=" * 80 + "\n", 'info')
            self._insert_colored_text(self.website_result, "WEBSITE SECURITY ANALYSIS REPORT\n", 'info')
            self._insert_colored_text(self.website_result, f"URL: {url}\n", 'info')
            self._insert_colored_text(self.website_result, f"Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n", 'info')
            self._insert_colored_text(self.website_result, "=" * 80 + "\n\n", 'info')
            
            # 1. Basic Info
            self._insert_colored_text(self.website_result, "[+] BASIC INFORMATION\n", 'info')
            self.website_result.insert(tk.END, f"Domain: {domain}\n")
            self.website_result.insert(tk.END, f"Protocol: {parsed.scheme or 'http'}\n\n")
            
            # 2. SSL Check
            self._insert_colored_text(self.website_result, "[+] SSL/TLS SECURITY\n", 'info')
            ssl_results = self._check_ssl(domain)
            for line in ssl_results:
                if '⚠' in line:
                    self._insert_colored_text(self.website_result, line + "\n", 'warning')
                elif '✓' in line:
                    self._insert_colored_text(self.website_result, line + "\n", 'success')
                else:
                    self.website_result.insert(tk.END, line + "\n")
            self.website_result.insert(tk.END, "\n")
            
            # 3. VirusTotal Check
            self._insert_colored_text(self.website_result, "[+] VIRUSTOTAL CHECK\n", 'info')
            vt_results = self._check_virustotal_domain(domain)
            for line in vt_results:
                if '⚠' in line or 'malicious' in line.lower():
                    self._insert_colored_text(self.website_result, line + "\n", 'danger')
                elif '✓' in line:
                    self._insert_colored_text(self.website_result, line + "\n", 'success')
                else:
                    self.website_result.insert(tk.END, line + "\n")
            self.website_result.insert(tk.END, "\n")
            
            # 4. URL Pattern Analysis
            self._insert_colored_text(self.website_result, "[+] SUSPICIOUS PATTERNS\n", 'info')
            patterns = self._analyze_url_patterns(url)
            if patterns:
                for pattern in patterns:
                    self._insert_colored_text(self.website_result, pattern + "\n", 'warning')
            else:
                self._insert_colored_text(self.website_result, "✓ No suspicious patterns found\n", 'success')
            self.website_result.insert(tk.END, "\n")
            
            # 5. Risk Assessment
            self._insert_colored_text(self.website_result, "[+] RISK ASSESSMENT\n", 'info')
            risk_score, risk_level = self._calculate_website_risk(url, domain, vt_results)
            
            if risk_score >= 70:
                self._insert_colored_text(self.website_result, f"Risk Score: {risk_score}/100\n", 'danger')
                self._insert_colored_text(self.website_result, f"Risk Level: {risk_level}\n", 'danger')
            elif risk_score >= 50:
                self._insert_colored_text(self.website_result, f"Risk Score: {risk_score}/100\n", 'warning')
                self._insert_colored_text(self.website_result, f"Risk Level: {risk_level}\n", 'warning')
            else:
                self._insert_colored_text(self.website_result, f"Risk Score: {risk_score}/100\n", 'success')
                self._insert_colored_text(self.website_result, f"Risk Level: {risk_level}\n", 'success')
            
            # 6. Recommendations
            self._insert_colored_text(self.website_result, "\n[+] RECOMMENDATIONS\n", 'info')
            recommendations = self._get_website_recommendations(risk_score, ssl_results)
            for rec in recommendations:
                self.website_result.insert(tk.END, rec + "\n")
            
            self.status_bar.config(text="✅ Analysis complete")
            
            # Show warning for high risk
            if risk_score >= 50:
                messagebox.showwarning("Security Alert", f"HIGH RISK WEBSITE!\nRisk Score: {risk_score}/100\nAvoid this website!")
                
        except Exception as e:
            self.website_result.insert(tk.END, f"\nError: {str(e)}\n")
            self.status_bar.config(text="❌ Analysis failed")
        finally:
            self.website_progress.stop()
            self.website_progress.pack_forget()
            self.analyze_btn.config(state=tk.NORMAL)
    
    def analyze_file(self):
        filepath = self.file_path.get()
        if not filepath or not os.path.exists(filepath):
            messagebox.showwarning("Input Error", "Please select a valid file")
            return
        
        thread = threading.Thread(target=self._analyze_file_thread, args=(filepath,))
        thread.daemon = True
        thread.start()
    
    def _analyze_file_thread(self, filepath):
        self.analyze_file_btn.config(state=tk.DISABLED)
        self.file_progress.pack(fill=tk.X, padx=20, pady=10)
        self.file_progress.start()
        self.file_result.delete(1.0, tk.END)
        self.status_bar.config(text="🔄 Analyzing file...")
        
        try:
            self._insert_colored_text(self.file_result, "=" * 80 + "\n", 'info')
            self._insert_colored_text(self.file_result, "FILE MALWARE ANALYSIS REPORT\n", 'info')
            self._insert_colored_text(self.file_result, f"File: {os.path.basename(filepath)}\n", 'info')
            self._insert_colored_text(self.file_result, f"Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n", 'info')
            self._insert_colored_text(self.file_result, "=" * 80 + "\n\n", 'info')
            
            # Basic info
            self._insert_colored_text(self.file_result, "[+] BASIC FILE INFORMATION\n", 'info')
            file_size = os.path.getsize(filepath)
            self.file_result.insert(tk.END, f"Size: {file_size} bytes ({file_size/1024:.2f} KB)\n")
            ext = os.path.splitext(filepath)[1].lower()
            self.file_result.insert(tk.END, f"Extension: {ext if ext else 'No extension'}\n\n")
            
            # Hashes
            self._insert_colored_text(self.file_result, "[+] FILE HASHES\n", 'info')
            hashes = self._calculate_file_hashes(filepath)
            for name, value in hashes.items():
                self.file_result.insert(tk.END, f"{name.upper()}: {value}\n")
            self.file_result.insert(tk.END, "\n")
            
            # VirusTotal
            self._insert_colored_text(self.file_result, "[+] VIRUSTOTAL SCAN\n", 'info')
            vt_results = self._check_virustotal_file(hashes['md5'])
            for line in vt_results:
                if '⚠' in line:
                    self._insert_colored_text(self.file_result, line + "\n", 'danger')
                elif '✓' in line:
                    self._insert_colored_text(self.file_result, line + "\n", 'success')
                else:
                    self.file_result.insert(tk.END, line + "\n")
            self.file_result.insert(tk.END, "\n")
            
            # Risk assessment
            self._insert_colored_text(self.file_result, "[+] DANGER ASSESSMENT\n", 'info')
            danger_score, danger_level = self._calculate_file_danger(ext, vt_results)
            
            if danger_score >= 70:
                self._insert_colored_text(self.file_result, f"Danger Score: {danger_score}/100\n", 'danger')
                self._insert_colored_text(self.file_result, f"Danger Level: {danger_level}\n", 'danger')
            elif danger_score >= 50:
                self._insert_colored_text(self.file_result, f"Danger Score: {danger_score}/100\n", 'warning')
                self._insert_colored_text(self.file_result, f"Danger Level: {danger_level}\n", 'warning')
            else:
                self._insert_colored_text(self.file_result, f"Danger Score: {danger_score}/100\n", 'success')
                self._insert_colored_text(self.file_result, f"Danger Level: {danger_level}\n", 'success')
            
            # Recommendations
            self._insert_colored_text(self.file_result, "\n[+] RECOMMENDATIONS\n", 'info')
            recommendations = self._get_file_recommendations(danger_level)
            for rec in recommendations:
                self.file_result.insert(tk.END, rec + "\n")
            
            self.status_bar.config(text="✅ Analysis complete")
            
            if danger_score >= 50:
                messagebox.showwarning("Security Alert", f"POTENTIALLY MALICIOUS FILE!\nDanger Score: {danger_score}/100\nDo NOT execute this file!")
                
        except Exception as e:
            self.file_result.insert(tk.END, f"\nError: {str(e)}\n")
            self.status_bar.config(text="❌ Analysis failed")
        finally:
            self.file_progress.stop()
            self.file_progress.pack_forget()
            self.analyze_file_btn.config(state=tk.NORMAL)
    
    def _insert_colored_text(self, widget, text, tag):
        widget.insert(tk.END, text, tag)
    
    def _check_ssl(self, domain):
        results = []
        try:
            context = ssl.create_default_context()
            with socket.create_connection((domain, 443), timeout=5) as sock:
                with context.wrap_socket(sock, server_hostname=domain) as ssock:
                    cert = ssock.getpeercert()
                    expire_date = datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
                    days_left = (expire_date - datetime.now()).days
                    results.append(f"✓ SSL Certificate: Valid")
                    results.append(f"✓ Expires in: {days_left} days")
                    if days_left < 30:
                        results.append(f"⚠ Certificate expires soon!")
        except:
            results.append(f"⚠ No HTTPS/SSL or connection failed")
        return results
    
    def _check_virustotal_domain(self, domain):
        results = []
        if not self.vt_api_key:
            results.append("ℹ VirusTotal API not configured")
            return results
        try:
            url = f"https://www.virustotal.com/api/v3/domains/{domain}"
            headers = {"x-apikey": self.vt_api_key}
            response = requests.get(url, headers=headers, timeout=10)
            if response.status_code == 200:
                data = response.json()
                stats = data.get('data', {}).get('attributes', {}).get('last_analysis_stats', {})
                malicious = stats.get('malicious', 0)
                if malicious > 0:
                    results.append(f"⚠ WARNING: {malicious} vendors flag as malicious")
                else:
                    results.append(f"✓ No malicious detections found")
            elif response.status_code == 404:
                results.append("ℹ Domain not in VirusTotal database")
            else:
                results.append(f"ℹ VirusTotal API: Status {response.status_code}")
        except Exception as e:
            results.append(f"ℹ VirusTotal check failed: {str(e)[:40]}")
        return results
    
    def _check_virustotal_file(self, file_hash):
        results = []
        if not self.vt_api_key:
            results.append("ℹ VirusTotal API not configured")
            return results
        try:
            url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
            headers = {"x-apikey": self.vt_api_key}
            response = requests.get(url, headers=headers, timeout=10)
            if response.status_code == 200:
                data = response.json()
                stats = data.get('data', {}).get('attributes', {}).get('last_analysis_stats', {})
                malicious = stats.get('malicious', 0)
                if malicious > 0:
                    results.append(f"⚠ WARNING: {malicious} antivirus engines flag as malicious")
                else:
                    results.append(f"✓ No malicious detections found")
            elif response.status_code == 404:
                results.append("ℹ File not in VirusTotal database")
            else:
                results.append(f"ℹ VirusTotal API: Status {response.status_code}")
        except Exception as e:
            results.append(f"ℹ VirusTotal check failed: {str(e)[:40]}")
        return results
    
    def _analyze_url_patterns(self, url):
        suspicious = []
        url_lower = url.lower()
        if re.search(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', url):
            suspicious.append("⚠ Uses IP address instead of domain name")
        if re.search(r'bit\.ly|tinyurl|goo\.gl', url_lower):
            suspicious.append("⚠ Uses URL shortener")
        if re.search(r'\.tk$|\.ml$|\.ga$|\.cf$|\.xyz$', url_lower):
            suspicious.append("⚠ Suspicious domain extension")
        if re.search(r'login|signin|verify|secure|account|password', url_lower):
            suspicious.append("⚠ May be a phishing page")
        return suspicious
    
    def _calculate_website_risk(self, url, domain, vt_results):
        risk = 0
        if not url.startswith('https'):
            risk += 20
        if re.search(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', url):
            risk += 25
        for result in vt_results:
            if 'malicious' in result.lower() and 'no' not in result.lower():
                risk += 40
        
        if risk >= 70:
            level = "CRITICAL - DANGEROUS"
        elif risk >= 50:
            level = "HIGH RISK"
        elif risk >= 30:
            level = "MEDIUM RISK"
        elif risk >= 10:
            level = "LOW RISK"
        else:
            level = "UNKNOWN"
        return min(risk, 100), level
    
    def _calculate_file_danger(self, ext, vt_results):
        danger = 0
        high_risk = ['.exe', '.scr', '.bat', '.ps1', '.vbs', '.js']
        if ext in high_risk:
            danger += 40
        for result in vt_results:
            if 'malicious' in result.lower() and 'no' not in result.lower():
                danger += 30
        
        if danger >= 70:
            level = "CRITICAL - DO NOT EXECUTE"
        elif danger >= 50:
            level = "HIGH - Dangerous"
        elif danger >= 30:
            level = "MEDIUM - Caution"
        else:
            level = "LOW - Probably safe"
        return min(danger, 100), level
    
    def _get_website_recommendations(self, risk_score, ssl_results):
        recs = []
        if risk_score >= 70:
            recs.append("🚨 DO NOT VISIT this website!")
            recs.append("• Block this domain immediately")
        elif risk_score >= 50:
            recs.append("⚠ Exercise extreme caution")
            recs.append("• Do not download any files")
            recs.append("• Do not enter personal information")
        elif risk_score >= 30:
            recs.append("• Proceed with caution")
            recs.append("• Enable ad-blocker")
        else:
            recs.append("• Website appears relatively safe")
            recs.append("• Still practice safe browsing")
        return recs
    
    def _get_file_recommendations(self, danger_level):
        recs = []
        if "CRITICAL" in danger_level:
            recs.append("🚨 DO NOT OPEN or EXECUTE this file!")
            recs.append("• Delete the file immediately")
            recs.append("• Run full antivirus scan")
        elif "HIGH" in danger_level:
            recs.append("⚠ Do not execute this file")
            recs.append("• Scan with antivirus first")
            recs.append("• Open only in sandbox if necessary")
        elif "MEDIUM" in danger_level:
            recs.append("• Exercise caution")
            recs.append("• Scan with updated antivirus")
        else:
            recs.append("• File appears relatively safe")
            recs.append("• Still scan before opening")
        return recs
    
    def _calculate_file_hashes(self, filepath):
        hashes = {}
        md5 = hashlib.md5()
        sha1 = hashlib.sha1()
        sha256 = hashlib.sha256()
        with open(filepath, 'rb') as f:
            for chunk in iter(lambda: f.read(4096), b""):
                md5.update(chunk)
                sha1.update(chunk)
                sha256.update(chunk)
        hashes['md5'] = md5.hexdigest()
        hashes['sha1'] = sha1.hexdigest()
        hashes['sha256'] = sha256.hexdigest()
        return hashes

def main():
    root = tk.Tk()
    app = MalwareAnalysisTool(root)
    root.mainloop()

if __name__ == "__main__":
    print("Starting Malware Security Analyzer...")
    print("Make sure you have internet connection for VirusTotal checks")
    main()