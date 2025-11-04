#!/usr/bin/env python3
import os
import re
import json
import email
import hashlib
import zipfile
import threading
from pathlib import Path
from datetime import datetime
from collections import defaultdict
from queue import Queue, Empty
from tkinter import filedialog, messagebox
import customtkinter as ctk
import base58
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend

# Set appearance mode and color theme
ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

# Scan patterns
SCAN_PATTERNS = {
    'Email': [
        {'name': 'Email', 'pattern': r'\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b'},
    ],
    'Email:Password': [
        {'name': 'Email:Pass', 'pattern': r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}[\s:;|,][^\s]+'},
    ],
    'Crypto Address': [
        {'name': 'BTC', 'pattern': r'\b[13][a-km-zA-HJ-NP-Z1-9]{25,40}\b'},
        {'name': 'BTC (Bech32)', 'pattern': r'\bbc1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{25,90}\b'},
        {'name': 'ETH/BSC', 'pattern': r'\b0x[a-fA-F0-9]{40}\b'},
        {'name': 'TRX', 'pattern': r'\bT[a-zA-Z0-9]{33}\b'},
        {'name': 'SOL', 'pattern': r'\b[1-9A-HJ-NP-Za-km-z]{32,44}\b'},
    ],
    'Private Key': [
        {'name': 'BTC (WIF)', 'pattern': r'\b[5KL][1-9A-HJ-NP-Za-km-z]{50,51}\b'},
        {'name': 'ETH/HEX', 'pattern': r'\b(0x)?[a-fA-F0-9]{64}\b'},
    ],
    'Seed Phrase': [
        {'name': '12/24 words', 'pattern': r'\b(([a-z]{3,8}\s+){11}[a-z]{3,8}|([a-z]{3,8}\s+){23}[a-z]{3,8})\b'},
    ],
    'Gift Card': [
        {'name': 'STEAM', 'pattern': r'\b[A-Z0-9]{5}-[A-Z0-9]{5}-[A-Z0-9]{5}\b'},
        {'name': 'AMAZON', 'pattern': r'\b[A-Z0-9]{4}-[A-Z0-9]{6}-[A-Z0-9]{4}\b'},
        {'name': 'XBOX', 'pattern': r'\b[A-Z0-9]{5}-[A-Z0-9]{5}-[A-Z0-9]{5}-[A-Z0-9]{5}-[A-Z0-9]{5}\b'},
    ],
    'Access Token': [
        {'name': 'JWT', 'pattern': r'\b(ey[a-zA-Z0-9-_]+\.[a-zA-Z0-9-_]+\.[a-zA-Z0-9-_]+)\b'},
        {'name': 'Discord', 'pattern': r'\b([a-zA-Z0-9]{24}\.[a-zA-Z0-9]{6}\.[a-zA-Z0-9-_]{27,}|mfa\.[a-zA-Z0-9_-]{84})\b'},
    ],
    'IP Address': [
        {'name': 'IP', 'pattern': r'\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b'},
    ],
    'Phone Number': [
        {'name': 'Phone', 'pattern': r'\b\+?[1-9]\d{1,14}\b'},
    ],
    'Credit Card': [
        {'name': 'Card Number', 'pattern': r'\b\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b'},
    ],
}


class ScannerApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        
        self.title("🔍 Сканер конфиденциальных данных")
        self.geometry("1600x900")
        
        # State variables
        self.parsing_active = False
        self.stop_requested = False
        self.current_results = None
        
        # Thread-safe queue for UI updates
        self.log_queue = Queue()
        self.result_queue = Queue()
        
        # Create UI
        self.create_widgets()
        
        # Start queue processing
        self.process_queues()
        
    def create_widgets(self):
        # Main container with 3 columns
        self.grid_columnconfigure(0, weight=0, minsize=280)
        self.grid_columnconfigure(1, weight=0, minsize=400)
        self.grid_columnconfigure(2, weight=1)
        self.grid_rowconfigure(0, weight=1)
        
        # Left panel - Data types
        self.left_frame = ctk.CTkFrame(self, corner_radius=10)
        self.left_frame.grid(row=0, column=0, padx=(10, 5), pady=10, sticky="nsew")
        
        ctk.CTkLabel(self.left_frame, text="📋 Типы данных для парсинга", 
                    font=ctk.CTkFont(size=16, weight="bold")).pack(pady=10, padx=10)
        
        # Scrollable frame for checkboxes
        self.checkbox_frame = ctk.CTkScrollableFrame(self.left_frame, height=500)
        self.checkbox_frame.pack(fill="both", expand=True, padx=10, pady=(0, 10))
        
        self.checkboxes = {}
        for category in SCAN_PATTERNS.keys():
            var = ctk.BooleanVar(value=True)
            cb = ctk.CTkCheckBox(self.checkbox_frame, text=category, variable=var,
                               font=ctk.CTkFont(size=13))
            cb.pack(anchor="w", padx=5, pady=5)
            self.checkboxes[category] = var
        
        # Select/Deselect buttons
        btn_frame = ctk.CTkFrame(self.left_frame)
        btn_frame.pack(fill="x", padx=10, pady=(0, 10))
        
        ctk.CTkButton(btn_frame, text="☑ Выбрать все", 
                     command=self.select_all, height=32).pack(fill="x", pady=2)
        ctk.CTkButton(btn_frame, text="☐ Снять все", 
                     command=self.deselect_all, height=32).pack(fill="x", pady=2)
        
        # Middle panel - Settings
        self.middle_frame = ctk.CTkFrame(self, corner_radius=10)
        self.middle_frame.grid(row=0, column=1, padx=5, pady=10, sticky="nsew")
        
        ctk.CTkLabel(self.middle_frame, text="⚙ Настройки парсинга", 
                    font=ctk.CTkFont(size=16, weight="bold")).pack(pady=10, padx=10)
        
        # Keywords
        ctk.CTkLabel(self.middle_frame, text="📝 Ключевые слова (по одному в строке):",
                    font=ctk.CTkFont(size=13)).pack(anchor="w", padx=10, pady=(5, 2))
        self.keywords_text = ctk.CTkTextbox(self.middle_frame, height=100)
        self.keywords_text.pack(fill="x", padx=10, pady=(0, 10))
        
        # Input text
        ctk.CTkLabel(self.middle_frame, text="📄 Текст для анализа:",
                    font=ctk.CTkFont(size=13)).pack(anchor="w", padx=10, pady=(5, 2))
        self.input_text = ctk.CTkTextbox(self.middle_frame, height=150)
        self.input_text.pack(fill="x", padx=10, pady=(0, 10))
        
        # Buttons grid
        button_frame = ctk.CTkFrame(self.middle_frame)
        button_frame.pack(fill="x", padx=10, pady=(0, 10))
        button_frame.grid_columnconfigure((0, 1), weight=1)
        
        self.load_btn = ctk.CTkButton(button_frame, text="📤 Файл/Папку",
                                      command=self.load_file, height=40)
        self.load_btn.grid(row=0, column=0, padx=5, pady=5, sticky="ew")
        
        self.start_btn = ctk.CTkButton(button_frame, text="▶ Парсинг",
                                       command=self.start_parsing, height=40,
                                       fg_color="green", hover_color="darkgreen")
        self.start_btn.grid(row=0, column=1, padx=5, pady=5, sticky="ew")
        
        self.stop_btn = ctk.CTkButton(button_frame, text="⏹ Стоп",
                                      command=self.stop_parsing, height=40,
                                      fg_color="red", hover_color="darkred", state="disabled")
        self.stop_btn.grid(row=1, column=0, columnspan=2, padx=5, pady=5, sticky="ew")
        
        # Export buttons
        export_frame = ctk.CTkFrame(self.middle_frame)
        export_frame.pack(fill="x", padx=10, pady=(0, 10))
        export_frame.grid_columnconfigure((0, 1, 2), weight=1)
        
        ctk.CTkButton(export_frame, text="💾 TXT", command=lambda: self.export_results('txt'),
                     height=35).grid(row=0, column=0, padx=2, pady=2, sticky="ew")
        ctk.CTkButton(export_frame, text="💾 CSV", command=lambda: self.export_results('csv'),
                     height=35).grid(row=0, column=1, padx=2, pady=2, sticky="ew")
        ctk.CTkButton(export_frame, text="💾 JSON", command=lambda: self.export_results('json'),
                     height=35).grid(row=0, column=2, padx=2, pady=2, sticky="ew")
        
        # Status
        self.status_label = ctk.CTkLabel(self.middle_frame, text="🟢 Готов к работе",
                                        font=ctk.CTkFont(size=12))
        self.status_label.pack(pady=5)
        
        ctk.CTkLabel(self.middle_frame, text="💡 Совет: Для загрузки папки - упакуйте в ZIP",
                    font=ctk.CTkFont(size=10), text_color="gray").pack(pady=2)
        
        # Right panel - Logs and Results
        self.right_frame = ctk.CTkFrame(self, corner_radius=10)
        self.right_frame.grid(row=0, column=2, padx=(5, 10), pady=10, sticky="nsew")
        self.right_frame.grid_rowconfigure((0, 1), weight=1)
        self.right_frame.grid_columnconfigure(0, weight=1)
        
        # Logs
        logs_container = ctk.CTkFrame(self.right_frame, corner_radius=10)
        logs_container.grid(row=0, column=0, padx=10, pady=(10, 5), sticky="nsew")
        
        ctk.CTkLabel(logs_container, text="📋 Терминал (в реальном времени)", 
                    font=ctk.CTkFont(size=16, weight="bold")).pack(pady=10, padx=10)
        
        self.logs_text = ctk.CTkTextbox(logs_container, font=ctk.CTkFont(family="Courier", size=11))
        self.logs_text.pack(fill="both", expand=True, padx=10, pady=(0, 10))
        self.logs_text.insert("1.0", "Система готова к работе\n")
        self.logs_text.configure(state="disabled")
        
        # Results with tabs
        results_container = ctk.CTkFrame(self.right_frame, corner_radius=10)
        results_container.grid(row=1, column=0, padx=10, pady=(5, 10), sticky="nsew")
        
        ctk.CTkLabel(results_container, text="📊 Результаты анализа", 
                    font=ctk.CTkFont(size=16, weight="bold")).pack(pady=10, padx=10)
        
        # Tabview
        self.tabview = ctk.CTkTabview(results_container)
        self.tabview.pack(fill="both", expand=True, padx=10, pady=(0, 10))
        
        self.tabview.add("Все результаты")
        self.tabview.add("По аккаунтам")
        
        # All results tab
        self.results_text = ctk.CTkTextbox(self.tabview.tab("Все результаты"), 
                                          font=ctk.CTkFont(family="Courier", size=11))
        self.results_text.pack(fill="both", expand=True)
        self.results_text.insert("1.0", "Запустите парсинг для просмотра результатов")
        self.results_text.configure(state="disabled")
        
        # By account tab
        self.accounts_text = ctk.CTkTextbox(self.tabview.tab("По аккаунтам"), 
                                           font=ctk.CTkFont(family="Courier", size=11))
        self.accounts_text.pack(fill="both", expand=True)
        self.accounts_text.insert("1.0", "Запустите парсинг для просмотра данных по аккаунтам")
        self.accounts_text.configure(state="disabled")
    
    def process_queues(self):
        """Process queues on main thread (thread-safe UI updates)"""
        # Process log queue
        try:
            while True:
                log_data = self.log_queue.get_nowait()
                timestamp, message, level = log_data
                
                self.logs_text.configure(state="normal")
                self.logs_text.insert("end", f"[{timestamp}] {message}\n")
                self.logs_text.see("end")
                self.logs_text.configure(state="disabled")
        except Empty:
            pass
        
        # Process result queue
        try:
            while True:
                result_data = self.result_queue.get_nowait()
                if result_data == 'COMPLETE':
                    self.display_results()
                    self.parsing_complete()
        except Empty:
            pass
        
        # Schedule next check
        self.after(100, self.process_queues)
    
    def select_all(self):
        for var in self.checkboxes.values():
            var.set(True)
    
    def deselect_all(self):
        for var in self.checkboxes.values():
            var.set(False)
    
    def add_log(self, message, level='info'):
        """Thread-safe logging"""
        timestamp = datetime.now().strftime('%H:%M:%S')
        self.log_queue.put((timestamp, message, level))
        print(f"[{timestamp}] [{level.upper()}] {message}")
    
    def get_selected_patterns(self):
        return [cat for cat, var in self.checkboxes.items() if var.get()]
    
    def convert_private_key(self, key_value):
        """Convert private key to all possible formats (supports both HEX and WIF input)"""
        try:
            formats = {}
            
            # Check if it's WIF format (starts with 5, K, or L)
            if key_value[0] in '5KL' and len(key_value) in (51, 52):
                try:
                    # Decode WIF to get raw bytes
                    decoded = base58.b58decode(key_value)
                    
                    # Extract key bytes (remove version and checksum)
                    if len(decoded) == 37:  # Uncompressed (1 + 32 + 4)
                        key_bytes = decoded[1:33]
                        compressed = False
                    elif len(decoded) == 38:  # Compressed (1 + 32 + 1 + 4)
                        key_bytes = decoded[1:33]
                        compressed = True
                    else:
                        raise ValueError("Invalid WIF length")
                    
                    # Convert to HEX
                    key_hex = key_bytes.hex()
                    formats['HEX'] = key_hex
                    formats['HEX_0x'] = '0x' + key_hex
                    
                    # Original WIF
                    formats['WIF_Original'] = key_value
                    
                except Exception as e:
                    self.add_log(f"Failed to decode WIF: {str(e)}", 'warning')
                    return {'Original': key_value}
            else:
                # Assume HEX format
                key_hex = key_value.replace('0x', '').replace('0X', '')
                
                # Validate hex
                try:
                    key_bytes = bytes.fromhex(key_hex)
                except ValueError:
                    return {'Original': key_value}
                
                formats['HEX'] = key_hex
                formats['HEX_0x'] = '0x' + key_hex
            
            # Generate all WIF variations (only if we have valid key_bytes)
            try:
                if 'key_bytes' not in locals():
                    key_bytes = bytes.fromhex(formats['HEX'])
                
                # Mainnet WIF uncompressed
                extended = b'\x80' + key_bytes
                checksum = hashlib.sha256(hashlib.sha256(extended).digest()).digest()[:4]
                wif = base58.b58encode(extended + checksum).decode()
                formats['WIF_Mainnet'] = wif
                
                # Mainnet WIF compressed
                extended_comp = b'\x80' + key_bytes + b'\x01'
                checksum_comp = hashlib.sha256(hashlib.sha256(extended_comp).digest()).digest()[:4]
                wif_comp = base58.b58encode(extended_comp + checksum_comp).decode()
                formats['WIF_Compressed'] = wif_comp
                
                # Testnet WIF uncompressed
                extended_test = b'\xef' + key_bytes
                checksum_test = hashlib.sha256(hashlib.sha256(extended_test).digest()).digest()[:4]
                wif_test = base58.b58encode(extended_test + checksum_test).decode()
                formats['WIF_Testnet'] = wif_test
                
                # Testnet WIF compressed
                extended_test_comp = b'\xef' + key_bytes + b'\x01'
                checksum_test_comp = hashlib.sha256(hashlib.sha256(extended_test_comp).digest()).digest()[:4]
                wif_test_comp = base58.b58encode(extended_test_comp + checksum_test_comp).decode()
                formats['WIF_Testnet_Compressed'] = wif_test_comp
                
            except Exception as e:
                self.add_log(f"Could not generate all WIF formats: {str(e)}", 'warning')
            
            return formats
        except Exception as e:
            self.add_log(f"Error converting private key: {str(e)}", 'error')
            return {'Original': key_value}
    
    def extract_from_email(self, file_path):
        try:
            with open(file_path, 'rb') as f:
                msg = email.message_from_binary_file(f)
            
            text_content = []
            subject = msg.get('Subject', '')
            if subject:
                text_content.append(f"Subject: {subject}")
            
            from_addr = msg.get('From', '')
            to_addr = msg.get('To', '')
            if from_addr:
                text_content.append(f"From: {from_addr}")
            if to_addr:
                text_content.append(f"To: {to_addr}")
            
            if msg.is_multipart():
                for part in msg.walk():
                    if part.get_content_type() == 'text/plain':
                        try:
                            payload = part.get_payload(decode=True)
                            if payload and isinstance(payload, bytes):
                                text_content.append(payload.decode('utf-8', errors='ignore'))
                        except:
                            pass
            else:
                try:
                    payload = msg.get_payload(decode=True)
                    if payload and isinstance(payload, bytes):
                        text_content.append(payload.decode('utf-8', errors='ignore'))
                except:
                    pass
            
            return '\n'.join(text_content)
        except Exception as e:
            self.add_log(f"Error reading .eml file: {str(e)}", 'error')
            return ""
    
    def process_file(self, file_path):
        if self.stop_requested:
            return None
        
        ext = Path(file_path).suffix.lower()
        
        try:
            if ext == '.eml':
                self.add_log(f"Processing .eml file: {os.path.basename(file_path)}", 'info')
                return self.extract_from_email(file_path)
            elif ext == '.json':
                self.add_log(f"Processing .json file: {os.path.basename(file_path)}", 'info')
                with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                    data = json.load(f)
                    return json.dumps(data, indent=2, ensure_ascii=False)
            elif ext in ['.txt', '.log']:
                self.add_log(f"Processing text file: {os.path.basename(file_path)}", 'info')
                with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                    return f.read()
            else:
                self.add_log(f"Skipping unsupported file: {os.path.basename(file_path)}", 'warning')
                return None
        except Exception as e:
            self.add_log(f"Error reading file: {str(e)}", 'error')
            return None
    
    def scan_text(self, text, keywords, selected_patterns):
        results = {
            'stats': defaultdict(int),
            'findings': [],
            'by_account': defaultdict(list)
        }
        
        lines = text.split('\n')
        total_lines = len(lines)
        
        self.add_log(f'Starting scan of {total_lines} lines...', 'info')
        
        for i, line in enumerate(lines):
            if self.stop_requested:
                self.add_log('Scan stopped by user', 'warning')
                break
            
            if keywords:
                for keyword in keywords:
                    if keyword.lower() in line.lower():
                        self.add_log(f'Found keyword "{keyword}" at line {i+1}', 'success')
            
            for category, patterns in SCAN_PATTERNS.items():
                if selected_patterns and category not in selected_patterns:
                    continue
                
                for pattern_info in patterns:
                    matches = re.finditer(pattern_info['pattern'], line, re.IGNORECASE)
                    for match in matches:
                        value = match.group(0)
                        
                        finding = {
                            'category': category,
                            'type': pattern_info['name'],
                            'value': value,
                            'line': i + 1
                        }
                        
                        if category == 'Private Key':
                            formats = self.convert_private_key(value)
                            finding['converted_formats'] = formats
                            self.add_log(f'Found {category} - {pattern_info["name"]}: {value[:20]}... (converted to {len(formats)} formats)', 'success')
                        else:
                            self.add_log(f'Found {category} - {pattern_info["name"]}: {value[:50]}...', 'success')
                        
                        results['findings'].append(finding)
                        results['stats'][category] += 1
                        
                        email_match = re.search(r'\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b', line)
                        if email_match:
                            account = email_match.group(0)
                            results['by_account'][account].append(finding)
            
            if i % 1000 == 0 and i > 0:
                progress = (i / total_lines) * 100
                self.add_log(f'Progress: {progress:.1f}% ({i}/{total_lines} lines)', 'info')
        
        total_found = sum(results['stats'].values())
        self.add_log(f'Scan complete! Found {total_found} total items', 'success')
        
        return dict(results['stats']), results['findings'], dict(results['by_account'])
    
    def parse_folder(self, folder_path, keywords, selected_patterns):
        all_text = []
        file_count = 0
        
        for root, dirs, files in os.walk(folder_path):
            if self.stop_requested:
                break
            
            for filename in files:
                if self.stop_requested:
                    break
                
                file_path = os.path.join(root, filename)
                text = self.process_file(file_path)
                
                if text:
                    all_text.append(text)
                    file_count += 1
        
        self.add_log(f'Processed {file_count} files', 'info')
        
        combined_text = '\n'.join(all_text)
        stats, findings, by_account = self.scan_text(combined_text, keywords, selected_patterns)
        
        self.current_results = {
            'stats': stats,
            'findings': findings,
            'by_account': by_account,
            'file_count': file_count
        }
    
    def load_file(self):
        file_paths = filedialog.askopenfilenames(
            title="Выберите файлы для парсинга",
            filetypes=[
                ("All supported", "*.txt *.log *.eml *.json *.zip"),
                ("Text files", "*.txt"),
                ("Log files", "*.log"),
                ("Email files", "*.eml"),
                ("JSON files", "*.json"),
                ("ZIP archives", "*.zip"),
                ("All files", "*.*")
            ]
        )
        
        if not file_paths:
            return
        
        file_path = file_paths[0]
        
        keywords_text = self.keywords_text.get("1.0", "end-1c")
        keywords = [k.strip() for k in keywords_text.split('\n') if k.strip()]
        selected_patterns = self.get_selected_patterns()
        
        if not selected_patterns:
            if not messagebox.askyesno("Подтверждение", "Не выбраны типы данных. Продолжить без фильтрации?"):
                return
        
        self.start_btn.configure(state="disabled")
        self.stop_btn.configure(state="normal")
        self.load_btn.configure(state="disabled")
        self.parsing_active = True
        self.stop_requested = False
        self.status_label.configure(text="🔴 Парсинг выполняется...")
        
        def parse_task():
            try:
                self.add_log(f'=== Processing file: {os.path.basename(file_path)} ===', 'info')
                
                if file_path.endswith('.zip'):
                    self.add_log('Detected ZIP archive, extracting...', 'info')
                    extract_path = 'temp_extracted'
                    os.makedirs(extract_path, exist_ok=True)
                    
                    with zipfile.ZipFile(file_path, 'r') as zip_ref:
                        zip_ref.extractall(extract_path)
                    
                    self.add_log('ZIP extracted, processing folder...', 'info')
                    self.parse_folder(extract_path, keywords, selected_patterns)
                else:
                    text = self.process_file(file_path)
                    if text:
                        stats, findings, by_account = self.scan_text(text, keywords, selected_patterns)
                        self.current_results = {
                            'stats': stats,
                            'findings': findings,
                            'by_account': by_account,
                            'file_count': 1
                        }
                
                self.add_log('=== Processing complete ===', 'success')
                self.result_queue.put('COMPLETE')
            except Exception as e:
                self.add_log(f'Error: {str(e)}', 'error')
                self.result_queue.put('COMPLETE')
        
        thread = threading.Thread(target=parse_task, daemon=True)
        thread.start()
    
    def start_parsing(self):
        text = self.input_text.get("1.0", "end-1c")
        if not text.strip():
            messagebox.showwarning("Ошибка", "Нет текста для анализа!")
            return
        
        keywords_text = self.keywords_text.get("1.0", "end-1c")
        keywords = [k.strip() for k in keywords_text.split('\n') if k.strip()]
        selected_patterns = self.get_selected_patterns()
        
        if not selected_patterns:
            if not messagebox.askyesno("Подтверждение", "Не выбраны типы данных. Продолжить без фильтрации?"):
                return
        
        self.start_btn.configure(state="disabled")
        self.stop_btn.configure(state="normal")
        self.load_btn.configure(state="disabled")
        self.parsing_active = True
        self.stop_requested = False
        self.status_label.configure(text="🔴 Парсинг выполняется...")
        
        def parse_task():
            try:
                self.add_log('=== Starting new parsing session ===', 'info')
                if keywords:
                    self.add_log(f'Keywords: {", ".join(keywords)}', 'info')
                if selected_patterns:
                    self.add_log(f'Selected patterns: {", ".join(selected_patterns)}', 'info')
                else:
                    self.add_log('Processing ALL data types', 'info')
                
                stats, findings, by_account = self.scan_text(text, keywords, selected_patterns)
                
                self.current_results = {
                    'stats': stats,
                    'findings': findings,
                    'by_account': by_account
                }
                
                self.add_log('=== Parsing session complete ===', 'success')
                self.result_queue.put('COMPLETE')
            except Exception as e:
                self.add_log(f'Error: {str(e)}', 'error')
                self.result_queue.put('COMPLETE')
        
        thread = threading.Thread(target=parse_task, daemon=True)
        thread.start()
    
    def stop_parsing(self):
        self.stop_requested = True
        self.add_log('Stop requested by user', 'warning')
    
    def parsing_complete(self):
        """Called on main thread when parsing completes"""
        self.parsing_active = False
        self.start_btn.configure(state="normal")
        self.stop_btn.configure(state="disabled")
        self.load_btn.configure(state="normal")
        self.status_label.configure(text="🟢 Готов к работе")
    
    def display_results(self):
        if not self.current_results:
            return
        
        # Display all results
        self.results_text.configure(state="normal")
        self.results_text.delete("1.0", "end")
        
        # Stats
        self.results_text.insert("end", "=== СТАТИСТИКА ===\n\n", "header")
        for category, count in self.current_results['stats'].items():
            self.results_text.insert("end", f"{category}: {count}\n")
        
        self.results_text.insert("end", f"\n=== НАЙДЕННЫЕ ДАННЫЕ ({len(self.current_results['findings'])}) ===\n\n")
        
        # Findings (limit to 200)
        for finding in self.current_results['findings'][:200]:
            self.results_text.insert("end", f"\n[{finding['category']} - {finding['type']}] (строка {finding['line']})\n", "category")
            self.results_text.insert("end", f"{finding['value']}\n")
            
            if 'converted_formats' in finding:
                self.results_text.insert("end", "\nКонвертированные форматы:\n", "formats")
                for fmt, val in finding['converted_formats'].items():
                    self.results_text.insert("end", f"  {fmt}: {val}\n")
        
        if len(self.current_results['findings']) > 200:
            self.results_text.insert("end", f"\n... показано первые 200 из {len(self.current_results['findings'])} результатов\n")
        
        self.results_text.configure(state="disabled")
        
        # Display by account
        self.accounts_text.configure(state="normal")
        self.accounts_text.delete("1.0", "end")
        
        if self.current_results['by_account']:
            for account, findings in self.current_results['by_account'].items():
                self.accounts_text.insert("end", f"\n📧 {account} ({len(findings)} элементов)\n", "account_header")
                self.accounts_text.insert("end", "=" * 60 + "\n")
                
                for finding in findings[:50]:
                    self.accounts_text.insert("end", f"\n[{finding['category']} - {finding['type']}]\n")
                    self.accounts_text.insert("end", f"{finding['value']}\n")
                
                if len(findings) > 50:
                    self.accounts_text.insert("end", f"\n... показано первые 50 из {len(findings)}\n")
        else:
            self.accounts_text.insert("end", "Email аккаунты не найдены")
        
        self.accounts_text.configure(state="disabled")
    
    def export_results(self, format_type):
        if not self.current_results:
            messagebox.showwarning("Ошибка", "Нет результатов для экспорта!")
            return
        
        file_path = filedialog.asksaveasfilename(
            defaultextension=f".{format_type}",
            filetypes=[(f"{format_type.upper()} files", f"*.{format_type}")],
            initialfile=f"scan_results.{format_type}"
        )
        
        if not file_path:
            return
        
        try:
            if format_type == 'txt':
                content = '=== РЕЗУЛЬТАТЫ СКАНИРОВАНИЯ ===\n\n'
                content += '--- СТАТИСТИКА ---\n'
                for cat, count in self.current_results['stats'].items():
                    content += f"{cat}: {count}\n"
                content += '\n--- НАЙДЕННЫЕ ДАННЫЕ ---\n'
                for f in self.current_results['findings']:
                    content += f"\n[{f['category']} - {f['type']}]\n{f['value']}\n"
                    if 'converted_formats' in f:
                        content += "Конвертированные форматы:\n"
                        for fmt, val in f['converted_formats'].items():
                            content += f"  {fmt}: {val}\n"
                
                with open(file_path, 'w', encoding='utf-8') as file:
                    file.write(content)
                    
            elif format_type == 'csv':
                import csv
                with open(file_path, 'w', newline='', encoding='utf-8') as file:
                    writer = csv.writer(file)
                    writer.writerow(['Category', 'Type', 'Value', 'Line'])
                    for f in self.current_results['findings']:
                        writer.writerow([f['category'], f['type'], f['value'], f.get('line', '')])
                        
            elif format_type == 'json':
                with open(file_path, 'w', encoding='utf-8') as file:
                    json.dump(self.current_results, file, indent=2, ensure_ascii=False)
            
            messagebox.showinfo("Успех", f"Результаты сохранены в {file_path}")
            self.add_log(f"Results exported to {file_path}", 'success')
        except Exception as e:
            messagebox.showerror("Ошибка", f"Ошибка сохранения: {str(e)}")
            self.add_log(f"Export error: {str(e)}", 'error')


if __name__ == "__main__":
    print("=" * 60)
    print("🔍 Confidential Data Scanner - GUI Application")
    print("=" * 60)
    print("Starting GUI application...")
    print("=" * 60)
    
    app = ScannerApp()
    app.mainloop()
