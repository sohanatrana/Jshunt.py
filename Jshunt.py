#!/usr/bin/env python3
# Waymore Plus - Enhanced Version
# Combines all functionality from old_script.py and Jshunt.py

import argparse
import enum
import importlib.util
import json
import os
import random
import tldextract
import math
import re
import sys
import threading
import time
import urllib3
import hashlib
import warnings
import functools
import signal
from signal import SIGINT, SIGTERM
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path
from signal import SIGINT, signal
from typing import Any, Dict, List, Optional, Set, Tuple, Union
from urllib.parse import urljoin, urlparse, urlsplit, urlunsplit, quote, unquote
from concurrent.futures import ThreadPoolExecutor, as_completed, Future
from dataclasses import dataclass
from enum import Enum

import requests
import yaml
from requests.adapters import HTTPAdapter, Retry
from termcolor import colored
from colorama import init, Fore, Back, Style

# Initialize colorama for cross-platform colored output
init(autoreset=True)

# Disable SSL warnings
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# Version placeholder
__version__ = "waymore-plus-2025.12.03-enhanced"

# ========= Message tracking to prevent duplicates =========
_printed_messages = set()
_message_lock = threading.Lock()

# ========= Global runtime/safety state =========
class StopProgram(enum.Enum):
    SIGINT = 1
    WEBARCHIVE_PROBLEM = 2
    MEMORY_THRESHOLD = 3

stopProgram = None
interrupt_event = threading.Event()
process = None

# ========= URL TRACKING GLOBALS =========
scanned_urls: Set[str] = set()
url_hash_cache: Dict[str, str] = {}
discovered_full_urls = set()
discovered_half_uris = set()

# Track scanning progress per URL
_scanned_url_messages = set()

# Global set to track saved findings
saved_finding_hashes = set()
output_file_lock = threading.Lock()

# Track visited endpoints to prevent repeated scans/loops
visited_endpoints: Set[str] = set()
visited_raw_urls: Set[str] = set()

# ========= Excluded domains =========
excluded_domains: Set[str] = set()

# ========= Random user agents (one UA per request, always rotated) =========
class Config:
    USER_AGENTS = [
    # Rotated per request to avoid static signature problems
    'SAMSUNG-GT-E2222/E2222DDKE3 NetFront/4.1 Profile/MIDP-2.0 Configuration/CLDC-1.1',
    'SAMSUNG-GT-E2222/E2222DDKE5 NetFront/4.1 Profile/MIDP-2.0 Configuration/CLDC-1.1'
    ]

def get_random_user_agent() -> str:
    return random.choice(Config.USER_AGENTS)

# ========= Output defaults, filters =========
DEFAULT_OUTPUT_DIR = os.path.expanduser("~/.config/waymore")
DEFAULT_LIMIT = 5000
DEFAULT_TIMEOUT = 30

# When saving "all_urls.txt", exclude these extensions/mimes
BLACKLISTED_EXTS = {
    ".css", ".jpg", ".jpeg", ".png", ".svg", ".gif", ".ico", ".bmp",
    ".webp", ".mp4", ".webm", ".mov", ".mp3", ".m4a", ".m4p", ".pdf",
    ".ttf", ".otf", ".woff", ".woff2", ".eot", ".tif", ".tiff"
}

# Level-1 and Level-2 extension sets (scan targeting)
LEVEL1_EXTS = {
    ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".vue", ".svelte",
    ".coffee", ".ls", ".less", ".wasm", ".config"
}
LEVEL2_EXTS = {
    ".env", ".config", ".cfg", ".conf", ".ini", ".yml", ".yaml", ".htaccess", ".htpasswd"
}

MAP_ELIGIBLE_EXTS = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx"}

# Source provider endpoints
WAYBACK_URL = "https://web.archive.org/cdx/search/cdx?url={DOMAIN}{COLLAPSE}&fl=timestamp,original,mimetype,statuscode,digest"
CCRAWL_INDEX_URL = "https://index.commoncrawl.org/collinfo.json"
ALIENVAULT_URL = "https://otx.alienvault.com/api/v1/indicators/{TYPE}/{DOMAIN}/url_list?limit=500"
URLSCAN_URL = "https://urlscan.io/api/v1/search/?q=domain:{DOMAIN}{DATERANGE}&size=10000"
URLSCAN_DOM_URL = "https://urlscan.io/dom/"
VIRUSTOTAL_URL = "https://www.virustotal.com/vtapi/v2/domain/report?apikey={APIKEY}&domain={DOMAIN}"
INTELX_SEARCH_URL = "https://2.intelx.io/phonebook/search"
INTELX_RESULTS_URL = "https://2.intelx.io/phonebook/search/result?id="
INTELX_ACCOUNT_URL = "https://2.intelx.io/authenticate/info"

# Runtime globals
HTTP_ADAPTER = None
HTTP_ADAPTER_CC = None
args = None

# API Keys
URLSCAN_API_KEY = "019ae4e5-a410-743b-ba0c-39a0aa1aac3c"
VIRUSTOTAL_API_KEY = "371d9ef2308fa0cb6bba79116684a5dde1384c7cc5d922e267edd46c2dd6a9f5"
INTELX_API_KEY = "13a1d719-2cdd-46fc-991b-dbef5685bc44"

# Collections
sourceCounts: Dict[str, int] = defaultdict(int)

# Memory tracking
try:
    import psutil
    process = psutil.Process(os.getpid())
    currentMemUsage = 0
    currentMemPercent = 0
    maxMemoryUsage = 0
    maxMemoryPercent = 0
except Exception:
    currentMemUsage = -1
    currentMemPercent = -1
    maxMemoryUsage = -1
    maxMemoryPercent = -1

def getMemory():
    global currentMemUsage, currentMemPercent, maxMemoryUsage, maxMemoryPercent, stopProgram, process
    try:
        if process is None:
            return
        import psutil as _ps
        currentMemUsage = process.memory_info().rss
        currentMemPercent = math.ceil(_ps.virtual_memory().percent)
        maxMemoryUsage = max(maxMemoryUsage, currentMemUsage)
        maxMemoryPercent = max(maxMemoryPercent, currentMemPercent)
        if args and currentMemPercent > args.memory_threshold:
            stopProgram = StopProgram.MEMORY_THRESHOLD
    except Exception:
        pass

# ========= Enhanced Smart Content Fetcher =========
class SmartContentFetcher:
    BINARY_EXTENSIONS = {
        '.zip', '.rar', '.7z', '.tar', '.gz', '.tgz', '.bz2', '.xz',
        '.exe', '.dll', '.so', '.dylib', '.bin', '.deb', '.rpm', '.msi',
        '.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx', '.epub', '.mobi'
    }
    
    TEXT_EXTENSIONS = {
        '.js', '.mjs', '.cjs', '.jsx', '.ts', '.tsx', '.vue', '.svelte',
        '.coffee', '.ls', '.less', '.wasm', '.config',
        '.env', '.cfg', '.conf', '.ini', '.yml', '.yaml', '.json', '.xml',
        '.txt', '.log', '.md', '.markdown', '.html', '.htm', '.css',
        '.php', '.py', '.rb', '.java', '.c', '.cpp', '.cs', '.go', '.rs',
        '.sql', '.sh', '.bash', '.zsh', '.ps1', '.bat', '.psd1', '.psm1'
    }
    
    @staticmethod
    def needs_full_download(url: str) -> bool:
        try:
            path = urlsplit(url).path.lower()
            for ext in SmartContentFetcher.BINARY_EXTENSIONS:
                if path.endswith(ext):
                    return True
            return False
        except Exception:
            return True
    
    @staticmethod
    def can_stream_partially(url: str) -> bool:
        try:
            path = urlsplit(url).path.lower()
            for ext in SmartContentFetcher.TEXT_EXTENSIONS:
                if path.endswith(ext):
                    return True
            return False
        except Exception:
            return False

# ========= Enhanced HTTP Session Management =========
def create_session() -> requests.Session:
    session = requests.Session()
    
    # Conservative retry policy for Wayback
    retry = Retry(
        total=1,  # Only retry once
        backoff_factor=2.0,
        status_forcelist=[429, 500, 502, 503, 504],
        raise_on_status=False,
        respect_retry_after_header=True,
    )
    
    adapter = HTTPAdapter(
        max_retries=retry,
        pool_connections=2,  # Very small pool
        pool_maxsize=2,
        pool_block=True,
    )
    
    session.mount("https://", adapter)
    session.mount("http://", adapter)
    
    # Set conservative timeouts
    session.request = functools.partial(session.request, timeout=30)
    
    return session

WAYBACK_SESSION = None

def get_wayback_session() -> requests.Session:
    global WAYBACK_SESSION
    if WAYBACK_SESSION is None:
        WAYBACK_SESSION = create_session()
        # Wayback-specific configuration
        WAYBACK_SESSION.headers.update({
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.5",
            "Accept-Encoding": "gzip, deflate, br",
            "DNT": "1",
            "Connection": "keep-alive",
            "Upgrade-Insecure-Requests": "1",
            "Cache-Control": "max-age=0",
        })
    return WAYBACK_SESSION

_session = None
def get_session() -> requests.Session:
    global _session
    if _session is None:
        _session = create_session()
    return _session  



def smart_get_content(url: str, timeout: int = 30) -> Tuple[Optional[str], Optional[int]]:
    # Clean URL string first
    url = clean_url_string(url)
    
    # Validate URL
    try:
        parsed = urlparse(url)
        if not parsed.scheme or not parsed.netloc:
            if args.verbose >= 3:
                writerr(colored(f"    Invalid URL: {url}", "red"), level=3)
            return None, None
    except Exception:
        if args.verbose >= 3:
            writerr(colored(f"    URL parse error: {url}", "red"), level=3)
        return None, None
    
    # Special handling for Wayback Machine
    is_wayback = 'web.archive.org' in parsed.netloc.lower()
    
    # Create NEW session each time to ensure fresh headers
    session = create_session()
    headers = {
        "User-Agent": get_random_user_agent(),
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.5",
        "Accept-Encoding": "gzip, deflate",
        "Connection": "close",  # Use close instead of keep-alive
        "Upgrade-Insecure-Requests": "1",
    }
    
    if is_wayback:
        # More conservative Wayback headers
        headers.update({
            "DNT": "1",
            "Sec-Fetch-Dest": "document",
            "Sec-Fetch-Mode": "navigate",
            "Sec-Fetch-Site": "none",
            "Sec-Fetch-User": "?1",
            "Cache-Control": "max-age=0",
        })
        # Add delay for Wayback requests
        time.sleep(1.5)
    
    if args.verbose >= 3:
        writerr(colored(f"    Requesting: {parsed.scheme}://{parsed.netloc}{parsed.path[:50]}...", "cyan"), level=3)
        writerr(colored(f"    UA: {headers['User-Agent'][:50]}...", "cyan"), level=3)
    
    try:
        # Try HEAD first for Wayback to be polite
        if is_wayback:
            try:
                head_resp = session.head(
                    url, 
                    headers=headers, 
                    timeout=5, 
                    verify=False, 
                    allow_redirects=True
                )
                if head_resp.status_code in [429, 403, 503]:
                    if args.verbose:
                        writerr(colored(f"    Wayback blocked (HEAD): HTTP {head_resp.status_code}", "yellow"))
                    return None, head_resp.status_code
            except Exception:
                pass
        
        # Now try GET
        resp = session.get(
            url, 
            headers=headers, 
            timeout=timeout, 
            verify=False, 
            allow_redirects=True,
            stream=False  # Don't stream for Wayback
        )
        
        status_code = resp.status_code
        
        # Handle rate limiting
        if status_code == 429:
            if args.verbose:
                writerr(colored(f"    Rate limited (429), waiting...", "yellow"))
            time.sleep(10)
            return None, 429
        
        if status_code == 403:
            if args.verbose:
                writerr(colored(f"    Access forbidden (403)", "red"))
            return None, 403
        
        if status_code != 200:
            if args.verbose >= 2:
                writerr(colored(f"    HTTP {status_code} for {parsed.netloc}", "yellow"), level=2)
            return None, status_code
        
        # Get content with size limit
        content = resp.text
        if len(content) > 50 * 1024 * 1024:  # 50MB limit
            content = content[:50 * 1024 * 1024]
        
        return content, status_code
        
    except requests.exceptions.Timeout:
        if args.verbose:
            writerr(colored(f"    Timeout: {parsed.netloc}", "yellow"))
        return None, None
    except requests.exceptions.ConnectionError:
        if args.verbose:
            writerr(colored(f"    Connection error: {parsed.netloc}", "yellow"))
        return None, None
    except Exception as e:
        if args.verbose:
            writerr(colored(f"    Error fetching {url}: {str(e)[:100]}", "red"))
        return None, None


# ========= Enhanced Rate Limiter =========
class RateLimiter:
    def __init__(self, max_workers: int, delay: float = 0.5):
        self.semaphore = threading.Semaphore(max_workers)
        self.delay = delay
        self.last_request_time = 0
    
    def acquire(self):
        self.semaphore.acquire()
        current_time = time.time()
        time_since_last = current_time - self.last_request_time
        if time_since_last < self.delay:
            time.sleep(self.delay - time_since_last)
        self.last_request_time = time.time()
    
    def release(self):
        self.semaphore.release()

# ========= Domain filtering =========
def is_domain_excluded(url: str) -> bool:
    if not excluded_domains:
        return False
    
    try:
        parsed = urlparse(url)
        if not parsed.netloc:
            return False
        
        url_domain = parsed.netloc.lower()
        for excluded in excluded_domains:
            excluded = excluded.lower()
            if url_domain == excluded or url_domain.endswith('.' + excluded):
                return True
    except Exception:
        pass
    return False

# ========= URL helpers =========
def is_blacklisted(url: str) -> bool:
    try:
        p = urlsplit(url).path.lower()
        for ext in BLACKLISTED_EXTS:
            if p.endswith(ext):
                return True
    except Exception:
        pass
    return False

def has_target_extension(url: str, enable_level2: bool = False) -> bool:
    try:
        p = urlsplit(url).path.lower()
        
        if p.endswith(".js.map"):
            return True
        
        for ext in LEVEL1_EXTS:
            if p.endswith(ext):
                return True
        
        if enable_level2:
            for ext in LEVEL2_EXTS:
                if p.endswith(ext):
                    return True
        
        return False
    except Exception:
        return False

def clean_url_string(url_str: str) -> str:
    """
    Clean URL string that might be wrapped in JSON array format.
    Example: '["https://example.com"]' -> 'https://example.com'
    """
    if not url_str:
        return url_str
    
    url_str = url_str.strip()
    
    # Remove JSON array brackets
    if url_str.startswith('["') and url_str.endswith('"]'):
        url_str = url_str[2:-2]
    elif url_str.startswith('[["') and url_str.endswith('"]]'):
        url_str = url_str[3:-3]
    elif url_str.startswith('["'):
        url_str = url_str[2:]
    elif url_str.startswith('['):
        url_str = url_str[1:]
    
    if url_str.endswith('"]'):
        url_str = url_str[:-2]
    elif url_str.endswith('"]'):
        url_str = url_str[:-2]
    elif url_str.endswith('"'):
        url_str = url_str[:-1]
    elif url_str.endswith(']'):
        url_str = url_str[:-1]
    
    # Remove trailing commas
    url_str = url_str.rstrip(',')
    
    return url_str.strip()

def normalize_js_url(url: str) -> str:
    # Clean URL first
    url = clean_url_string(url)
    
    try:
        parts = urlsplit(url)
        path = parts.path
        lower = path.lower()
        if ".js.map" in lower:
            idx = lower.rfind(".js.map")
            clean_path = path[:idx + len(".js.map")]
            return urlunsplit((parts.scheme, parts.netloc, clean_path, "", ""))
        if ".js" in lower:
            idx = lower.rfind(".js")
            clean_path = path[:idx + len(".js")]
            return urlunsplit((parts.scheme, parts.netloc, clean_path, "", ""))
        return urlunsplit((parts.scheme, parts.netloc, path, "", ""))  # Remove query and fragment
    except Exception:
        return url

def add_map_variant(url: str) -> Optional[str]:
    """Append .map to map-eligible extensions"""
    try:
        parts = urlsplit(url)
        path = parts.path
        for ext in MAP_ELIGIBLE_EXTS:
            if path.endswith(ext):
                new_path = path + ".map"
                return urlunsplit((parts.scheme, parts.netloc, new_path, parts.query, parts.fragment))
    except Exception:
        pass
    return None


# ========= URL TRACKING FUNCTIONS =========
def hash_url(url: str) -> str:
    """Create hash for URL tracking"""
    if url not in url_hash_cache:
        url_hash_cache[url] = hashlib.sha256(url.encode()).hexdigest()
    return url_hash_cache[url]

def should_scan_url(url: str, base_domain: str = "") -> bool:
    """Check if URL should be scanned"""
    # Already scanned?
    if hash_url(url) in scanned_urls:
        return False
    
    # Check domain if base_domain provided
    if base_domain:
        try:
            parsed = urlparse(url)
            url_domain = parsed.netloc.lower()
            if not url_domain.endswith(base_domain):
                return False
        except:
            return False
    
    # Check if has target extension
    if not has_target_extension(url, args.level2):
        return False
    
    return True

def mark_url_scanned(url: str):
    """Mark URL as scanned"""
    scanned_urls.add(hash_url(url))

# ========= DOMAIN FILTER =========

# ========= Enhanced DomainFilter =========
class DomainFilter:
    def __init__(self, target_domain: str):
        self.target_domain = self.strip_port(target_domain.lower())
        self.base_domain = self.extract_base_domain(self.target_domain)
        self.allowed_domains = set()
        self.allowed_domains.add(self.base_domain)
        
        # Add wildcard pattern for subdomains
        if self.base_domain:
            self.allowed_domains.add(f"*.{self.base_domain}")

    def strip_port(self, host: str) -> str:
        return host.split(':')[0]

    def extract_base_domain(self, domain: str) -> str:
        extracted = tldextract.extract(domain.lower())
        if extracted.suffix:
            return f"{extracted.domain}.{extracted.suffix}"
        return extracted.domain

    def is_same_domain(self, url: str) -> bool:
        if not url or not isinstance(url, str):
            return False
        
        # Relative URLs are always same domain
        if url.startswith(('/', './', '../')):
            return True
        
        if url.startswith('//'):
            url = 'https:' + url
        
        try:
            parsed = urlparse(url)
            if not parsed.netloc:
                return True
            
            url_domain = self.strip_port(parsed.netloc.lower())
            
            # Get base domain of the URL
            extracted = tldextract.extract(url_domain)
            url_base_domain = f"{extracted.domain}.{extracted.suffix}"
            
            # Compare base domains
            if url_base_domain == self.base_domain:
                return True
            
            # Check if it's a subdomain of our target
            if url_domain.endswith(f".{self.base_domain}"):
                return True
                
            return False
        except Exception:
            return False

    def get_base_domain(self) -> str:
        return self.base_domain

# ========= Output and file helpers =========
def get_output_filename(base_output: str, target: str, save_by_subdomain: bool = False) -> str:
    base_name = Path(base_output).stem
    ext = Path(base_output).suffix
    
    if save_by_subdomain and '.' in target:
        parts = target.split('.')
        if len(parts) > 2:
            subdomain = parts[0]
            if len(parts) > 3:
                subdomain = '.'.join(parts[:-2])
            
            safe_subdomain = subdomain.replace('.', '-').replace('_', '-')
            return f"{base_name}-{safe_subdomain}{ext}"
    
    safe_target = target.replace('.', '-').replace('/', '-').replace(':', '').replace('*', 'wildcard')
    return f"{base_name}-{safe_target}{ext}"

def write_all_urls(all_urls: Set[str], target: str = ""):
    try:
        filtered = []
        for u in sorted(all_urls):
            if is_blacklisted(u):
                continue
            if is_domain_excluded(u):
                continue
            filtered.append(u)
        
        filename = f"all_urls_{target.replace('.', '-').replace('*', 'wildcard')}.txt" if target else "all_urls.txt"
        with open(filename, "w", encoding="utf-8") as f:
            for u in filtered:
                f.write(u + "\n")
        
        writerr(colored(f"✓ Saved {len(filtered)} URLs to {filename}", "cyan"))
    except Exception as e:
        if args.verbose:
            writerr(colored(f"✗ Error saving all URLs: {str(e)}", "red"))

# ========= Enhanced Progress and output helpers =========
terminalWidth = 135

def get_terminal_width():
    try:
        return os.get_terminal_size().columns
    except:
        return 135

def getProgressBarLength():
    try:
        offset = 60
        return max(20, get_terminal_width() - offset)
    except Exception:
        return 20

class ProgressBar:
    def __init__(self, total: int, prefix: str = "", suffix: str = "", length: int = None, min_verbose: int = 2):
        self.total = total
        self.prefix = prefix
        self.suffix = suffix
        self.length = length if length is not None else getProgressBarLength()
        self.current = 0
        self.start_time = time.time()
        self.last_update = 0
        self.update_interval = 0.1  # Update every 100ms
        self.min_verbose = min_verbose  # Minimum verbose level to show


    def update(self, increment: int = 1):
        # Don't show progress if verbose level is too low
        if args is None or args.verbose < self.min_verbose:  # ADDED args check
            return

        
        self.current += increment
        current_time = time.time()
    
        # Throttle updates for performance
        if current_time - self.last_update < self.update_interval and self.current < self.total:
            return
    
        self.last_update = current_time
        self.display()


    def display(self):
        # Don't show progress if verbose level is too low
        if args.verbose < self.min_verbose:  # FIXED: args.verbose not level
            return
            
        if self.total <= 0:
            return
    
        # =============== ADD THIS SECTION HERE ===============
        # Create unique key for this progress update
        progress_key = f"progress:{self.prefix}:{self.current}/{self.total}"
        with _message_lock:
            if progress_key in _printed_messages:
                return
            _printed_messages.add(progress_key)
        # =====================================================
    
        # Rest of your original code...
        elapsed = time.time() - self.start_time
        percent = min(100, (self.current / float(self.total)) * 100)
    
        # Calculate ETA
        if self.current > 0 and elapsed > 0:
            items_per_second = self.current / elapsed
            eta_seconds = (self.total - self.current) / items_per_second if items_per_second > 0 else 0
        
            # Format ETA
            if eta_seconds < 60:
                eta_str = f"{eta_seconds:.0f}s"
            elif eta_seconds < 3600:
                eta_str = f"{eta_seconds/60:.0f}m"
            else:
                eta_str = f"{eta_seconds/3600:.1f}h"
        else:
            eta_str = "?"
    
        filled_length = int(self.length * self.current // self.total)
        bar = '█' * filled_length + '░' * (self.length - filled_length)
    
        # Color based on completion
        if percent == 100:
            bar_color = Fore.GREEN
            percent_color = Fore.GREEN
        elif percent > 75:
            bar_color = Fore.CYAN
            percent_color = Fore.CYAN
        elif percent > 50:
            bar_color = Fore.YELLOW
            percent_color = Fore.YELLOW
        else:
            bar_color = Fore.RED
            percent_color = Fore.RED
    
        progress_text = f"\r{self.prefix} │{bar_color}{bar}{Fore.RESET}│ {percent_color}{percent:5.1f}%{Fore.RESET} [{self.current}/{self.total}] ETA: {eta_str} {self.suffix}"
    
        sys.stdout.write(progress_text)
        sys.stdout.flush()

    def finish(self):
        # Don't show progress if verbose level is too low
        if args.verbose < self.min_verbose:
            return
            
        self.current = self.total
        self.display()
        print()  # New line after completion


def printProgressBar(iteration, total, prefix="", suffix="", length=None, fill="█", print_end="\r"):
    if total <= 0:
        return
    
    if length is None:
        length = getProgressBarLength()
    
    percent = ("{0:.1f}").format(100 * (iteration / float(total)))
    filledLength = int(length * iteration // total)
    bar = fill * filledLength + '░' * (length - filledLength)
    
    if iteration == total:
        progress_text = f"\r{prefix} │{Fore.GREEN}{bar}{Fore.RESET}│ {Fore.GREEN}{percent}%{Fore.RESET} {suffix} "
        sys.stdout.write(progress_text + "\n")
        sys.stdout.flush()
    else:
        progress_text = f"\r{prefix} │{Fore.CYAN}{bar}{Fore.RESET}│ {Fore.YELLOW}{percent}%{Fore.RESET} {suffix} "
        sys.stdout.write(progress_text)
        sys.stdout.flush()


def write(text="", level=1, pipe=False):
    """
    Write to stdout with verbose level checking.
    level: 1=always show (default), 2=show if verbose>=2, 3=show if verbose>=3
    """
    with _message_lock:
        # Create a unique key for this message
        message_hash = hashlib.md5(f"{text}|{level}".encode()).hexdigest()[:16]
        if message_hash in _printed_messages:
            return
        _printed_messages.add(message_hash)

    if args is None:
        # If args not parsed yet, always show level 1
        if level == 1 or (level > 1 and args and args.verbose >= level):
            if sys.stdout.isatty() or (not sys.stdout.isatty() and pipe):
                if "\r" in text:
                    sys.stdout.write(text)
                else:
                    sys.stdout.write(text + "\n")
        return
    
    # Check if we should show based on level
    should_show = False
    if level == 1:
        should_show = True  # Level 1 always shows
    elif level == 2 and args.verbose >= 2:
        should_show = True
    elif level == 3 and args.verbose >= 3:
        should_show = True
    elif level == 0:
        should_show = False  # Level 0 never shows
    
    if should_show:
        if sys.stdout.isatty() or (not sys.stdout.isatty() and pipe):
            if "\r" in text:
                sys.stdout.write(text)
            else:
                sys.stdout.write(text + "\n")


def writerr(text="", level=1, pipe=False):
    """
    Write to stderr with verbose level checking.
    level: 1=always show, 2=show if verbose>=2, 3=show if verbose>=3
    """
    with _message_lock:
        # Create a unique key for this message
        message_hash = hashlib.md5(f"{text}|{level}".encode()).hexdigest()[:16]
        if message_hash in _printed_messages:
            return
        _printed_messages.add(message_hash)

    if args is None:
        # If args not parsed yet, always show
        if sys.stdout.isatty():
            if "\r" in text:
                sys.stdout.write(text)
            else:
                sys.stdout.write(text + "\n")
        else:
            if "\r" in text:
                sys.stderr.write(text)
            else:
                sys.stderr.write(text + "\n")
        return

    # Check if we should show based on level
    should_show = False
    if level == 1:
        should_show = True  # Level 1 always shows
    elif level == 2 and args.verbose >= 2:
        should_show = True
    elif level == 3 and args.verbose >= 3:
        should_show = True
    elif level == 0:
        should_show = False  # Level 0 never shows
    
    if should_show:
        if sys.stdout.isatty():
            if "\r" in text:
                sys.stdout.write(text)
            else:
                sys.stdout.write(text + "\n")
        else:
            if "\r" in text:
                sys.stderr.write(text)
            else:
                sys.stderr.write(text + "\n")


def print_finding(finding: Dict[str, Any]):
    """Print a finding in a nicely formatted way with colors"""
    if args.verbose < 3:
        return
    
    # Create a border
    border = f"{Fore.CYAN}╭{'─'*78}╮{Fore.RESET}"
    end_border = f"{Fore.CYAN}╰{'─'*78}╯{Fore.RESET}"
    
    # Prepare content
    finding_type = finding['type']
    matched = finding['matched']
    source = finding['source_url']
    context = finding['context']
    
    # Truncate if too long
    if len(matched) > 70:
        matched_display = matched[:67] + "..."
    else:
        matched_display = matched
    
    if len(context) > 70:
        context_display = context[:67] + "..."
    else:
        context_display = context
    
    # Print with formatting
    print(border)
    print(f"{Fore.CYAN}│{Fore.RESET} {Fore.RED}✗ FOUND:{Fore.RESET} {Fore.YELLOW}{finding_type.upper():<40}{Fore.RESET} {Fore.CYAN}│{Fore.RESET}")
    print(f"{Fore.CYAN}│{Fore.RESET} {' ' * 78} {Fore.CYAN}│{Fore.RESET}")
    print(f"{Fore.CYAN}│{Fore.RESET} {Fore.GREEN}● Source:{Fore.RESET} {source[:68]}{'...' if len(source) > 68 else ''}")
    print(f"{Fore.CYAN}│{Fore.RESET} {Fore.GREEN}● Matched:{Fore.RESET} {Fore.MAGENTA}{matched_display}{Fore.RESET}")
    print(f"{Fore.CYAN}│{Fore.RESET} {Fore.GREEN}● Context:{Fore.RESET} {context_display}")
    print(end_border)
    print()  # Empty line for separation









def showBanner():
    # Always show banner (level 1)
    write("", level=1)
    banner = f"""
{Fore.MAGENTA}██╗    ██╗ █████╗ ██╗   ██╗███╗   ███╗ ██████╗ ██████╗ ███████╗    ██████╗ ██╗     ██╗   ██╗███████╗
{Fore.MAGENTA}██║    ██║██╔══██╗╚██╗ ██╔╝████╗ ████║██╔═══██╗██╔══██╗██╔════╝    ██╔══██╗██║     ██║   ██║██╔════╝
{Fore.MAGENTA}██║ █╗ ██║███████║ ╚████╔╝ ██╔████╔██║██║   ██║██████╔╝███████╗    ██████╔╝██║     ██║   ██║███████╗
{Fore.MAGENTA}██║███╗██║██╔══██║  ╚██╔╝  ██║╚██╔╝██║██║   ██║██╔══██╗╚════██║    ██╔═══╝ ██║     ██║   ██║╚════██║
{Fore.MAGENTA}╚███╔███╔╝██║  ██║   ██║   ██║ ╚═╝ ██║╚██████╔╝██║  ██║███████║    ██║     ███████╗╚██████╔╝███████║
{Fore.MAGENTA} ╚══╝╚══╝ ╚═╝  ╚═╝   ╚═╝   ╚═╝     ╚═╝ ╚═════╝ ╚═╝  ╚═╝╚══════╝    ╚═╝     ╚══════╝ ╚═════╝ ╚══════╝
    """
    write(banner, level=1)
    write(f"{Fore.CYAN}Version: {__version__}", level=1)
    write(f"{Fore.YELLOW}Enhanced JavaScript and Endpoint Scanner", level=1)
    write("", level=1)


def handler(signal_received, frame):
    global stopProgram
    if stopProgram is None:
        stopProgram = StopProgram.SIGINT
        interrupt_event.set()
        writerr(colored("\n\n[!] Interrupted. Saving current findings...", "red", attrs=['bold']))
        
        # Immediately save all current findings
        try:
            if 'all_findings' in globals() and all_findings:
                temp_file = f"interrupted_findings_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
                with open(temp_file, "w", encoding="utf-8") as f:
                    for finding in all_findings:
                        f.write(json.dumps(finding, ensure_ascii=False) + "\n")
                writerr(colored(f"[✓] Saved {len(all_findings)} findings to {temp_file}", "green"))
        except Exception:
            pass
        
        # Force exit after short delay
        time.sleep(1)
        sys.exit(1)

# Register for both SIGINT and SIGTERM
signal(SIGINT, handler)
signal(SIGTERM, handler)


# ========= Enhanced WebArchive discovery (MODIFICATION-2: Single pattern only) =========
class WaybackClient:
    def __init__(self):
        self.last_request_time = 0
        self.min_delay = 2.0  # Minimum 2 seconds between requests
    
    def query_cdx(self, pattern: str) -> Optional[List[str]]:
        """Query Wayback CDX API with rate limiting"""
        current_time = time.time()
        time_since_last = current_time - self.last_request_time
        
        # Enforce minimum delay
        if time_since_last < self.min_delay:
            sleep_time = self.min_delay - time_since_last
            time.sleep(sleep_time)
        
        encoded_pattern = quote(pattern, safe='')
        cdx_url = f"https://web.archive.org/cdx/search/cdx?url={encoded_pattern}&fl=original&collapse=urlkey&output=json"
        
        self.last_request_time = time.time()
        
        # Try with increasing delays
        for attempt in range(3):
            if attempt > 0:
                wait_time = 5 * (2 ** attempt)  # 10, 20, 40 seconds
                if args.verbose:
                    writerr(colored(f"    Wayback attempt {attempt + 1}/3, waiting {wait_time}s...", "yellow"))
                time.sleep(wait_time)
            
            content, status = smart_get_content(cdx_url, 30)
            
            if content and status == 200:
                try:
                    data = json.loads(content)
                    urls = []
                    if isinstance(data, list) and len(data) > 1:
                        for row in data[1:]:
                            if row and row[0]:
                                urls.append(str(row[0]).strip())
                    return urls
                except:
                    # Parse as text
                    return [line.strip() for line in content.strip().splitlines() if line.strip()]
            
            elif status == 429:
                continue  # Try again with backoff
            else:
                break
        
        return None

# ========= WebArchive discovery (ORIGINAL WORKING VERSION) =========
def discover_webarchive_endpoints(domain: str) -> Set[str]:
    """Original working Wayback discovery"""
    endpoints = set()
    domain_filter = DomainFilter(domain)
    
    patterns = [
        f"{domain}/*",
        f"*.{domain}/*"
    ]
    
    for pattern in patterns:
        # FIXED: Use proper format
        cdx_url = f"https://web.archive.org/cdx/search/cdx?url={pattern}&fl=original&collapse=urlkey&output=text"
        
        if args.verbose:
            writerr(colored(f"    Querying Wayback: {cdx_url}", "cyan"))  # REMOVED level=3
        
        try:
            session = create_session()
            session.headers.update({"User-Agent": get_random_user_agent()})
            resp = session.get(cdx_url, timeout=DEFAULT_TIMEOUT, verify=False)
            
            if resp and resp.status_code == 200:
                for line in resp.text.strip().splitlines():
                    u = normalize_js_url(line.strip())
                    if u and domain_filter.is_same_domain(u):
                        endpoints.add(u)
                
                if args.verbose:
                    writerr(colored(f"      Wayback endpoints: {len(endpoints)}", "cyan"))  # REMOVED level=2
                
                time.sleep(2.0)  # respectful delay
            elif resp and resp.status_code == 429:
                delay = 30
                writerr(colored(f"[Wayback] Rate limited (429). Waiting {delay}s...", "yellow"))
                time.sleep(delay)
            else:
                status = resp.status_code if resp else "No response"
                if args.verbose:
                    writerr(colored(f"[Wayback] Pattern {pattern} returned status {status}", "yellow"))
        
        except Exception as e:
            if args.verbose:
                writerr(colored(f"[Wayback] Error: {str(e)}", "red"))
    
    if args.verbose:
        writerr(colored(f"[Wayback] Found {len(endpoints)} total endpoints for {domain}", "cyan"))
    
    return endpoints


# ========= Enhanced CommonCrawl =========
def get_commoncrawl_indexes(limit_collections: int, from_date: Optional[str], to_date: Optional[str]) -> List[str]:
    urls: List[str] = []
    session = get_session()
    try:
        resp = session.get(CCRAWL_INDEX_URL, headers={"User-Agent": get_random_user_agent()}, timeout=15)
        if resp and resp.status_code == 200:
            collections = json.loads(resp.text)
            for values in collections:
                api = values.get("cdx-api")
                if not api:
                    continue
                if from_date or to_date:
                    try:
                        indexYear = int(api.split("CC-MAIN-")[1][:4])
                        fy = int(from_date[:4]) if from_date else 0
                        ty = int(to_date[:4]) if to_date else 9999
                        if fy in (2009, 2010):
                            fy -= 1
                        if indexYear < fy or indexYear > ty:
                            continue
                    except Exception:
                        pass
                urls.append(api)
                if limit_collections and len(urls) >= limit_collections:
                    break
    except Exception as e:
        if args.verbose:
            writerr(colored(f"    Error getting CommonCrawl indexes: {str(e)}", "red"))
    
    return urls

def discover_commoncrawl_urls(domain: str, indexes: List[str]) -> Set[str]:
    found: Set[str] = set()
    domain_filter = DomainFilter(domain)
    
    for cdx in indexes:
        url = f"{cdx}?output=json&fl=timestamp,url,mime,status,digest&url=*.{quote(domain)}/*"
        
        resp_content, status_code = smart_get_content(url, DEFAULT_TIMEOUT)
        if not resp_content or status_code != 200:
            continue
        
        lines = resp_content.strip().splitlines()
        for line in lines:
            if not line.strip():
                continue
            try:
                data = json.loads(line)
                u = data.get("url", "")
                if u:
                    u = normalize_js_url(u)
                    if u and domain_filter.is_same_domain(u):
                        found.add(u)
            except json.JSONDecodeError:
                # Try to extract URL from plain text
                if "http" in line:
                    parts = line.split()
                    for part in parts:
                        if "http" in part:
                            u = normalize_js_url(part.strip('",'))
                            if u and domain_filter.is_same_domain(u):
                                found.add(u)
            except Exception:
                continue
    
    return found

# ========= Enhanced VirusTotal =========
def discover_virustotal_urls(domain: str) -> Set[str]:
    found = set()
    domain_filter = DomainFilter(domain)
    
    api_key = VIRUSTOTAL_API_KEY
    if not api_key:
        if args.verbose:
            writerr(colored(f"[VirusTotal] No API key configured", "yellow"))
        return found

    url = VIRUSTOTAL_URL.replace("{APIKEY}", api_key).replace("{DOMAIN}", quote(domain))

    resp_content, status_code = smart_get_content(url, DEFAULT_TIMEOUT)
    if not resp_content or status_code != 200:
        return found
    
    try:
        j = json.loads(resp_content)

        # Detected URLs
        for entry in j.get("detected_urls", []):
            u = entry.get("url", "")
            if u:
                u = normalize_js_url(u)
                if domain_filter.is_same_domain(u):
                    found.add(u)

        # Undetected URLs
        for entry in j.get("undetected_urls", []):
            if isinstance(entry, list) and entry:
                u = entry[0]
                if u:
                    u = normalize_js_url(u)
                    if domain_filter.is_same_domain(u):
                        found.add(u)

        # Subdomains
        for sd in j.get("subdomains", []):
            if sd:
                u = normalize_js_url("http://" + sd)
                if domain_filter.is_same_domain(u):
                    found.add(u)
                    
        # Resolutions
        for resolution in j.get("resolutions", []):
            hostname = resolution.get("hostname", "")
            if hostname:
                u = normalize_js_url("http://" + hostname)
                if domain_filter.is_same_domain(u):
                    found.add(u)
                    
    except Exception as e:
        if args.verbose:
            writerr(colored(f"    Error parsing VirusTotal response: {str(e)}", "red"))
    
    return found

# ========= Enhanced URLScan =========
def discover_urlscan_urls(domain: str, from_date: Optional[str], to_date: Optional[str]) -> Set[str]:
    found = set()
    domain_filter = DomainFilter(domain)
    daterange = ""
    
    if from_date or to_date:
        def fmt(s: str) -> str:
            s = s[:8]
            return datetime.strptime(s, "%Y%m%d").strftime("%Y-%m-%d")
        fr = fmt(from_date) if from_date else "2016-01-01"
        to = fmt(to_date) if to_date else "now"
        daterange = f"%20date:[{fr}%20TO%20{to}]"
    
    url = URLSCAN_URL.replace("{DOMAIN}", quote(domain)).replace("{DATERANGE}", daterange)
    headers = {"User-Agent": get_random_user_agent()}
    
    api_key = URLSCAN_API_KEY
    if api_key:
        headers["API-Key"] = api_key
    
    try:
        session = get_session()
        resp = session.get(url, headers=headers, timeout=DEFAULT_TIMEOUT)
        if not resp or resp.status_code != 200:
            return found
        
        j = json.loads(resp.text)
        
        # Process results
        for item in j.get("results", []):
            # Page URL
            page_url = item.get("page", {}).get("url", "")
            if page_url:
                page_url = page_url if page_url.startswith("http") else "http://" + page_url
                page_url = normalize_js_url(page_url)
                if domain_filter.is_same_domain(page_url):
                    found.add(page_url)
            
            # Task URL
            task_url = item.get("task", {}).get("url", "")
            if task_url:
                task_url = task_url if task_url.startswith("http") else "http://" + task_url
                task_url = normalize_js_url(task_url)
                if domain_filter.is_same_domain(task_url):
                    found.add(task_url)
            
            # PTR
            ptr = item.get("page", {}).get("ptr", "")
            if ptr:
                ptr = ptr if ptr.startswith("http") else "http://" + ptr
                ptr = normalize_js_url(ptr)
                if domain_filter.is_same_domain(ptr):
                    found.add(ptr)
                    
            # Dom URL
            dom_url = item.get("task", {}).get("dom_url", "")
            if dom_url:
                dom_url = dom_url if dom_url.startswith("http") else "http://" + dom_url
                dom_url = normalize_js_url(dom_url)
                if domain_filter.is_same_domain(dom_url):
                    found.add(dom_url)
                    
    except Exception as e:
        if args.verbose:
            writerr(colored(f"    Error with URLScan: {str(e)}", "red"))
    
    return found

# ========= Enhanced AlienVault =========
def discover_alienvault_urls(domain: str, is_sub: bool) -> Set[str]:
    found = set()
    domain_filter = DomainFilter(domain)
    ind_type = "hostname" if is_sub else "domain"
    base = ALIENVAULT_URL.replace("{TYPE}", ind_type).replace("{DOMAIN}", quote(domain))
    url = base + "&page=1"
    
    resp_content, status_code = smart_get_content(url, DEFAULT_TIMEOUT)
    if not resp_content or status_code != 200:
        return found
    
    try:
        j = json.loads(resp_content)
        for entry in j.get("url_list", []):
            u = entry.get("url", "")
            if u:
                u = normalize_js_url(u)
                if domain_filter.is_same_domain(u):
                    found.add(u)
    except Exception as e:
        if args.verbose:
            writerr(colored(f"    Error with AlienVault: {str(e)}", "red"))
    
    return found

# ========= Enhanced IntelligenceX =========
def intelx_credits() -> str:
    try:
        session = get_session()
        resp = session.get(INTELX_ACCOUNT_URL, headers={
            "User-Agent": get_random_user_agent(), 
            "X-Key": INTELX_API_KEY
        }, timeout=DEFAULT_TIMEOUT)
        j = json.loads(resp.text.strip())
        credits = str(j.get("paths", {}).get("/phonebook/search", {}).get("Credit", "Unknown"))
        credits_max = str(j.get("paths", {}).get("/phonebook/search", {}).get("CreditMax", "Unknown"))
        return f"{credits}/{credits_max}"
    except Exception:
        return "Unknown"

def discover_intelx_urls(domain: str) -> Set[str]:
    found = set()
    domain_filter = DomainFilter(domain)
    
    api_key = INTELX_API_KEY
    if not api_key:
        if args.verbose:
            writerr(colored(f"[IntelX] No API key configured", "yellow"))
        return found
    
    try:
        payload = json.dumps({"term": quote(domain), "target": 3})
        session = get_session()
        resp = session.post(INTELX_SEARCH_URL, data=payload, headers={
            "User-Agent": get_random_user_agent(), 
            "X-Key": api_key,
            "Content-Type": "application/json"
        }, timeout=DEFAULT_TIMEOUT)
        
        if not resp or resp.status_code != 200:
            return found
        
        j = json.loads(resp.text.strip())
        search_id = j.get("id")
        if not search_id:
            return found
        
        more = True
        while more and stopProgram is None:
            r = session.get(INTELX_RESULTS_URL + str(search_id), headers={
                "User-Agent": get_random_user_agent(), 
                "X-Key": api_key
            }, timeout=DEFAULT_TIMEOUT)
            
            if not r or r.status_code != 200:
                break
            
            jr = json.loads(r.text.strip())
            selectors = jr.get("selectors", [])
            for sel in selectors:
                for key in ("selectorvalue", "selectorvalueh"):
                    u = sel.get(key)
                    if u:
                        if not re.match(r"^[a-z]+://", u):
                            u = "http://" + u
                        u = normalize_js_url(u)
                        if domain_filter.is_same_domain(u):
                            found.add(u)
            more = jr.get("status") != 1 and len(selectors) > 0
    except Exception as e:
        if args.verbose:
            writerr(colored(f"    Error with IntelX: {str(e)}", "red"))
    
    return found

# ========= Enhanced Live crawl =========
def crawl_domain_for_endpoints(domain: str) -> Set[str]:
    endpoints = set()
    domain_filter = DomainFilter(domain)
    
    starting_urls = [
        f"https://{domain}",
        f"http://{domain}",
        f"https://{domain}/",
        f"http://{domain}/",
        f"https://www.{domain}",
        f"http://www.{domain}",
    ]
    
    for base_url in starting_urls:
        if stopProgram is not None:
            break
            
        resp_content, status_code = smart_get_content(base_url, DEFAULT_TIMEOUT)
        if not resp_content or status_code != 200:
            continue
        
        try:
            # Extract from HTML
            extracted = extract_resources_from_html(resp_content, base_url, domain_filter, domain)
            endpoints.update(extracted)
            
            # Try robots.txt
            robots_url = f"https://{domain}/robots.txt"
            r_content, r_status = smart_get_content(robots_url, DEFAULT_TIMEOUT)
            if r_content and r_status == 200:
                for line in r_content.splitlines():
                    line = line.strip()
                    if line and not line.startswith("#"):
                        if "Disallow:" in line or "Allow:" in line:
                            parts = line.split(":", 1)
                            if len(parts) > 1:
                                path = parts[1].strip()
                                if path:
                                    full_url = f"https://{domain}{path}" if path.startswith("/") else f"https://{domain}/{path}"
                                    if domain_filter.is_same_domain(full_url):
                                        endpoints.add(normalize_js_url(full_url))
            
            # Try sitemap.xml
            sitemap_url = f"https://{domain}/sitemap.xml"
            s_content, s_status = smart_get_content(sitemap_url, DEFAULT_TIMEOUT)
            if s_content and s_status == 200:
                # Simple extraction of URLs from sitemap
                urls = re.findall(r'<loc>(.*?)</loc>', s_content, re.IGNORECASE)
                for url in urls:
                    if domain_filter.is_same_domain(url):
                        endpoints.add(normalize_js_url(url))
            
            break  # Successfully crawled one starting URL
        except Exception as e:
            if args.verbose:
                writerr(colored(f"    Error crawling {base_url}: {str(e)}", "red"))
            continue
    
    return endpoints

# ========= Enhanced discovery function =========
def discover_endpoints_from_all_sources(domain: str) -> Set[str]:
    all_endpoints = set()
    
    writerr(colored(f"  Discovering URLs for {domain}...", "cyan"), level=2)

    # WebArchive
    if args.verbose >= 3:
        writerr(colored(f"    Querying Wayback...", "cyan"), level=3)
    wa = discover_webarchive_endpoints(domain)
    sourceCounts["Wayback"] += len(wa)
    if args.verbose >= 2:
        writerr(colored(f"      Wayback endpoints: {len(wa)}", "cyan"), level=2)

    # ... similarly for other sources
        writerr(colored(f"  ✓ Total unique endpoints: {len(all_endpoints)}", "green"), level=2)

    # Show breakdown
    if args.verbose >= 3 and all_endpoints:
        writerr(colored(f"    Breakdown:", "cyan"), level=3)
    if wa: writerr(colored(f"      Wayback: {len(wa)}", "cyan"), level=3)##########
    # ... etc
    
    # WebArchive
    if args.verbose:
        writerr(colored(f"    Querying Wayback...", "cyan"), level=3)
    wa = discover_webarchive_endpoints(domain)
    sourceCounts["Wayback"] += len(wa)
    if args.verbose:
        writerr(colored(f"      Wayback endpoints: {len(wa)}", "cyan"), level=2)
    
    # CommonCrawl
    if args.verbose:
        writerr(colored(f"    Querying CommonCrawl...", "cyan"), level=3)
    cc_indexes = get_commoncrawl_indexes(limit_collections=2, from_date=None, to_date=None)
    cc = discover_commoncrawl_urls(domain, cc_indexes)
    sourceCounts["CommonCrawl"] += len(cc)
    if args.verbose:
        writerr(colored(f"      CommonCrawl URLs: {len(cc)}", "cyan"), level=3)
    
    # URLScan
    if args.verbose:
        writerr(colored(f"    Querying URLScan...", "cyan"), level=3)
    us = discover_urlscan_urls(domain, from_date=None, to_date=None)
    sourceCounts["URLScan"] += len(us)
    if args.verbose:
        writerr(colored(f"      URLScan URLs: {len(us)}", "cyan"), level=3)
    
    # VirusTotal
    if args.verbose:
        writerr(colored(f"    Querying VirusTotal...", "cyan"), level=3)
    vt = discover_virustotal_urls(domain)
    sourceCounts["VirusTotal"] += len(vt)
    if args.verbose:
        writerr(colored(f"      VirusTotal URLs: {len(vt)}", "cyan"), level=3)
    
    # AlienVault
    if args.verbose:
        writerr(colored(f"    Querying AlienVault...", "cyan"), level=3)
    tld = tldextract.extract(domain)
    sub = tld.subdomain
    rootDomain = tld.domain + "." + tld.suffix
    is_sub = bool(sub)
    
    av = discover_alienvault_urls(rootDomain if not is_sub else domain, is_sub)
    sourceCounts["AlienVault"] += len(av)
    if args.verbose:
        writerr(colored(f"      AlienVault URLs: {len(av)}", "cyan"), level=3)
    
    # IntelligenceX
    if args.verbose:
        writerr(colored(f"    Querying IntelX...", "cyan"), level=3)
    ix = discover_intelx_urls(rootDomain)
    sourceCounts["IntelX"] += len(ix)
    if args.verbose:
        writerr(colored(f"      IntelX URLs: {len(ix)}", "cyan"), level=3)
    
    # Live crawl
    if args.verbose:
        writerr(colored(f"    Live crawling...", "cyan"), level=3)
    live_eps = crawl_domain_for_endpoints(domain)
    sourceCounts["LiveCrawl"] += len(live_eps)
    if args.verbose:
        writerr(colored(f"      Live crawl endpoints: {len(live_eps)}", "cyan"), level=3)
    
    # Combine all sources
    all_endpoints.update(wa)
    all_endpoints.update(cc)
    all_endpoints.update(us)
    all_endpoints.update(vt)
    all_endpoints.update(av)
    all_endpoints.update(ix)
    all_endpoints.update(live_eps)
    
    writerr(colored(f"  ✓ Total unique endpoints: {len(all_endpoints)}", "green"), level=3)
    
    # Show breakdown
    if args.verbose and all_endpoints:
        writerr(colored(f"    Breakdown:", "cyan"), level=3) 
        if wa: writerr(colored(f"      Wayback: {len(wa)}", "cyan"), level=3)
        if cc: writerr(colored(f"      CommonCrawl: {len(cc)}", "cyan"), level=3)
        if us: writerr(colored(f"      URLScan: {len(us)}", "cyan"), level=3)
        if vt: writerr(colored(f"      VirusTotal: {len(vt)}", "cyan"), level=3)
        if av: writerr(colored(f"      AlienVault: {len(av)}", "cyan"), level=3)
        if ix: writerr(colored(f"      IntelX: {len(ix)}", "cyan"), level=3)
        if live_eps: writerr(colored(f"      Live crawl: {len(live_eps)}", "cyan"), level=3)
    
    return all_endpoints

# ========= Enhanced Regex loader and secret scanner =========
class RegexMaster:
    def __init__(self, patterns_file: Optional[str] = None):
        self.patterns: Dict[str, str] = {}
        self.compiled_patterns: Dict[str, re.Pattern] = {}
        if patterns_file:
            loaded = self._load_patterns(patterns_file)
            if loaded:
                self.patterns = loaded
                for name, pattern in self.patterns.items():
                    try:
                        self.compiled_patterns[name] = re.compile(pattern, re.IGNORECASE | re.MULTILINE)
                    except re.error as e:
                        if args and args.verbose:
                            writerr(colored(f"    Warning: Failed to compile pattern {name}: {e}", "yellow"))
                        # Try to fix common issues
                        try:
                            # Remove problematic (?-i) flags
                            fixed_pattern = pattern.replace('(?-i)', '')
                            self.compiled_patterns[name] = re.compile(fixed_pattern, re.IGNORECASE | re.MULTILINE)
                        except:
                            pass  # Skip this pattern
                    except Exception as e:
                        if args and args.verbose:
                            writerr(colored(f"    Warning: Failed to compile pattern {name}: {e}", "yellow"))
        if not self.patterns:
            # Comprehensive regex patterns
            self.patterns = {
                # Google
                'google_api': r'AIza[0-9A-Za-z\-_]{35}',
                'google_oauth': r'ya29\.[0-9A-Za-z\-_]+'
                
            }
            
            # Compile all patterns
            for name, pattern in self.patterns.items():
                try:
                    self.compiled_patterns[name] = re.compile(pattern, re.IGNORECASE | re.MULTILINE)
                except Exception as e:
                    if args and args.verbose:
                        writerr(colored(f"    Warning: Failed to compile pattern {name}: {e}", "yellow"))

    def _load_patterns(self, path: str) -> Optional[Dict[str, str]]:
        try:
            if path.endswith(".json"):
                with open(path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                return data if isinstance(data, dict) else None
            elif path.endswith(".yml") or path.endswith(".yaml"):
                with open(path, "r", encoding="utf-8") as f:
                    data = yaml.safe_load(f)
                return data if isinstance(data, dict) else None
            else:
                spec = importlib.util.spec_from_file_location("regex_mod", path)
                if not spec or not spec.loader:
                    return None
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)
                return getattr(mod, "PATTERNS", None)
        except Exception as e:
            if args and args.verbose:
                writerr(colored(f"    Error loading patterns from {path}: {e}", "red"))
            return None

class SecretScanner:
    def __init__(self, regex: RegexMaster):
        self.regex = regex
        self.finding_hashes: Set[str] = set()
        # MODIFICATION-1: Track findings by URL
        self.finding_hashes_by_url: Dict[str, Set[str]] = defaultdict(set)
    
        self.false_positives = [
            "example", "test", "demo", "sample", "placeholder"
        ]
    

    def _validate_exact_length(self, pattern_name: str, matched_text: str) -> bool:
        """
        Validate that matched text has the exact length required for certain patterns.
        This prevents partial matches from long strings.
        """
        # First, clean the matched text (remove spaces, dashes for credit cards)
        cleaned_text = matched_text
        if any(keyword in pattern_name.lower() for keyword in ['card', 'credit', 'visa', 'master', 'amex', 'discover', 'jcb']):
            # Remove spaces and dashes for credit card validation
            cleaned_text = re.sub(r'[-\s]', '', matched_text)
    
        # Patterns that should have exact lengths
        exact_length_patterns = {
            # Credit Cards (after cleaning)
            'visa_credit_card': 16,
            'master_cards': 16,
            'american_express_credit-card': 15,
            'discover_card': 16,
            'jcb_card': (16, 15),  # 16 for 35... cards, 15 for 2131/1800 cards
            'diners_club_card': 14,
            'insta_payment_card': 16,
            'laser_card': (16, 17, 18, 19),
            'maestro_card': (12, 13, 14, 15, 16, 17, 18, 19),
            'switch_card': (16, 18, 19),
        
            # Crypto addresses
            'bitcoin_address': (26, 27, 28, 29, 30, 31, 32, 33, 34, 35),
            'litecoin_address': (26, 27, 28, 29, 30, 31, 32, 33, 34),
            'ripple_address': (25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35),
            'monero_address': 95,
            'ethereum_address': 42,
        
            # AWS/Azure keys
            'amazon_aws_access_key_id': 20,
            'amazon_aws_secret_access_key': 40,
            'aws_access_key_id': (20, 16, 12),  # AKIA... is 20, others vary
            'aws_secret_access_key': 40,
            'azure_storage_key': 89,  # 88 chars + '=' = 89
        
            # API keys with fixed lengths
            'fastly_api_key': 16,
            'travis_ci_api_token': 22,
            'papertrail_api_token': 24,
            'zendesk_access_token': 40,
            'pagerduty_api_token': 20,
        
            # Google Captcha
            'google_captcha': (38, 40),
        }
    
        # Generic credit card patterns
        generic_card_patterns = ['credit_cards', 'credit_card', 'credit card - 2', 'credit card - 3']
        if pattern_name in generic_card_patterns:
            # For generic patterns, check if it's a valid credit card length
            cleaned_length = len(cleaned_text)
            return cleaned_length in (13, 14, 15, 16, 19)
    
        if pattern_name not in exact_length_patterns:
            return True  # No length restriction for this pattern
    
        expected_length = exact_length_patterns[pattern_name]
    
        # Use cleaned text for card patterns, original for others
        text_to_check = cleaned_text if any(keyword in pattern_name.lower() for keyword in ['card', 'credit']) else matched_text
    
        # Handle multiple possible lengths
        if isinstance(expected_length, tuple):
            return len(text_to_check) in expected_length
        else:
            return len(text_to_check) == expected_length
    
    def _valid(self, pattern_name: str, matched_text: str) -> bool:
        matched_lower = matched_text.lower()
    
        # Check for false positives
        for fp in self.false_positives:
            if fp in matched_lower:
                return False
    
        # Special validation for specific patterns
        if pattern_name == "jwt_token" and matched_text.count(".") < 2:
            return False
    
        # Special validation for specific patterns
        if pattern_name == "jwt_token" and matched_text.count(".") < 2:
            return False
    
        if pattern_name == "email_address":
            # Skip common test emails
            test_domains = ["example.com", "test.com", "domain.com", "company.com", 
                           "example.org", "test.org", "example.net", "test.net",
                           "domain.tld", "test.tld", "example.tld"]
            if any(domain in matched_lower for domain in test_domains):
                return False
    
        if pattern_name == "ip_address":
            # Skip private IPs and localhost
            if matched_text.startswith("10.") or matched_text.startswith("192.168.") or \
               matched_text.startswith("172.") or matched_text == "127.0.0.1":
                return False
    
        # Check for minimum length for certain patterns
        min_length_patterns = ["api_key", "secret_key", "access_key", "access_token", 
                              "auth_token", "bearer_token", "oauth_token", "digitalocean_token",
                              "digitalocean_access_token", "digitalocean_oauth_token"]
        if pattern_name in min_length_patterns:
            if len(matched_text) < 10:
                return False
    
        # DigitalOcean specific validation - Prevent number sequences from matching
        if pattern_name == "digitalocean_token" or pattern_name == "digitalocean_oauth_token" or pattern_name == "digitalocean_access_token":
            # DigitalOcean tokens should be hex strings (64 chars)
            if not re.match(r'^[a-f0-9]{64}$', matched_text, re.IGNORECASE):
                return False
            # Check if it's just repeating digits/characters
            if re.match(r'^(\d)\1+$', matched_text) or re.match(r'^([a-f])\1+$', matched_text, re.IGNORECASE):
                return False
            # Check for sequential patterns like 012121212...
            if re.match(r'^0[12]+$', matched_text) or re.match(r'^[01]+$', matched_text):
                return False
    
        # UUID validation - Check if it's actually a UUID format
        uuid_pattern = r'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'
    
        # Filter known UUID patterns that are definitely not tokens
        if re.match(uuid_pattern, matched_text):
            # These are well-known UUIDs that appear in documents/systems
            known_uuids = [
                "C2F41010-65B3-11D1-A29F-00AA00C14882",  # Excel UUID
                "00000000-0000-0000-0000-000000000000",  # Null UUID
                "FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF",  # Max UUID
                "12345678-1234-1234-1234-123456789ABC",  # Test pattern
            ]
        
            if matched_text.upper() in known_uuids:
                return False
        
            # Check for the Excel UUID pattern specifically
            if matched_text.upper().startswith("C2F41010-65B3-11D1"):
                return False
    
        # GitHub token validation
        if pattern_name in ["github_token", "github_personal_access_token", "github_oauth_token"]:
            if not matched_text.startswith(("ghp_", "gho_", "ghu_", "ghs_", "ghr_")):
                return False
    
        # AWS key validation
        if pattern_name in ["aws_access_key", "amazon_aws_access_key_id", "aws_access_key_id"]:
            if not matched_text.startswith(("AKIA", "ASIA", "AGPA", "AIDA", "AROA", "AIPA", "ANPA", "ANVA")):
                return False
    
        # Generic patterns - ensure they're not just numbers or simple patterns
        generic_patterns = ["api_key", "secret_key", "access_key", "access_token", 
                           "auth_token", "bearer_token", "oauth_token"]
        if pattern_name in generic_patterns:
            # If it's just repeating characters or simple patterns
            if len(set(matched_text)) < 3:  # Less than 3 unique characters
                return False
            if re.match(r'^\d+$', matched_text):  # All digits
                return False
            if re.match(r'^[a-zA-Z]+$', matched_text):  # All letters
                return False
    
        return True


    def _hash(self, finding: Dict[str, Any]) -> str:
        key = f"{finding['type']}|{finding['matched']}|{finding['source_url']}"
        return hashlib.sha256(key.encode("utf-8")).hexdigest()


    def scan_content_efficient(self, content: str, source_url: str) -> List[Dict[str, Any]]:
        warnings.filterwarnings("ignore", category=FutureWarning)
        findings: List[Dict[str, Any]] = []

        if not content or not isinstance(content, str):
            return findings

        # Limit content size for performance
        if len(content) > 8 * 1024 * 1024:  # 8MB limit
            content = content[:8 * 1024 * 1024]

        # Track matches per pattern per URL to avoid excessive duplicates
        matches_per_pattern: Dict[str, int] = defaultdict(int)

        # MODIFICATION-1: Track which texts we've already matched in this content for THIS URL
        # Create a URL-specific key for tracking matched texts
        url_hash_key = hashlib.md5(source_url.encode()).hexdigest()[:8]
        url_tracking_key = f"url_{url_hash_key}"

        # Initialize tracking for this URL if not exists
        if url_tracking_key not in self.finding_hashes_by_url:
            self.finding_hashes_by_url[url_tracking_key] = set()

        seen_matches_in_this_url = self.finding_hashes_by_url[url_tracking_key]

        # Scan with each compiled pattern
        for name, pattern in self.regex.compiled_patterns.items():
            try:
                match_count = 0
                for match in pattern.finditer(content):
                    if match_count >= 10:  # MODIFICATION-1: Limit to 10 matches per pattern per URL
                        break
        
                    matched = match.group(0)
        
                    # Skip if we've already matched this exact text in this URL
                    # Create a hash of the matched text for this URL
                    match_hash = hashlib.md5(f"{source_url}|{matched}".encode()).hexdigest()
                    if match_hash in seen_matches_in_this_url:
                        continue
        
                    if not self._valid(name, matched):
                        continue
        
                    # Calculate context (100 chars before and after)
                    start = max(0, match.start() - 100)
                    end = min(len(content), match.end() + 100)
                    context = content[start:end]
        
                    # Clean up context
                    context = context.replace("\n", " ").replace("\r", " ").replace("\t", " ")
                    context = re.sub(r'\s+', ' ', context).strip()
        
                    finding = {
                        "type": name,
                        "matched": matched,
                        "context": context,
                        "source_url": source_url,
                        "timestamp": datetime.now().isoformat(),
                    }
                
                    # =============== ADD THIS SECTION HERE ===============
                    # MODIFICATION: Only print to terminal if it's a new unique finding
                    finding_hash = hashlib.md5(f"{source_url}|{matched}|{name}".encode()).hexdigest()
                    with _message_lock:
                        if finding_hash not in _printed_messages:
                            _printed_messages.add(finding_hash)
                        
                            # Print formatted finding
                            if args.verbose >= 3:
                                print_finding(finding)  # Use the new print_finding function
                    # =====================================================
        
                    # Add to tracking sets
                    seen_matches_in_this_url.add(match_hash)
        
                    # Also add to global tracking
                    global_hash = self._hash(finding)
                    if global_hash not in self.finding_hashes:
                        self.finding_hashes.add(global_hash)
                
                        # ==== ADD THIS ONE LINE FOR IMMEDIATE SAVING ====
                        save_finding_immediately(finding, source_url)
                        # ================================================
                
                        findings.append(finding)
                        match_count += 1
            
            except Exception as e:
                if args.verbose:
                    writerr(colored(f"    Error scanning with pattern {name}: {e}", "red"))
                continue

        return findings


# ========= Enhanced Half-URI extraction with strict domain validation (MODIFICATION-1) =========
def extract_half_uris_from_content(content: str, base_domain: str, domain_filter: DomainFilter) -> Set[str]:
    uris = set()
    if not content or not isinstance(content, str):
        return uris
    
    try:
        # Parse base domain to get scheme
        if base_domain.startswith('http://') or base_domain.startswith('https://'):
            parsed = urlparse(base_domain)
            scheme = parsed.scheme
            clean_domain = parsed.netloc
        else:
            scheme = 'https://'
            clean_domain = base_domain
        
        # Enhanced patterns for half URIs
        patterns = [
            # JS and related files (with optional query strings)
            r'["\'](/[^"\'\s?#]*?\.js(?:\.map)?(?:\?[^"\'\s]*)?)["\']',
            r'["\'](/[^"\'\s?#]*?\.mjs(?:\?[^"\'\s]*)?)["\']',
            r'["\'](/[^"\'\s?#]*?\.cjs(?:\?[^"\'\s]*)?)["\']',
            r'["\'](/[^"\'\s?#]*?\.ts(?:\?[^"\'\s]*)?)["\']',
            r'["\'](/[^"\'\s?#]*?\.jsx(?:\?[^"\'\s]*)?)["\']',
            r'["\'](/[^"\'\s?#]*?\.tsx(?:\?[^"\'\s]*)?)["\']',
            r'["\'](/[^"\'\s?#]*?\.vue(?:\?[^"\'\s]*)?)["\']',
            r'["\'](/[^"\'\s?#]*?\.svelte(?:\?[^"\'\s]*)?)["\']',
            r'["\'](/[^"\'\s?#]*?\.config(?:\?[^"\'\s]*)?)["\']',
            
            # Template literals (backticks)
            r'`(/[^`\s?#]*?\.js(?:\.map)?(?:\?[^`\s]*)?)`',
            r'`(/[^`\s?#]*?\.mjs(?:\?[^`\s]*)?)`',
            
            # Without quotes (rare but possible)
            r'\s+(/[^\s?#]*?\.js(?:\.map)?(?:\?[^\s]*)?)\s+',
        ]
        
        # Add Level-2 patterns if enabled
        if args.level2:
            level2_patterns = [
                r'["\'](/[^"\'\s?#]*?\.env(?:\?[^"\'\s]*)?)["\']',
                r'["\'](/[^"\'\s?#]*?\.cfg(?:\?[^"\'\s]*)?)["\']',
                r'["\'](/[^"\'\s?#]*?\.conf(?:\?[^"\'\s]*)?)["\']',
                r'["\'](/[^"\'\s?#]*?\.ini(?:\?[^"\'\s]*)?)["\']',
                r'["\'](/[^"\'\s?#]*?\.yml(?:\?[^"\'\s]*)?)["\']',
                r'["\'](/[^"\'\s?#]*?\.yaml(?:\?[^"\'\s]*)?)["\']',
                r'["\'](/[^"\'\s?#]*?\.json(?:\?[^"\'\s]*)?)["\']',
                r'["\'](/[^"\'\s?#]*?\.xml(?:\?[^"\'\s]*)?)["\']',
                r'["\'](/[^"\'\s?#]*?\.sql(?:\?[^"\'\s]*)?)["\']',
            ]
            patterns.extend(level2_patterns)
        
        for pattern in patterns:
            try:
                for match in re.finditer(pattern, content, re.IGNORECASE):
                    half_uri = match.group(1)
                    if half_uri:
                        # Remove any trailing characters that shouldn't be there
                        half_uri = half_uri.split('"')[0].split("'")[0].split('`')[0].split()[0] if ' ' in half_uri else half_uri
                        
                        # Construct full URL
                        if half_uri.startswith('//'):
                            full_url = f"{scheme}:{half_uri}"
                        elif half_uri.startswith('/'):
                            full_url = f"{scheme}://{clean_domain}{half_uri}"
                        else:
                            # Might be relative path
                            full_url = f"{scheme}://{clean_domain}/{half_uri}"
                        
                        # MODIFICATION-1: Strict domain validation
                        if domain_filter.is_same_domain(full_url):
                            normalized = normalize_js_url(full_url)
                            
                            # Check if it has target extension
                            if has_target_extension(normalized, args.level2):
                                uris.add(normalized)
                                
                                # Also add .map variant for JS files
                                if half_uri.endswith('.js') or '.js?' in half_uri:
                                    map_url = f"{scheme}://{clean_domain}{half_uri.split('?')[0]}.map"
                                    normalized_map = normalize_js_url(map_url)
                                    uris.add(normalized_map)
            except Exception:
                continue
        
    except Exception as e:
        if args.verbose:
            writerr(colored(f"    Error extracting half URIs: {e}", "red"))
    
    return uris

# ========= Enhanced content fetching with yearly snapshots (MODIFICATIONS 4 & 5) =========
def fetch_content_with_all_yearly_snapshots(url: str, scanner: SecretScanner, timeout: int = 30) -> List[Dict[str, Any]]:
    all_findings = []
    
    if stopProgram is not None:
        return all_findings
    
    try:
        normalized_url = normalize_js_url(url)
        
        # Get all available timestamps
        cdx_url = f"https://web.archive.org/cdx/search/cdx?url={normalized_url}&output=json&fl=timestamp&collapse=timestamp:4"
        cdx_content, cdx_status = smart_get_content(cdx_url, timeout)
        
        if cdx_content and cdx_status == 200:
            data = json.loads(cdx_content)
            if isinstance(data, list) and len(data) > 1:
                all_timestamps = []
                for row in data[1:]:
                    if row and isinstance(row, list) and row[0]:
                        timestamp = row[0]
                        if len(timestamp) >= 8:  # Valid timestamp
                            all_timestamps.append(timestamp)
                
                if not all_timestamps:
                    return all_findings
                
                # Organize timestamps by year
                timestamps_by_year = defaultdict(list)
                for ts in all_timestamps:
                    year = ts[:4]
                    timestamps_by_year[year].append(ts)
                
                # Sort years chronologically
                years = sorted(timestamps_by_year.keys())
                
                if args.verbose:
                    writerr(colored(f"    Found {len(years)} years of snapshots: {', '.join(years)}", "cyan"))
                
                # Track findings across years to avoid duplicates
                yearly_findings = []
                seen_finding_hashes = set()
                
                # MODIFICATION-4 & 5: Process one snapshot per year
                for year in years:
                    if stopProgram is not None:
                        break
                    
                    year_timestamps = timestamps_by_year[year]
                    year_timestamps.sort()  # Oldest first
                    
                    found_snapshot = False
                    
                    # MODIFICATION-5: Try months 1-12 in order
                    for month in range(1, 13):
                        if found_snapshot:
                            break
                        
                        month_str = f"{month:02d}"
                        
                        # First, look for timestamps on the 1st of the month
                        candidate_timestamps = []
                        for ts in year_timestamps:
                            if ts.startswith(f"{year}{month_str}01"):
                                candidate_timestamps.append(ts)
                        
                        # If no 1st day, look for any day in this month
                        if not candidate_timestamps:
                            for ts in year_timestamps:
                                if ts.startswith(f"{year}{month_str}"):
                                    candidate_timestamps.append(ts)
                        
                        # Sort candidates (earliest first)
                        candidate_timestamps.sort()
                        
                        # Try each candidate timestamp
                        for ts in candidate_timestamps:
                            if stopProgram is not None:
                                break
                            
                            wayback_url = f"https://web.archive.org/web/{ts}/{url}"
                            wb_content, wb_status = smart_get_content(wayback_url, timeout)
                            
                            if wb_content and wb_status == 200:
                                # Scan this snapshot
                                findings = scanner.scan_content_efficient(wb_content, wayback_url)
                                
                                # MODIFICATION-5: Add unique findings
                                for finding in findings:
                                    h = hashlib.sha256(
                                        f"{finding['type']}|{finding['matched']}|{finding['source_url']}".encode()
                                    ).hexdigest()
                                    if h not in seen_finding_hashes:
                                        seen_finding_hashes.add(h)
                                        yearly_findings.append(finding)
                                
                                found_snapshot = True
                                
                                if args.verbose:
                                    date_str = f"{ts[:4]}-{ts[4:6]}-{ts[6:8]}"
                                    writerr(colored(f"      ✓ Snapshot {date_str}: {len(findings)} findings", "green"))
                                
                                break  # Found a valid snapshot for this year
                    
                    # MODIFICATION-5: If no specific month found, try any timestamp from this year
                    if not found_snapshot:
                        for ts in year_timestamps:
                            if stopProgram is not None:
                                break
                            
                            wayback_url = f"https://web.archive.org/web/{ts}/{url}"
                            wb_content, wb_status = smart_get_content(wayback_url, timeout)
                            
                            if wb_content and wb_status == 200:
                                findings = scanner.scan_content_efficient(wb_content, wayback_url)
                                
                                for finding in findings:
                                    h = hashlib.sha256(
                                        f"{finding['type']}|{finding['matched']}|{finding['source_url']}".encode()
                                    ).hexdigest()
                                    if h not in seen_finding_hashes:
                                        seen_finding_hashes.add(h)
                                        yearly_findings.append(finding)
                                
                                if args.verbose:
                                    date_str = f"{ts[:4]}-{ts[4:6]}-{ts[6:8]}"
                                    writerr(colored(f"      ✓ Snapshot {date_str}: {len(findings)} findings", "green"))
                                
                                break  # Found any valid snapshot for this year
                
                all_findings.extend(yearly_findings)
                
    except Exception as e:
        if args.verbose:
            writerr(colored(f"    Error fetching yearly snapshots: {str(e)}", "yellow"))
    
    return all_findings

# ========= Enhanced HTML resource extraction =========
def extract_resources_from_html(html: str, base_url: str, domain_filter: Optional[DomainFilter] = None, 
                              input_domain: str = "") -> Set[str]:
    endpoints = set()
    if not html or not isinstance(html, str):
        return endpoints
    
    try:
        # Extract input domain if not provided
        if not input_domain:
            try:
                parsed_base = urlparse(base_url)
                input_domain = parsed_base.netloc
            except:
                pass
        
        # Create domain filter if not provided
        if not domain_filter and input_domain:
            domain_filter = DomainFilter(input_domain)
        
        # Comprehensive patterns for extracting resources from HTML
        patterns = [
            # Script tags
            r'<script[^>]*src=["\']([^"\']+)["\'][^>]*>',
            r'src=["\']([^"\']+\.js(?:\?[^"\']*)?)["\']',
            
            # Link tags (CSS, icons, etc.)
            r'<link[^>]*href=["\']([^"\']+)["\'][^>]*>',
            r'href=["\']([^"\']+\.css(?:\?[^"\']*)?)["\']',
            
            # Anchor tags
            r'<a[^>]*href=["\']([^"\']+)["\'][^>]*>',
            
            # Image tags
            r'<img[^>]*src=["\']([^"\']+)["\'][^>]*>',
            r'src=["\']([^"\']+\.(?:png|jpg|jpeg|gif|svg|ico)(?:\?[^"\']*)?)["\']',
            
            # Iframe tags
            r'<iframe[^>]*src=["\']([^"\']+)["\'][^>]*>',
            
            # Source tags (for audio/video)
            r'<source[^>]*src=["\']([^"\']+)["\'][^>]*>',
            
            # JavaScript imports
            r'import\s+.*from\s+["\']([^"\']+)["\']',
            r'require\(["\']([^"\']+)["\']\)',
            r'import\(["\']([^"\']+)["\']\)',
            
            # CSS imports
            r'@import\s+["\']([^"\']+)["\']',
            
            # Background images in style attributes
            r'style=["\'][^"\']*url\(["\']?([^"\'\)]+)["\']?\)',
            
            # Meta tags with URLs
            r'<meta[^>]*content=["\']([^"\']+)["\'][^>]*>',
        ]
        
        for pattern in patterns:
            for match in re.finditer(pattern, html, re.IGNORECASE):
                candidate = match.group(1)
                if not candidate or len(candidate) > 500:  # Sanity check
                    continue
                
                # Clean up candidate
                candidate = candidate.split('#')[0].split('?')[0]  # Remove fragments and queries for now
                
                # Skip common false positives
                if candidate.startswith(('javascript:', 'data:', 'mailto:', 'tel:', '#')):
                    continue
                
                # Check if it's a full URL
                if candidate.startswith(('http://', 'https://')):
                    # Validate domain belongs to input domain
                    try:
                        if domain_filter and not domain_filter.is_same_domain(candidate):
                            continue
                    except Exception:
                        continue
                
                # Resolve relative URLs
                if not candidate.startswith(("http://", "https://", "/", "./", "../", "//")):
                    candidate = "/" + candidate
                
                if candidate.startswith("//"):
                    full = "https:" + candidate
                elif candidate.startswith("/"):
                    try:
                        parsed_base = urlparse(base_url)
                        full = f"{parsed_base.scheme}://{parsed_base.netloc}{candidate}"
                    except:
                        continue
                elif candidate.startswith(("http://", "https://")):
                    full = candidate
                else:
                    full = urljoin(base_url, candidate)
                
                # Strict domain scope
                if domain_filter and not domain_filter.is_same_domain(full):
                    continue
                
                # Normalize and add
                normalized = normalize_js_url(full)
                endpoints.add(normalized)
                
    except Exception as e:
        if args.verbose:
            writerr(colored(f"    Error extracting HTML resources: {e}", "red"))
    
    return endpoints

def find_nested_js_in_content(content: str, base_url: str, domain_filter: DomainFilter, 
                             input_domain: str = "") -> Set[str]:
    endpoints = set()
    if not content or not isinstance(content, str):
        return endpoints
    
    # Comprehensive patterns for finding full URLs in content
    patterns = [
        # Full URLs with target extensions
        r'["\'](https?://[^"\']*?\.js(?:\.map)?(?:\?[^"\']*)?)["\']',
        r'["\'](https?://[^"\']*?\.mjs(?:\?[^"\']*)?)["\']',
        r'["\'](https?://[^"\']*?\.cjs(?:\?[^"\']*)?)["\']',
        r'["\'](https?://[^"\']*?\.ts(?:\?[^"\']*)?)["\']',
        r'["\'](https?://[^"\']*?\.jsx(?:\?[^"\']*)?)["\']',
        r'["\'](https?://[^"\']*?\.tsx(?:\?[^"\']*)?)["\']',
        r'["\'](https?://[^"\']*?\.vue(?:\?[^"\']*)?)["\']',
        r'["\'](https?://[^"\']*?\.svelte(?:\?[^"\']*)?)["\']',
        r'["\'](https?://[^"\']*?\.config(?:\?[^"\']*)?)["\']',
        
        # Template literals
        r'`(https?://[^`]*?\.js(?:\.map)?(?:\?[^`]*)?)`',
        
        # Without quotes (in comments or concatenated)
        r'(https?://[^\s<>"\']*?\.js(?:\.map)?(?:\?[^\s<>"\']*)?)',
    ]
    
    # Add Level-2 patterns if enabled
    if args.level2:
        level2_patterns = [
            r'["\'](https?://[^"\']*?\.env(?:\?[^"\']*)?)["\']',
            r'["\'](https?://[^"\']*?\.cfg(?:\?[^"\']*)?)["\']',
            r'["\'](https?://[^"\']*?\.conf(?:\?[^"\']*)?)["\']',
            r'["\'](https?://[^"\']*?\.ini(?:\?[^"\']*)?)["\']',
            r'["\'](https?://[^"\']*?\.yml(?:\?[^"\']*)?)["\']',
            r'["\'](https?://[^"\']*?\.yaml(?:\?[^"\']*)?)["\']',
            r'["\'](https?://[^"\']*?\.json(?:\?[^"\']*)?)["\']',
            r'["\'](https?://[^"\']*?\.xml(?:\?[^"\']*)?)["\']',
            r'["\'](https?://[^"\']*?\.sql(?:\?[^"\']*)?)["\']',
        ]
        patterns.extend(level2_patterns)
    
    for pat in patterns:
        try:
            for match in re.finditer(pat, content, re.IGNORECASE):
                js_url = match.group(1)
                if not js_url or len(js_url) > 500:
                    continue
                
                # Clean URL
                js_url = js_url.split('"')[0].split("'")[0].split('`')[0].split()[0] if ' ' in js_url else js_url
                
                # MODIFICATION-1: Apply strict domain filtering
                if not domain_filter.is_same_domain(js_url):
                    continue
                
                # Check if it has target extension
                if has_target_extension(js_url, args.level2):
                    normalized = normalize_js_url(js_url)
                    endpoints.add(normalized)
        except Exception:
            continue
    
    return endpoints

# ========= Enhanced scanning function =========
def optimized_scan_single_url(url: str, scanner: SecretScanner, rate_limiter: RateLimiter, 
                             domain_filter: DomainFilter, base_domain: str = "") -> Tuple[List[Dict[str, Any]], Set[str]]:
    # MODIFICATION-8: Global duplicate tracking
    if url in visited_raw_urls:
        return [], set()
    
    # Check if URL is excluded
    if is_domain_excluded(url):
        return [], set()
    
    visited_raw_urls.add(url)
    findings = []
    discovered_endpoints = set()
    
    # Check if URL has target extension
    if not has_target_extension(url, args.level2):
        return [], set()
    
    # Apply rate limiting
    rate_limiter.acquire()
    
    try:
        if stopProgram is not None:
            return [], set()
        
        # Try live fetch first       
        if args.verbose >= 3:
            with _message_lock:
                if url not in _scanned_url_messages:
                    _scanned_url_messages.add(url)
                    writerr(colored(f"    Scanning: {url}", "cyan"), level=3)
        
        content, status_code = smart_get_content(url, args.timeout)
        
        if content and status_code == 200:
            # Scan live content
            url_findings = scanner.scan_content_efficient(content, url)
            findings.extend(url_findings)
                        
            if args.verbose >= 3 and url_findings:
                writerr(colored(f"      ✓ Live: {len(url_findings)} findings", "green"), level=3)                
        else:
            # Try Wayback with yearly snapshots           
            if args.verbose >= 3:
                writerr(colored(f"      Trying Wayback snapshots...", "yellow"), level=3)
            
            
            wayback_findings = fetch_content_with_all_yearly_snapshots(url, scanner, args.timeout)
            findings.extend(wayback_findings)

            if args.verbose >= 3 and wayback_findings:
                writerr(colored(f"      ✓ Wayback: {len(wayback_findings)} findings", "green"), level=3)


        # Only extract half URIs if we have a valid base domain and domain filter
        if base_domain and content and domain_filter:
            half_uris = extract_half_uris_from_content(content, base_domain, domain_filter)
            
            # MODIFICATION-8: Filter out already visited URLs
            for endpoint in half_uris:
                if endpoint not in visited_endpoints and endpoint not in visited_raw_urls:
                    discovered_endpoints.add(endpoint)
            
            # Also find nested JS endpoints in content with domain validation
            nested_js = find_nested_js_in_content(content, url, domain_filter, base_domain)
            
            # MODIFICATION-8: Filter out already visited URLs
            for endpoint in nested_js:
                if endpoint not in visited_endpoints and endpoint not in visited_raw_urls:
                    discovered_endpoints.add(endpoint)

            if args.verbose >= 3 and discovered_endpoints:
                writerr(colored(f"      Discovered {len(discovered_endpoints)} new URLs", "cyan"), level=3)
        
        # Check .map variant
        if not args.no_map:
            map_url = add_map_variant(url)
            if map_url and map_url not in visited_raw_urls:
                visited_raw_urls.add(map_url)

                if args.verbose >= 3:
                    writerr(colored(f"      Checking .map variant: {map_url}", "cyan"), level=3)
                
                # Try live fetch for map variant
                map_content, map_status = smart_get_content(map_url, args.timeout)
                if map_content and map_status == 200:
                    map_findings = scanner.scan_content_efficient(map_content, map_url)
                    findings.extend(map_findings)
                    
                    if args.verbose and map_findings:
                        writerr(colored(f"        ✓ Map: {len(map_findings)} findings", "green"), level=3)
                else:
                    # Try Wayback for map variant
                    map_wayback_findings = fetch_content_with_all_yearly_snapshots(map_url, scanner, args.timeout)
                    findings.extend(map_wayback_findings)
                    
                    if args.verbose and map_wayback_findings:
                        writerr(colored(f"        ✓ Map (Wayback): {len(map_wayback_findings)} findings", "green"), level=3)
                
                # Also extract from .map files
                if base_domain and map_content and domain_filter:
                    map_half_uris = extract_half_uris_from_content(map_content, base_domain, domain_filter)
                    for endpoint in map_half_uris:
                        if endpoint not in visited_endpoints and endpoint not in visited_raw_urls:
                            discovered_endpoints.add(endpoint)
                    
                    map_nested = find_nested_js_in_content(map_content, map_url, domain_filter, base_domain)
                    for endpoint in map_nested:
                        if endpoint not in visited_endpoints and endpoint not in visited_raw_urls:
                            discovered_endpoints.add(endpoint)
    
    except Exception as e:
        if args.verbose:
            writerr(colored(f"    Error scanning {url}: {e}", "red"))
    
    finally:
        rate_limiter.release()
    
    return findings, discovered_endpoints


def optimized_parallel_scan_urls(urls_to_scan: List[str], scanner: SecretScanner, 
                                max_workers: int = 10, base_domain: str = "") -> Tuple[List[Dict[str, Any]], Set[str]]:
    all_findings = []
    all_discovered_endpoints = set()
    rate_limiter = RateLimiter(max_workers=max_workers, delay=0.05)
    
    # Create domain filter for strict validation
    domain_filter = DomainFilter(base_domain) if base_domain else None
    
    # Filter URLs by extension before scanning
    filtered_urls = []
    for url in urls_to_scan:
        if has_target_extension(url, args.level2):
            filtered_urls.append(url)
        elif args.verbose and not args.no_verbose_skip:
            writerr(colored(f"  Skipping non-target URL: {url}", "yellow"), level=3)
    
    if not filtered_urls:
        return all_findings, all_discovered_endpoints
    
    # MODIFICATION-6: Enhanced display
    writerr(colored(f"┌─ Scanning {len(filtered_urls)} URLs for {base_domain if base_domain else 'target'}", "cyan"), level=2)
    
    # ============ ADD BATCH PROCESSING HERE ============
    batch_size = 100
    total_batches = (len(filtered_urls) + batch_size - 1) // batch_size
    
    for batch_num in range(total_batches):
        if stopProgram is not None:
            break
            
        start_idx = batch_num * batch_size
        end_idx = min(start_idx + batch_size, len(filtered_urls))
        batch = filtered_urls[start_idx:end_idx]
        
        if args.verbose >= 2:
            writerr(colored(f"│   Batch {batch_num + 1}/{total_batches} ({len(batch)} URLs)", "cyan"), level=2)
        
        batch_start_time = time.time()
        processed_in_batch = 0
        
        # Initialize progress bar for this batch
        progress = ProgressBar(total=len(batch), prefix="│   ", suffix=f"Batch {batch_num+1}", min_verbose=2)
        
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            # Submit batch scanning tasks
            future_to_url = {}
            for url in batch:
                if stopProgram is not None:
                    break
                future = executor.submit(optimized_scan_single_url, url, scanner, rate_limiter, domain_filter, base_domain)
                future_to_url[future] = url
            
            # Process results as they complete
            for future in as_completed(future_to_url):
                if stopProgram is not None:
                    break
                
                processed_in_batch += 1
                progress.update(1)
                
                # Calculate ETA for this batch
                if processed_in_batch > 0:
                    elapsed = time.time() - batch_start_time
                    avg_time = elapsed / processed_in_batch
                    remaining = len(batch) - processed_in_batch
                    eta_seconds = avg_time * remaining
                    
                    # Format ETA
                    if eta_seconds < 60:
                        eta_str = f"{eta_seconds:.0f}s"
                    elif eta_seconds < 3600:
                        eta_str = f"{eta_seconds/60:.1f}m"
                    else:
                        eta_str = f"{eta_seconds/3600:.1f}h"
                    
                    # Update progress with ETA
                    progress.suffix = f"Batch {batch_num+1} ETA: {eta_str}"
                
                try:
                    findings, discovered_endpoints = future.result(timeout=args.timeout * 2)
                    if findings:
                        all_findings.extend(findings)
                    if discovered_endpoints:
                        all_discovered_endpoints.update(discovered_endpoints)
                except Exception as e:
                    if args.verbose:
                        writerr(colored(f"    Error processing result: {e}", "red"))
        
        progress.finish()
        
        # Small delay between batches (except last batch)
        if batch_num < total_batches - 1 and stopProgram is None:
            time.sleep(1)
    # ============ END BATCH PROCESSING ============
    
    writerr(colored(f"└─ Completed: {len(filtered_urls)} URLs processed", "cyan"))
    
    return all_findings, all_discovered_endpoints


# ========= Enhanced save findings function (MODIFICATION-7) =========  
def save_findings(target: str, findings: List[Dict[str, Any]], 
                 save_by_subdomain: bool = False):
    if not findings or not args.output:
        return
    
    # MODIFICATION-8: Deduplicate findings
    unique_findings = []
    seen_hashes = set()
    seen_content = set()
    
    # MODIFICATION-3: Track matched texts per URL to remove same-match from multiple regexes
    seen_matches_per_url = defaultdict(set)  # {url: set(matched_texts)}
    
    for finding in findings:
        # Create hash from type, matched text, and source URL
        h = hashlib.sha256(
            f"{finding['type']}|{finding['matched']}|{finding['source_url']}".encode()
        ).hexdigest()
        
        # Also check if content is too similar (context-based)
        context_key = finding['context'][:200] if len(finding['context']) > 200 else finding['context']
        content_key = f"{finding['type']}|{finding['matched'][:50]}|{context_key}"
        
        # MODIFICATION-3: Check if this exact matched text has already been found for this URL
        url = finding['source_url']
        matched_text = finding['matched']
        
        # Create a unique key for this URL + matched text combination
        url_match_key = f"{url}|{matched_text}"
        
        if url_match_key in seen_matches_per_url[url]:
            continue  # Skip - same text already found for this URL by another regex
        
        if h not in seen_hashes and content_key not in seen_content:
            seen_hashes.add(h)
            seen_content.add(content_key)
            seen_matches_per_url[url].add(url_match_key)
            unique_findings.append(finding)
    
    if not unique_findings:
        writerr(colored(f"  No unique findings to save for {target}", "yellow"))
        return
    
    # MODIFICATION-3: Show statistics about duplicates removed
    duplicate_count = len(findings) - len(unique_findings)
    if duplicate_count > 0 and args.verbose >= 3:
        # Find which URLs had the most duplicates
        url_stats = defaultdict(lambda: {"total": 0, "unique": 0})
        for finding in findings:
            url_stats[finding['source_url']]["total"] += 1
        for finding in unique_findings:
            url_stats[finding['source_url']]["unique"] += 1
        
        writerr(colored(f"  Filtered {duplicate_count} duplicate matches (same text found by multiple regexes)", "yellow"), level=3)
        
        for url, stats in sorted(url_stats.items(), key=lambda x: x[1]["total"] - x[1]["unique"], reverse=True):
            dupes = stats["total"] - stats["unique"]
            if dupes > 0:
                writerr(colored(f"    - {url}: {dupes} duplicate(s) removed", "yellow"), level=3)
    

    # MODIFICATION-3: Fix save-by-subdomain
    if save_by_subdomain and '.' in target:
        parts = target.split('.')
        if len(parts) > 2:
            subdomain = parts[0]
            if len(parts) > 3:
                subdomain = '.'.join(parts[:-2])
            
            safe_subdomain = subdomain.replace('.', '-').replace('_', '-')
            output_file = f"{Path(args.output).stem}-{safe_subdomain}{Path(args.output).suffix}"
        else:
            output_file = args.output
    else:
        output_file = args.output
    
    try:
        with open(output_file, "w", encoding="utf-8") as f:
            # MODIFICATION-7: Enhanced output format with box-drawing
            f.write("╔══════════════════════════════════════════════════════════════════════════════╗\n")
            f.write("║                            WAYMORE PLUS SCAN RESULTS                         ║\n")
            f.write("╠══════════════════════════════════════════════════════════════════════════════╣\n")
            
            # Target info
            f.write(f"║ TARGET           : {target:<65} ║\n")
            f.write(f"║ SCAN TIME        : {datetime.now().isoformat():<65} ║\n")
            f.write(f"║ TOTAL FINDINGS   : {len(unique_findings):<65} ║\n")
            f.write(f"║ LEVEL2 SCANNING  : {'Enabled' if args.level2 else 'Disabled':<65} ║\n")
            f.write(f"║ OUTPUT FILE      : {output_file:<65} ║\n")
            f.write("╚══════════════════════════════════════════════════════════════════════════════╝\n\n")
            
            # Group findings by type for better organization
            findings_by_type = defaultdict(list)
            for finding in unique_findings:
                findings_by_type[finding['type']].append(finding)
            
            # Sort by type name
            for finding_type, type_findings in sorted(findings_by_type.items()):
                f.write("┌──────────────────────────────────────────────────────────────────────────────┐\n")
                f.write(f"│ FINDING TYPE: {finding_type.upper():<60} │\n")
                f.write(f"│ INSTANCES   : {len(type_findings):<60} │\n")
                f.write("├──────────────────────────────────────────────────────────────────────────────┤\n\n")
                
                for i, finding in enumerate(type_findings, 1):
                    f.write(f"Instance {i:3d}\n")
                    f.write(f"  Regex        : {finding['type']}\n")
                    f.write(f"  Source URL   : {finding['source_url']}\n")
                    f.write(f"  Timestamp    : {finding['timestamp']}\n")
                    f.write(f"  Matched      : {finding['matched']}\n")
                    
                    # Format context with line breaks if too long
                    context = finding['context']
                    if len(context) > 120:
                        # Break into multiple lines
                        lines = [context[i:i+120] for i in range(0, len(context), 120)]
                        f.write(f"  Context      : {lines[0]}\n")
                        for line in lines[1:]:
                            f.write(f"                {line}\n")
                    else:
                        f.write(f"  Context      : {context}\n")
                    
                    f.write("\n")
                
                f.write("└──────────────────────────────────────────────────────────────────────────────┘\n\n")
        
        writerr(colored(f"✓ Saved {len(unique_findings)} findings for {target} to {output_file}", "green"), level=1)
        
    except Exception as e:
        writerr(colored(f"✗ Error saving findings: {e}", "red"))


# ========= Emidiet Save Findings =========
def save_finding_immediately(finding: Dict[str, Any], target: str = ""):
    """Save a single finding immediately to output file"""
    global saved_finding_hashes
    
    if not args.output:
        return False
    
    # Create hash for duplicate check
    finding_hash = hashlib.sha256(
        f"{finding['type']}|{finding['matched']}|{finding['source_url']}".encode()
    ).hexdigest()
    
    # Check if already saved
    if finding_hash in saved_finding_hashes:
        return False
    
    # Generate output filename
    if target:
        safe_target = target.replace('.', '-').replace('/', '-').replace(':', '').replace('*', 'wildcard')
        output_file = f"{Path(args.output).stem}-{safe_target}{Path(args.output).suffix}"
    else:
        output_file = args.output
    
    # Save immediately
    with output_file_lock:
        try:
            # Read existing findings to append properly
            existing_data = []
            if os.path.exists(output_file):
                with open(output_file, "r", encoding="utf-8") as f:
                    content = f.read()
                    # Simple check if file has content
                    if content.strip():
                        # Try to parse as JSONL (one JSON per line)
                        for line in content.strip().splitlines():
                            if line.strip():
                                try:
                                    existing_data.append(json.loads(line))
                                except:
                                    pass
            
            # Add new finding
            existing_data.append(finding)
            
            # Write back
            with open(output_file, "w", encoding="utf-8") as f:
                for item in existing_data:
                    f.write(json.dumps(item, ensure_ascii=False) + "\n")
            
            saved_finding_hashes.add(finding_hash)
            
            # Print to terminal if verbose level 3           
            if args.verbose >= 3:
                print_finding(finding)
            
            return True
            
        except Exception as e:
            if args.verbose >= 1:
                writerr(colored(f"Error saving finding: {str(e)}", "red"), level=1)
            return False


# ========= CLI options =========
def build_arg_parser():
    p = argparse.ArgumentParser(
        description="Waymore Plus - Enhanced endpoint discovery and secret scanning",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s -u https://example.com/js/app.js --level2
  %(prog)s -d example.com -o results.txt
  %(prog)s -w *.example.com --level2 -sb -o subdomain-results.txt
  %(prog)s -dl domains.txt -p 20 -t 60 --level2
  %(prog)s -w example.com -ed test.example.com,dev.example.com
        """
    )
    
    # Focus inputs
    input_group = p.add_argument_group('Input Options')
    input_group.add_argument("-u", "--url", help="Single URL to scan")
    input_group.add_argument("-ul", "--url-list", help="File containing list of URLs")
    input_group.add_argument("-d", "--domain", help="Single domain to scan")
    input_group.add_argument("-dl", "--domain-list", help="File containing list of domains")
    input_group.add_argument("-w", "--wildcard", help="Wildcard domain pattern to search broadly")
    input_group.add_argument("-wl", "--wildcard-list", help="File containing wildcard domains")

    # Scanning config
    scan_group = p.add_argument_group('Scanning Options')
    scan_group.add_argument("-o", "--output", help="Output file for findings (default: js_secrets_results.txt)", default="js_secrets_results.txt")
    scan_group.add_argument("--level2", action="store_true", help="Enable Level-2 extensions (.env/.ini/.yaml/etc). Level-1 is default.")
    scan_group.add_argument("--no-map", action="store_true", help="Do not append .map to .js endpoints before re-scanning")
    scan_group.add_argument("-t", "--timeout", type=int, default=DEFAULT_TIMEOUT, help=f"Per-request timeout in seconds (default: {DEFAULT_TIMEOUT})")
    scan_group.add_argument("-p", "--processes", type=int, default=10, help="Parallel workers for scanning (default: 10)")
    scan_group.add_argument("-m", "--memory-threshold", type=int, default=95, help="Stop if system memory percent exceeds threshold (default: 95)")
    scan_group.add_argument("--wayback-delay", type=float, default=1.0, help="Delay between Wayback requests in seconds (default: 1.0)")

    # Filtering options
    filter_group = p.add_argument_group('Filtering Options')
    filter_group.add_argument("-ed", "--exclude-domain", help="Comma-separated list of domains to exclude from scanning")
    filter_group.add_argument("-edl", "--exclude-domain-list", help="File containing list of domains to exclude")
    
    # Output options
    output_group = p.add_argument_group('Output Options')
    output_group.add_argument("-sb", "--save-subdomain", action="store_true", 
                   help="Save results by subdomain (for wildcard scans)")
    output_group.add_argument("--no-verbose-skip", action="store_true", 
                   help="Don't print messages about skipped non-target URLs")

    # Debug options
    debug_group = p.add_argument_group('Debug Options')
    debug_group.add_argument("-v", "--verbose", type=int, choices=[0, 1, 2, 3], default=1, help="Verbose output level: 0=none, 1=minimal, 2=medium, 3=full")
                                      
    debug_group.add_argument("--skip-head", action="store_true", help="Skip HEAD request check")
    
    return p


def load_excluded_domains():
    global excluded_domains
    
    if args.exclude_domain:
        for domain in args.exclude_domain.split(','):
            domain = domain.strip()
            if domain:
                excluded_domains.add(domain.lower())
    
    if args.exclude_domain_list:
        try:
            with open(args.exclude_domain_list, 'r', encoding='utf-8') as f:
                for line in f:
                    domain = line.strip()
                    if domain and not domain.startswith('#'):
                        excluded_domains.add(domain.lower())
        except Exception as e:
            if args.verbose:
                writerr(colored(f"Error reading exclude domain list: {e}", "red"))

# ========= Enhanced Domain/URL input processing =========
def load_inputs() -> Tuple[List[str], List[str], List[str]]:
    domains: List[str] = []
    wildcards: List[str] = []
    urls: List[str] = []

    def load_file_lines(path: str) -> List[str]:
        try:
            with open(path, "r", encoding="utf-8") as f:
                lines = []
                for line in f:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        # Remove trailing slashes
                        if line.endswith('/'):
                            line = line[:-1]
                        lines.append(line)
                if args.verbose:
                    writerr(colored(f"[Input] Loaded {len(lines)} lines from {path}", "magenta"))
                return lines
        except Exception as e:
            writerr(colored(f"[Input] Failed to read {path}: {e}", "red"))
            return []

    # Process domains
    if args.domain:
        d = args.domain.strip().lower()
        if d.endswith('/'):
            d = d[:-1]
        domains.append(d)
    
    if args.domain_list:
        loaded = load_file_lines(args.domain_list)
        for d in loaded:
            d = d.lower()
            domains.append(d)

    # Process wildcards
    if args.wildcard:
        w = args.wildcard.strip().lower()
        if w.endswith('/'):
            w = w[:-1]
        wildcards.append(w)
    
    if args.wildcard_list:
        loaded = load_file_lines(args.wildcard_list)
        for w in loaded:
            w = w.lower()
            wildcards.append(w)

    # Process URLs
    if args.url:
        u = args.url.strip()
        if not u.startswith(('http://', 'https://')):
            u = 'https://' + u
        urls.append(u)
    
    if args.url_list:
        loaded = load_file_lines(args.url_list)
        for u in loaded:
            if not u.startswith(('http://', 'https://')):
                u = 'https://' + u
            urls.append(u)

    # Deduplicate (preserve order)
    def dedupe(seq: List[str]) -> List[str]:
        seen = set()
        out = []
        for x in seq:
            if x not in seen:
                seen.add(x)
                out.append(x)
        return out

    domains_before = len(domains)
    wildcards_before = len(wildcards)
    urls_before = len(urls)

    domains = dedupe(domains)
    wildcards = dedupe(wildcards)
    urls = dedupe(urls)
    
    # Filter URLs by extension
    filtered_urls = []
    for u in urls:
        if has_target_extension(u, args.level2):
            filtered_urls.append(u)
        elif args.verbose and not args.no_verbose_skip:
            writerr(colored(f"[Input] Skipping non-target URL: {u}", "yellow"))
    urls = filtered_urls

    if args.verbose:
        writerr(colored(f"[Input] Domains: {domains_before} -> {len(domains)} (deduped)", "magenta"))
        writerr(colored(f"[Input] Wildcards: {wildcards_before} -> {len(wildcards)} (deduped)", "magenta"))
        writerr(colored(f"[Input] URLs: {urls_before} -> {len(urls)} (deduped)", "magenta"))
        writerr(colored(f"[Input] Level-1 extensions always enabled; Level-2 {'enabled' if args.level2 else 'disabled'}", "magenta"))

    return domains, wildcards, urls

# ========= Enhanced process direct URLs =========
def process_direct_urls(urls: List[str], scanner: SecretScanner) -> List[Dict[str, Any]]:
    all_findings = []
    
    if not urls:
        return all_findings
    
    writerr(colored(f"\n{'═'*60}", "yellow"))
    writerr(colored(f"Processing {len(urls)} direct URLs", "yellow"))
    writerr(colored(f"{'═'*60}", "yellow"))
    
    # Group URLs by domain for better organization
    urls_by_domain: Dict[str, List[str]] = defaultdict(list)
    for url in urls:
        try:
            parsed = urlparse(url)
            domain = parsed.netloc
            urls_by_domain[domain].append(url)
        except:
            urls_by_domain["unknown"].append(url)
    
    # Process each domain group
    for domain, domain_urls in urls_by_domain.items():
        if domain == "unknown":
            target_name = "direct-urls"
        else:
            target_name = domain
        
        writerr(colored(f"┌─ Processing {len(domain_urls)} URLs for {target_name}", "cyan"))
        
        # Filter and normalize URLs
        scan_urls = []
        for url in domain_urls:
            normalized = normalize_js_url(url)
            if normalized not in visited_endpoints and normalized not in visited_raw_urls:
                visited_endpoints.add(normalized)
                scan_urls.append(normalized)
        
        if not scan_urls:
            writerr(colored(f"└─ No target URLs to scan for {target_name}", "yellow"))
            continue
        
        # Scan URLs
        findings, discovered_endpoints = optimized_parallel_scan_urls(
            scan_urls, 
            scanner, 
            max_workers=args.processes,
            base_domain=domain if domain != "unknown" else ""
        )
        
        # MODIFICATION-8: Process discovered endpoints with duplicate checking
        if discovered_endpoints:
            new_urls = []
            for endpoint in discovered_endpoints:
                if endpoint not in visited_endpoints and endpoint not in visited_raw_urls:
                    if has_target_extension(endpoint, args.level2) and not is_domain_excluded(endpoint):
                        visited_endpoints.add(endpoint)
                        new_urls.append(endpoint)
            
            if new_urls and args.verbose:
                writerr(colored(f"  Found {len(new_urls)} new target endpoints to scan", "cyan"))
            
            # Scan discovered endpoints
            if new_urls:
                new_findings, _ = optimized_parallel_scan_urls(
                    new_urls,
                    scanner,
                    max_workers=args.processes,
                    base_domain=domain if domain != "unknown" else ""
                )
                findings.extend(new_findings)
        
        # Save findings
        if findings:
            save_findings(target_name, findings, save_by_subdomain=args.save_subdomain)
            all_findings.extend(findings)
            writerr(colored(f"└─ Found {len(findings)} findings for {target_name}", "green"))
        else:
            writerr(colored(f"└─ No findings for {target_name}", "yellow"))
    
    return all_findings

# ========= Enhanced process domain or wildcard =========
def process_domain_or_wildcard(target: str, scanner: SecretScanner, 
                              save_by_subdomain: bool = False) -> List[Dict[str, Any]]:
    writerr(colored(f"\n{'═'*60}", "yellow"))
    writerr(colored(f"Processing: {target}", "yellow"))
    writerr(colored(f"{'═'*60}", "yellow"))
    
    # Extract base domain for wildcards
    base_domain = target
    if target.startswith("*."):
        base_domain = target[2:]
    
    # Discover endpoints from all sources
    all_endpoints = discover_endpoints_from_all_sources(base_domain)
    
    # Save all URLs (excluding blacklisted)
    write_all_urls(all_endpoints, target)
    
    # Filter URLs that need scanning
    scan_urls = []
    for url in all_endpoints:
        if is_domain_excluded(url):
            continue
            
        if has_target_extension(url, args.level2):
            normalized = normalize_js_url(url)
            if normalized not in visited_endpoints and normalized not in visited_raw_urls:
                visited_endpoints.add(normalized)
                scan_urls.append(normalized)
    
    if args.verbose:
        writerr(colored(f"  Total URLs with target extensions: {len(scan_urls)} out of {len(all_endpoints)}", "cyan"))
    
    if not scan_urls:
        writerr(colored(f"  No target URLs found for {target}", "yellow"))
        return []
    
    writerr(colored(f"  Target URLs to scan: {len(scan_urls)}", "cyan"))
    
    # MODIFICATION-6: Enhanced scanning plan display
    if args.verbose:
        writerr(colored("┌─ Scanning Plan", "yellow"))
        writerr(colored(f"│  Initial URLs to scan: {len(scan_urls)}", "yellow"))
        writerr(colored(f"│  Level-2 scanning: {'Enabled' if args.level2 else 'Disabled'}", "yellow"))
        writerr(colored(f"│  Map variants: {'Enabled' if not args.no_map else 'Disabled'}", "yellow"))
        writerr(colored(f"│  Parallel workers: {args.processes}", "yellow"))
        writerr(colored(f"│  Timeout per request: {args.timeout}s", "yellow"))
        if excluded_domains:
            writerr(colored(f"│  Excluded domains: {len(excluded_domains)}", "yellow"))
        writerr(colored("└────────────────────", "yellow"))
    
    # Scan URLs
    findings, discovered_endpoints = optimized_parallel_scan_urls(
        scan_urls, 
        scanner, 
        max_workers=args.processes,
        base_domain=base_domain
    )
    
    # MODIFICATION-8: Process discovered endpoints with duplicate checking
    if discovered_endpoints:
        new_urls = []
        for endpoint in discovered_endpoints:
            if endpoint not in visited_endpoints and endpoint not in visited_raw_urls:
                if has_target_extension(endpoint, args.level2) and not is_domain_excluded(endpoint):
                    visited_endpoints.add(endpoint)
                    new_urls.append(endpoint)
        
        if new_urls and args.verbose:
            writerr(colored(f"  Found {len(new_urls)} new target endpoints to scan", "cyan"))
        
        # Scan discovered endpoints
        if new_urls:
            new_findings, _ = optimized_parallel_scan_urls(
                new_urls,
                scanner,
                max_workers=args.processes,
                base_domain=base_domain
            )
            findings.extend(new_findings)
    
    # Save findings
    if findings:
        save_findings(target, findings, save_by_subdomain=save_by_subdomain)
        writerr(colored(f"  ✓ Found {len(findings)} total findings for {target}", "green"))
    else:
        writerr(colored(f"  ✗ No findings for {target}", "yellow"))
    
    return findings

# ========= Main Function =========
def main():
    global args, process, terminalWidth

    signal(SIGINT, handler)
    
    try:
        terminalWidth = get_terminal_width()
    except Exception:
        terminalWidth = 135

    parser = build_arg_parser()
    args = parser.parse_args()

    # Initialize memory tracking
    process = None
    try:
        import psutil as _ps
        process = _ps.Process(os.getpid())
    except Exception:
        pass

    showBanner()
    
    # Load excluded domains
    load_excluded_domains()
    if excluded_domains and args.verbose:
        writerr(colored(f"[Config] Excluding domains: {', '.join(sorted(excluded_domains))}", "cyan"))

    # Load inputs
    domains, wildcards, urls = load_inputs()
    if not domains and not wildcards and not urls:
        writerr(colored("[-] No inputs provided. Use -d/-dl/-w/-wl/-u/-ul.", "red"))
        sys.exit(1)

    # Show sources overview  (level 2)
    writerr(colored("─" * terminalWidth, "cyan"), level=2)
    writerr(colored("Sources: Wayback, CommonCrawl, AlienVault, URLScan, VirusTotal, IntelX, LiveCrawl", "cyan"), level=2)
    writerr(colored("─" * terminalWidth, "cyan"), level=2)
    
    # Show input summary with enhanced display  (level 2)
    if args.verbose >= 2:
        writerr(colored("\n╔══════════════════════════════════════════════════════════════════════════════╗", "yellow"), level=2)
        writerr(colored("║                             INPUT SUMMARY                                     ║", "yellow"), level=2)
        writerr(colored("╠══════════════════════════════════════════════════════════════════════════════╣", "yellow"), level=2)

    summary_lines = []
    if urls:
        summary_lines.append(f"Direct URLs     : {len(urls)}")
    if domains:
        summary_lines.append(f"Domains         : {len(domains)}")
        for i, domain in enumerate(domains[:5]):
            summary_lines.append(f"  - {domain}")
        if len(domains) > 5:
            summary_lines.append(f"  ... and {len(domains)-5} more")
    if wildcards:
        summary_lines.append(f"Wildcards       : {len(wildcards)}")
        for wildcard in wildcards:
            summary_lines.append(f"  - {wildcard}")
    
    for line in summary_lines:
        writerr(colored(f"║ {line:<78} ║", "yellow"), level=3)
    
    writerr(colored("╚══════════════════════════════════════════════════════════════════════════════╝", "yellow"))
    
    # Show API key status (level 3)
    if args.verbose >= 3:
        writerr(colored("\n[Config] API Key Status:", "cyan"), level=3)
        writerr(colored(f"  URLScan: {'✓ Configured' if URLSCAN_API_KEY else '✗ Not configured'}", "cyan" if URLSCAN_API_KEY else "yellow"), level=3)
        writerr(colored(f"  VirusTotal: {'✓ Configured' if VIRUSTOTAL_API_KEY else '✗ Not configured'}", "cyan" if VIRUSTOTAL_API_KEY else "yellow"), level=3)
        writerr(colored(f"  IntelX: {'✓ Configured' if INTELX_API_KEY else '✗ Not configured'}", "cyan" if INTELX_API_KEY else "yellow"), level=3)

    # Initialize scanner
    regex = RegexMaster(None)
    scanner = SecretScanner(regex)
    
    start_time = time.time()
    all_findings = []
    total_urls_scanned = 0
    
    try:
        # Process direct URLs first
        if urls:
            url_findings = process_direct_urls(urls, scanner)
            all_findings.extend(url_findings)
        
        # Process domains
        for domain in domains:
            if stopProgram is not None:
                break
            domain_findings = process_domain_or_wildcard(
                domain, 
                scanner, 
                save_by_subdomain=args.save_subdomain
            )
            all_findings.extend(domain_findings)
        
        # Process wildcards
        for wildcard in wildcards:
            if stopProgram is not None:
                break
            wildcard_findings = process_domain_or_wildcard(
                wildcard,
                scanner,
                save_by_subdomain=args.save_subdomain
            )
            all_findings.extend(wildcard_findings)
            
    except KeyboardInterrupt:
        writerr(colored("\n[!] Scan interrupted by user", "red"))
    except Exception as e:
        writerr(colored(f"\n[!] Scan error: {e}", "red"))
    
    elapsed = time.time() - start_time
    
    # Calculate statistics
    total_urls_scanned = len(visited_endpoints)
    total_urls_discovered = sum(sourceCounts.values())
    
    # MODIFICATION-6: Enhanced summary display ( level 1)
    writerr(colored(f"\n{'═'*terminalWidth}", "green"), level=1)
    writerr(colored("╔══════════════════════════════════════════════════════════════════════════════╗", "green"), level=1)
    writerr(colored("║                             SCAN COMPLETE                                    ║", "green"), level=1)
    writerr(colored("╠══════════════════════════════════════════════════════════════════════════════╣", "green"), level=1)
    
    summary_stats = [
        f"Total time        : {elapsed:.2f} seconds",
        f"Total findings    : {len(all_findings)}",
        f"Unique URLs scanned : {total_urls_scanned}",
        f"Excluded domains  : {len(excluded_domains)}",
    ]
    
    for stat in summary_stats:
        writerr(colored(f"║ {stat:<78} ║", "green"))
    
    writerr(colored("╚══════════════════════════════════════════════════════════════════════════════╝", "green"))
    
    # Show source statistics (level 2)
    if sourceCounts and args.verbose >= 2:
        writerr(colored("\nSource Statistics:", "cyan"), level=2)
        for source, count in sorted(sourceCounts.items()):
            percentage = (count / total_urls_discovered * 100) if total_urls_discovered > 0 else 0
            writerr(colored(f"  {source:<15} : {count:>6} ({percentage:5.1f}%)", "cyan"), level=2)
    
    # Save overall results
    if all_findings and args.output:
        overall_file = "overall_findings.txt"
        try:
            with open(overall_file, "w", encoding="utf-8") as f:
                f.write(f"WAYMORE PLUS SCAN RESULTS\n")
                f.write(f"{'='*80}\n")
                f.write(f"Scan completed: {datetime.now().isoformat()}\n")
                f.write(f"Total time: {elapsed:.2f} seconds\n")
                f.write(f"Total unique findings: {len(all_findings)}\n")
                f.write(f"Level-2 scanning: {'Enabled' if args.level2 else 'Disabled'}\n")
                f.write(f"Smart fetching: Enabled\n")
                f.write(f"Excluded domains: {len(excluded_domains)}\n")
                f.write(f"{'='*80}\n\n")
                
                # Group findings by type
                findings_by_type = defaultdict(list)
                for finding in all_findings:
                    findings_by_type[finding['type']].append(finding)
                
                for finding_type, type_findings in sorted(findings_by_type.items()):
                    f.write(f"\n{'='*60}\n")
                    f.write(f"FINDING TYPE: {finding_type.upper()} ({len(type_findings)} instances)\n")
                    f.write(f"{'='*60}\n\n")
                    
                    for i, finding in enumerate(type_findings[:100], 1):  # Limit to 100 per type
                        f.write(f"Instance {i}:\n")
                        f.write(f"  Source: {finding['source_url']}\n")
                        f.write(f"  Matched: {finding['matched'][:100]}{'...' if len(finding['matched']) > 100 else ''}\n")
                        f.write(f"  Context: {finding['context'][:200]}{'...' if len(finding['context']) > 200 else ''}\n")
                        f.write("-" * 60 + "\n")
                    
                    if len(type_findings) > 100:
                        f.write(f"\n... and {len(type_findings) - 100} more instances\n")
            
            writerr(colored(f"✓ Overall summary saved to: {overall_file}", "green"))
        except Exception as e:
            writerr(colored(f"✗ Error saving overall results: {e}", "red"))
    
    # Show recommendations
    if len(all_findings) > 0:
        writerr(colored("\n[!] IMPORTANT: Review all findings carefully!", "red", attrs=['bold']))
        writerr(colored("[!] Some findings may be false positives or test values.", "yellow"))
        writerr(colored("[!] Always verify findings before taking action.", "yellow"))
    else:
        writerr(colored("\n[✓] No secrets found in scanned files.", "green"))
    
    # Memory usage
    if process:
        try:
            mem_usage = process.memory_info().rss / 1024 / 1024  # Convert to MB
            writerr(colored(f"\n[Memory] Peak usage: {mem_usage:.1f} MB", "cyan"))
        except:
            pass

if __name__ == "__main__":
    main()
