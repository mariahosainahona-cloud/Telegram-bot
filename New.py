# telegram_bot_runner.py
# Complete Production-Grade Telegram Bot Runner Platform
# Single file implementation with all features

import os
import sys
import ast
import re
import json
import time
import uuid
import asyncio
import logging
import threading
import signal
import subprocess
import tempfile
import shutil
import docker
import redis
import sqlite3
from datetime import datetime, timedelta
from typing import Dict, Optional, Tuple, List, Set
from dataclasses import dataclass, asdict
from contextlib import contextmanager
from functools import wraps
from queue import Queue
import telebot
from telebot import types
from flask import Flask, request, jsonify, render_template, session
from flask_cors import CORS
import psutil

# ============================================================================
# CONFIGURATION
# ============================================================================

class Config:
    """Application configuration"""
    
    # Bot Configuration
    MAIN_BOT_TOKEN = "8561401837:AAF-YrRVwuU9muk4A7tTGOvWyBOaULh9WwI"
    ADMIN_CHAT_ID = 7456241870
    
    # Database
    DATABASE_FILE = "bot_runner.db"
    
    # Redis
    REDIS_HOST = "localhost"
    REDIS_PORT = 6379
    REDIS_DB = 0
    
    # Docker
    DOCKER_IMAGE = "telegram-bot-runner:latest"
    DOCKER_NETWORK = "bot_network"
    
    # Resource Limits
    MAX_BOTS_PER_USER = 1
    MAX_RUNTIME_HOURS = 1
    MAX_FILE_SIZE = 50000  # 50KB
    CPU_LIMIT = 0.5
    MEMORY_LIMIT = "256m"
    
    # Rate Limiting
    RATE_LIMIT_CALLS = 10
    RATE_LIMIT_PERIOD = 60  # seconds
    
    # Security
    ALLOWED_IMPORTS = {
        "telebot", "telegram", "python-telegram-bot",
        "json", "time", "datetime", "re", "random",
        "collections", "itertools", "functools", "math",
        "string", "typing", "requests", "urllib"
    }
    
    DANGEROUS_IMPORTS = {
        "os", "sys", "subprocess", "socket", "shutil",
        "multiprocessing", "threading", "signal", "pty",
        "fcntl", "resource", "posix", "winreg", "pickle",
        "marshal", "ctypes", "code", "codeop"
    }
    
    DANGEROUS_FUNCTIONS = {
        "eval", "exec", "compile", "__import__", "open",
        "input", "raw_input", "globals", "locals", "vars",
        "dir", "help", "exit", "quit", "breakpoint"
    }
    
    @classmethod
    def validate(cls):
        """Validate configuration"""
        if not cls.MAIN_BOT_TOKEN or cls.MAIN_BOT_TOKEN == "YOUR_BOT_TOKEN":
            raise ValueError("Please set MAIN_BOT_TOKEN in config")
        return True

# ============================================================================
# DATABASE MODELS
# ============================================================================

class Database:
    """SQLite database wrapper"""
    
    def __init__(self, db_file: str):
        self.db_file = db_file
        self.init_db()
    
    @contextmanager
    def connection(self):
        """Context manager for database connections"""
        conn = sqlite3.connect(self.db_file)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()
    
    def init_db(self):
        """Initialize database tables"""
        with self.connection() as conn:
            # Bots table
            conn.execute("""
                CREATE TABLE IF NOT EXISTS bots (
                    bot_id TEXT PRIMARY KEY,
                    user_id INTEGER NOT NULL,
                    username TEXT,
                    bot_code TEXT NOT NULL,
                    status TEXT DEFAULT 'stopped',
                    container_id TEXT,
                    start_time TIMESTAMP,
                    stop_time TIMESTAMP,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    error_message TEXT,
                    metadata TEXT
                )
            """)
            
            # Logs table
            conn.execute("""
                CREATE TABLE IF NOT EXISTS logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    bot_id TEXT NOT NULL,
                    log_type TEXT,
                    message TEXT,
                    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)
            
            # Banned users table
            conn.execute("""
                CREATE TABLE IF NOT EXISTS banned_users (
                    user_id INTEGER PRIMARY KEY,
                    reason TEXT,
                    banned_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    banned_by INTEGER
                )
            """)
            
            # Create indexes
            conn.execute("CREATE INDEX IF NOT EXISTS idx_bots_user_id ON bots(user_id)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_bots_status ON bots(status)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_logs_bot_id ON logs(bot_id)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_logs_timestamp ON logs(timestamp)")

# ============================================================================
# BOT CODE VALIDATOR
# ============================================================================

class BotValidator:
    """Security validator for bot code"""
    
    @staticmethod
    def validate(code: str) -> Tuple[bool, str]:
        """Validate bot code for security threats"""
        
        # Check file size
        if len(code) > Config.MAX_FILE_SIZE:
            return False, f"Code too large. Max {Config.MAX_FILE_SIZE} bytes"
        
        # Parse AST
        try:
            tree = ast.parse(code)
        except SyntaxError as e:
            return False, f"Syntax error: {e}"
        
        # Check imports and function calls
        dangerous_imports = []
        dangerous_calls = []
        
        for node in ast.walk(tree):
            # Check imports
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if any(alias.name.startswith(d) for d in Config.DANGEROUS_IMPORTS):
                        dangerous_imports.append(alias.name)
            
            elif isinstance(node, ast.ImportFrom):
                if any(node.module.startswith(d) for d in Config.DANGEROUS_IMPORTS):
                    dangerous_imports.append(node.module)
            
            # Check function calls
            elif isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name):
                    if node.func.id in Config.DANGEROUS_FUNCTIONS:
                        dangerous_calls.append(node.func.id)
                elif isinstance(node.func, ast.Attribute):
                    if node.func.attr in Config.DANGEROUS_FUNCTIONS:
                        dangerous_calls.append(node.func.attr)
        
        if dangerous_imports:
            return False, f"Dangerous imports detected: {', '.join(dangerous_imports)}"
        
        if dangerous_calls:
            return False, f"Dangerous functions detected: {', '.join(dangerous_calls)}"
        
        # Check for required telebot import
        if "telebot" not in code and "telegram" not in code:
            return False, "Bot code must import telebot or python-telegram-bot"
        
        # Check for polling method
        if "polling" not in code and "infinity_polling" not in code:
            return False, "Bot code must contain polling or infinity_polling method"
        
        # Check for infinite loop patterns
        suspicious_patterns = [
            (r"while\s+True:\s*pass", "Potential infinite loop"),
            (r"while\s+1:\s*pass", "Potential infinite loop"),
            (r"for\s+.*:\s*pass", "Empty loop detected"),
        ]
        
        for pattern, msg in suspicious_patterns:
            if re.search(pattern, code, re.IGNORECASE):
                return False, msg
        
        return True, "Validation passed"

# ============================================================================
# DOCKER MANAGER
# ============================================================================

class DockerManager:
    """Manages Docker containers for bot isolation"""
    
    def __init__(self):
        self.docker_client = None
        try:
            self.docker_client = docker.from_env()
        except:
            logging.warning("Docker not available, using mock mode")
    
    def create_container(self, bot_id: str, bot_code: str, token: str) -> Optional[str]:
        """Create and start a container for the bot"""
        if not self.docker_client:
            return self._mock_create(bot_id)
        
        try:
            # Create temporary directory for bot code
            temp_dir = tempfile.mkdtemp(prefix=f"bot_{bot_id}_")
            
            # Write bot code
            bot_file = os.path.join(temp_dir, "bot.py")
            with open(bot_file, "w") as f:
                f.write(bot_code)
            
            # Create Dockerfile
            dockerfile = f"""
FROM python:3.9-slim

RUN pip install pytelegrambotapi python-telegram-bot requests

WORKDIR /app

COPY bot.py /app/bot.py

RUN useradd -m -u 1000 botuser
RUN chown -R botuser:botuser /app
USER botuser

CMD ["python", "bot.py"]
"""
            dockerfile_path = os.path.join(temp_dir, "Dockerfile")
            with open(dockerfile_path, "w") as f:
                f.write(dockerfile)
            
            # Build image
            image_name = f"bot_{bot_id}"
            self.docker_client.images.build(
                path=temp_dir,
                tag=image_name,
                rm=True
            )
            
            # Run container with restrictions
            container = self.docker_client.containers.run(
                image_name,
                detach=True,
                name=f"bot_{bot_id}",
                mem_limit=Config.MEMORY_LIMIT,
                nano_cpus=int(Config.CPU_LIMIT * 1e9),
                read_only=True,
                tmpfs={"/tmp": "size=64M,mode=1777"},
                network_mode="bridge",
                environment={
                    "BOT_TOKEN": token,
                    "BOT_ID": bot_id
                },
                remove=True,
                restart_policy={"Name": "no"}
            )
            
            # Clean up temp directory
            shutil.rmtree(temp_dir, ignore_errors=True)
            
            return container.id
            
        except Exception as e:
            logging.error(f"Failed to create container: {e}")
            return None
    
    def stop_container(self, container_id: str) -> bool:
        """Stop and remove container"""
        if not self.docker_client:
            return self._mock_stop(container_id)
        
        try:
            container = self.docker_client.containers.get(container_id)
            container.stop(timeout=10)
            container.remove()
            return True
        except Exception as e:
            logging.error(f"Failed to stop container: {e}")
            return False
    
    def get_container_logs(self, container_id: str, lines: int = 50) -> str:
        """Get container logs"""
        if not self.docker_client:
            return "Mock logs: Container running"
        
        try:
            container = self.docker_client.containers.get(container_id)
            logs = container.logs(tail=lines, timestamps=True).decode('utf-8')
            return logs
        except:
            return "Unable to fetch logs"
    
    def _mock_create(self, bot_id: str) -> str:
        """Mock container creation for testing"""
        return f"mock_{bot_id}_{uuid.uuid4().hex[:8]}"
    
    def _mock_stop(self, container_id: str) -> bool:
        """Mock container stop"""
        return True

# ============================================================================
# PROCESS MANAGER
# ============================================================================

class ProcessManager:
    """Manages bot lifecycle"""
    
    def __init__(self, db: Database, docker_manager: DockerManager):
        self.db = db
        self.docker = docker_manager
        self.active_bots = {}
        self.bot_tokens = {}
    
    def deploy_bot(self, user_id: int, username: str, bot_code: str) -> Tuple[bool, str, Optional[str]]:
        """Deploy a new bot"""
        
        # Check if user is banned
        with self.db.connection() as conn:
            banned = conn.execute(
                "SELECT user_id FROM banned_users WHERE user_id = ?",
                (user_id,)
            ).fetchone()
            if banned:
                return False, "You are banned from using this service", None
        
        # Check bot count
        with self.db.connection() as conn:
            count = conn.execute(
                "SELECT COUNT(*) as count FROM bots WHERE user_id = ? AND status IN ('running', 'deploying')",
                (user_id,)
            ).fetchone()['count']
            
            if count >= Config.MAX_BOTS_PER_USER:
                return False, f"Maximum {Config.MAX_BOTS_PER_USER} bot(s) per user allowed", None
        
        # Validate code
        valid, message = BotValidator.validate(bot_code)
        if not valid:
            return False, message, None
        
        # Generate bot ID
        bot_id = f"bot_{user_id}_{uuid.uuid4().hex[:8]}"
        
        # Extract token from code
        token_match = re.search(r'TOKEN\s*=\s*["\']([^"\']+)["\']', bot_code)
        if not token_match:
            return False, "Bot token not found in code", None
        
        bot_token = token_match.group(1)
        
        # Store bot in database
        with self.db.connection() as conn:
            conn.execute("""
                INSERT INTO bots (bot_id, user_id, username, bot_code, status, metadata)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (bot_id, user_id, username, bot_code, 'deploying', json.dumps({})))
        
        # Create container
        container_id = self.docker.create_container(bot_id, bot_code, bot_token)
        
        if container_id:
            with self.db.connection() as conn:
                conn.execute("""
                    UPDATE bots 
                    SET status = 'running', container_id = ?, start_time = ?
                    WHERE bot_id = ?
                """, (container_id, datetime.now(), bot_id))
            
            self.active_bots[bot_id] = container_id
            self.bot_tokens[bot_id] = bot_token
            
            # Schedule auto-stop
            self._schedule_auto_stop(bot_id)
            
            return True, "Bot deployed successfully", bot_id
        else:
            with self.db.connection() as conn:
                conn.execute("""
                    UPDATE bots SET status = 'error', error_message = ?
                    WHERE bot_id = ?
                """, ("Container creation failed", bot_id))
            
            return False, "Failed to deploy bot", None
    
    def stop_bot(self, bot_id: str, user_id: int) -> Tuple[bool, str]:
        """Stop a bot"""
        
        # Verify ownership
        with self.db.connection() as conn:
            bot = conn.execute(
                "SELECT * FROM bots WHERE bot_id = ? AND user_id = ?",
                (bot_id, user_id)
            ).fetchone()
            
            if not bot:
                return False, "Bot not found"
            
            if bot['status'] != 'running':
                return False, f"Bot is {bot['status']}"
        
        # Stop container
        if bot['container_id']:
            self.docker.stop_container(bot['container_id'])
        
        # Update database
        with self.db.connection() as conn:
            conn.execute("""
                UPDATE bots 
                SET status = 'stopped', container_id = NULL, stop_time = ?
                WHERE bot_id = ?
            """, (datetime.now(), bot_id))
        
        # Remove from active bots
        if bot_id in self.active_bots:
            del self.active_bots[bot_id]
        if bot_id in self.bot_tokens:
            del self.bot_tokens[bot_id]
        
        return True, "Bot stopped successfully"
    
    def restart_bot(self, bot_id: str, user_id: int) -> Tuple[bool, str]:
        """Restart a bot"""
        
        # Stop first
        success, message = self.stop_bot(bot_id, user_id)
        if not success:
            return False, message
        
        # Get bot code
        with self.db.connection() as conn:
            bot = conn.execute(
                "SELECT bot_code FROM bots WHERE bot_id = ? AND user_id = ?",
                (bot_id, user_id)
            ).fetchone()
            
            if not bot:
                return False, "Bot not found"
        
        # Redeploy
        return self.deploy_bot(user_id, None, bot['bot_code'])[:2]
    
    def get_bot_status(self, bot_id: str, user_id: int) -> Optional[Dict]:
        """Get bot status"""
        
        with self.db.connection() as conn:
            bot = conn.execute(
                "SELECT * FROM bots WHERE bot_id = ? AND user_id = ?",
                (bot_id, user_id)
            ).fetchone()
            
            if not bot:
                return None
            
            return {
                'bot_id': bot['bot_id'],
                'status': bot['status'],
                'start_time': bot['start_time'],
                'stop_time': bot['stop_time'],
                'error_message': bot['error_message'],
                'container_id': bot['container_id']
            }
    
    def get_bot_logs(self, bot_id: str, user_id: int, lines: int = 20) -> Optional[List[Dict]]:
        """Get bot logs"""
        
        with self.db.connection() as conn:
            bot = conn.execute(
                "SELECT * FROM bots WHERE bot_id = ? AND user_id = ?",
                (bot_id, user_id)
            ).fetchone()
            
            if not bot:
                return None
            
            # Get logs from container if running
            if bot['status'] == 'running' and bot['container_id']:
                container_logs = self.docker.get_container_logs(bot['container_id'], lines)
                logs = [{
                    'type': 'info',
                    'message': container_logs,
                    'timestamp': datetime.now()
                }]
            else:
                # Get logs from database
                logs = conn.execute("""
                    SELECT log_type, message, timestamp 
                    FROM logs 
                    WHERE bot_id = ? 
                    ORDER BY timestamp DESC 
                    LIMIT ?
                """, (bot_id, lines)).fetchall()
                
                logs = [dict(log) for log in logs]
            
            return logs
    
    def add_log(self, bot_id: str, log_type: str, message: str):
        """Add log entry"""
        with self.db.connection() as conn:
            conn.execute("""
                INSERT INTO logs (bot_id, log_type, message)
                VALUES (?, ?, ?)
            """, (bot_id, log_type, message))
    
    def _schedule_auto_stop(self, bot_id: str):
        """Schedule automatic bot stop after max runtime"""
        def auto_stop():
            time.sleep(Config.MAX_RUNTIME_HOURS * 3600)
            
            with self.db.connection() as conn:
                bot = conn.execute(
                    "SELECT status, user_id FROM bots WHERE bot_id = ?",
                    (bot_id,)
                ).fetchone()
                
                if bot and bot['status'] == 'running':
                    self.stop_bot(bot_id, bot['user_id'])
                    self.add_log(bot_id, 'info', "Bot stopped automatically (max runtime reached)")
        
        thread = threading.Thread(target=auto_stop, daemon=True)
        thread.start()

# ============================================================================
# RATE LIMITER
# ============================================================================

class RateLimiter:
    """Rate limiting decorator"""
    
    def __init__(self, redis_client=None):
        self.redis = redis_client or redis.Redis(
            host=Config.REDIS_HOST,
            port=Config.REDIS_PORT,
            db=Config.REDIS_DB,
            decode_responses=True
        )
    
    def limit(self, key: str, calls: int = None, period: int = None):
        """Rate limit decorator"""
        calls = calls or Config.RATE_LIMIT_CALLS
        period = period or Config.RATE_LIMIT_PERIOD
        
        def decorator(func):
            @wraps(func)
            def wrapper(*args, **kwargs):
                current = self.redis.incr(key)
                if current == 1:
                    self.redis.expire(key, period)
                
                if current > calls:
                    return False, f"Rate limit exceeded. Try again in {period} seconds"
                
                return func(*args, **kwargs)
            return wrapper
        return decorator

# ============================================================================
# TELEGRAM BOT HANDLER
# ============================================================================

class TelegramBotHandler:
    """Handles Telegram bot commands"""
    
    def __init__(self, process_manager: ProcessManager, rate_limiter: RateLimiter):
        self.process_manager = process_manager
        self.rate_limiter = rate_limiter
        self.bot = telebot.TeleBot(Config.MAIN_BOT_TOKEN)
        self.setup_handlers()
    
    def setup_handlers(self):
        """Setup bot command handlers"""
        
        @self.bot.message_handler(commands=['start'])
        def start(message):
            self.bot.reply_to(message, """
🤖 *Telegram Bot Runner Platform*

Welcome! You can deploy and manage your own Telegram bots.

*Available Commands:*
/run - Deploy a new bot
/stop <bot_id> - Stop a running bot
/restart <bot_id> - Restart a bot
/status <bot_id> - Check bot status
/logs <bot_id> - View bot logs
/list - List your bots
/help - Show this message

*Limitations:*
- Max 1 bot per user
- Max 1 hour runtime
- Code size limit: 50KB
            """, parse_mode='Markdown')
        
        @self.bot.message_handler(commands=['run'])
        def run_bot(message):
            # Rate limit check
            key = f"rate_limit:{message.from_user.id}"
            allowed, msg = self.rate_limiter.limit(key)(
                lambda: (True, None)
            )()
            
            if not allowed:
                self.bot.reply_to(message, f"⚠️ {msg}")
                return
            
            # Check if user is banned
            with self.process_manager.db.connection() as conn:
                banned = conn.execute(
                    "SELECT user_id FROM banned_users WHERE user_id = ?",
                    (message.from_user.id,)
                ).fetchone()
                
                if banned:
                    self.bot.reply_to(message, "❌ You are banned from using this service")
                    return
            
            # Ask for bot code
            msg = self.bot.reply_to(message, """
📝 Please send your bot code as a .py file or paste the code directly.

*Requirements:*
- Must import telebot
- Must have polling/infinity_polling
- No dangerous imports (os, sys, etc.)
- Max 50KB

Send code or /cancel to cancel
            """, parse_mode='Markdown')
            
            self.bot.register_next_step_handler(msg, process_bot_code)
        
        def process_bot_code(message):
            if message.text and message.text == '/cancel':
                self.bot.reply_to(message, "❌ Cancelled")
                return
            
            # Get bot code
            if message.document:
                # File upload
                file_info = self.bot.get_file(message.document.file_id)
                downloaded_file = self.bot.download_file(file_info.file_path)
                bot_code = downloaded_file.decode('utf-8')
            else:
                # Direct text
                bot_code = message.text
            
            # Deploy bot
            success, result, bot_id = self.process_manager.deploy_bot(
                message.from_user.id,
                message.from_user.username or str(message.from_user.id),
                bot_code
            )
            
            if success:
                self.bot.reply_to(message, f"""
✅ *Bot deployed successfully!*

Bot ID: `{bot_id}`
Status: Running

Use /status {bot_id} to check status
Use /logs {bot_id} to view logs
                """, parse_mode='Markdown')
                
                # Notify admin
                self.bot.send_message(
                    Config.ADMIN_CHAT_ID,
                    f"🚀 New bot deployed!\nUser: {message.from_user.first_name}\nID: {message.from_user.id}\nBot: {bot_id}"
                )
            else:
                self.bot.reply_to(message, f"❌ {result}")
        
        @self.bot.message_handler(commands=['stop'])
        def stop_bot(message):
            args = message.text.split()
            if len(args) < 2:
                self.bot.reply_to(message, "Usage: /stop <bot_id>")
                return
            
            bot_id = args[1]
            success, result = self.process_manager.stop_bot(bot_id, message.from_user.id)
            
            if success:
                self.bot.reply_to(message, f"🛑 {result}")
            else:
                self.bot.reply_to(message, f"❌ {result}")
        
        @self.bot.message_handler(commands=['restart'])
        def restart_bot(message):
            args = message.text.split()
            if len(args) < 2:
                self.bot.reply_to(message, "Usage: /restart <bot_id>")
                return
            
            bot_id = args[1]
            success, result = self.process_manager.restart_bot(bot_id, message.from_user.id)
            
            if success:
                self.bot.reply_to(message, f"🔄 {result}")
            else:
                self.bot.reply_to(message, f"❌ {result}")
        
        @self.bot.message_handler(commands=['status'])
        def status_bot(message):
            args = message.text.split()
            if len(args) < 2:
                self.bot.reply_to(message, "Usage: /status <bot_id>")
                return
            
            bot_id = args[1]
            status = self.process_manager.get_bot_status(bot_id, message.from_user.id)
            
            if status:
                status_text = f"""
📊 *Bot Status*

Bot ID: `{status['bot_id']}`
Status: {status['status']}
Start Time: {status['start_time'] or 'N/A'}
Stop Time: {status['stop_time'] or 'N/A'}
                """
                if status['error_message']:
                    status_text += f"\nError: {status['error_message']}"
                
                self.bot.reply_to(message, status_text, parse_mode='Markdown')
            else:
                self.bot.reply_to(message, "❌ Bot not found")
        
        @self.bot.message_handler(commands=['logs'])
        def logs_bot(message):
            args = message.text.split()
            if len(args) < 2:
                self.bot.reply_to(message, "Usage: /logs <bot_id>")
                return
            
            bot_id = args[1]
            logs = self.process_manager.get_bot_logs(bot_id, message.from_user.id, 20)
            
            if logs:
                log_text = f"📝 *Last 20 logs for {bot_id}*\n\n"
                for log in logs:
                    log_text += f"`{log['timestamp']}` - {log['type']}: {log['message'][:100]}\n"
                
                if len(log_text) > 4000:
                    log_text = log_text[:4000] + "\n...(truncated)"
                
                self.bot.reply_to(message, log_text, parse_mode='Markdown')
            else:
                self.bot.reply_to(message, "No logs found")
        
        @self.bot.message_handler(commands=['list'])
        def list_bots(message):
            with self.process_manager.db.connection() as conn:
                bots = conn.execute("""
                    SELECT bot_id, status, start_time 
                    FROM bots 
                    WHERE user_id = ? 
                    ORDER BY created_at DESC
                """, (message.from_user.id,)).fetchall()
            
            if not bots:
                self.bot.reply_to(message, "You have no bots")
                return
            
            text = "🤖 *Your Bots*\n\n"
            for bot in bots:
                status_emoji = "✅" if bot['status'] == 'running' else "⭕"
                text += f"{status_emoji} `{bot['bot_id']}` - {bot['status']}\n"
                if bot['start_time']:
                    text += f"   Started: {bot['start_time'][:19]}\n"
            
            self.bot.reply_to(message, text, parse_mode='Markdown')
        
        @self.bot.message_handler(commands=['help'])
        def help_command(message):
            start(message)
        
        # Admin commands
        @self.bot.message_handler(commands=['admin'])
        def admin_panel(message):
            if message.from_user.id not in Config.ADMIN_IDS:
                self.bot.reply_to(message, "❌ Admin access required")
                return
            
            text = """
🔧 *Admin Panel*

/ban <user_id> [reason] - Ban user
/unban <user_id> - Unban user
/kill <bot_id> - Force kill bot
/stats - System statistics
/banned - List banned users
            """
            self.bot.reply_to(message, text, parse_mode='Markdown')
        
        @self.bot.message_handler(commands=['ban'])
        def ban_user(message):
            if message.from_user.id not in Config.ADMIN_IDS:
                return
            
            args = message.text.split(maxsplit=2)
            if len(args) < 2:
                self.bot.reply_to(message, "Usage: /ban <user_id> [reason]")
                return
            
            user_id = int(args[1])
            reason = args[2] if len(args) > 2 else "No reason provided"
            
            with self.process_manager.db.connection() as conn:
                conn.execute("""
                    INSERT OR REPLACE INTO banned_users (user_id, reason, banned_by)
                    VALUES (?, ?, ?)
                """, (user_id, reason, message.from_user.id))
                
                # Stop all user's bots
                bots = conn.execute(
                    "SELECT bot_id FROM bots WHERE user_id = ? AND status = 'running'",
                    (user_id,)
                ).fetchall()
                
                for bot in bots:
                    self.process_manager.stop_bot(bot['bot_id'], user_id)
            
            self.bot.reply_to(message, f"✅ User {user_id} banned")
        
        @self.bot.message_handler(commands=['unban'])
        def unban_user(message):
            if message.from_user.id not in Config.ADMIN_IDS:
                return
            
            args = message.text.split()
            if len(args) < 2:
                self.bot.reply_to(message, "Usage: /unban <user_id>")
                return
            
            user_id = int(args[1])
            
            with self.process_manager.db.connection() as conn:
                conn.execute(
                    "DELETE FROM banned_users WHERE user_id = ?",
                    (user_id,)
                )
            
            self.bot.reply_to(message, f"✅ User {user_id} unbanned")
        
        @self.bot.message_handler(commands=['kill'])
        def kill_bot(message):
            if message.from_user.id not in Config.ADMIN_IDS:
                return
            
            args = message.text.split()
            if len(args) < 2:
                self.bot.reply_to(message, "Usage: /kill <bot_id>")
                return
            
            bot_id = args[1]
            
            with self.process_manager.db.connection() as conn:
                bot = conn.execute(
                    "SELECT user_id FROM bots WHERE bot_id = ?",
                    (bot_id,)
                ).fetchone()
                
                if bot:
                    self.process_manager.stop_bot(bot_id, bot['user_id'])
                    self.bot.reply_to(message, f"✅ Bot {bot_id} killed")
                else:
                    self.bot.reply_to(message, "❌ Bot not found")
        
        @self.bot.message_handler(commands=['stats'])
        def stats(message):
            if message.from_user.id not in Config.ADMIN_IDS:
                return
            
            with self.process_manager.db.connection() as conn:
                total_bots = conn.execute("SELECT COUNT(*) as count FROM bots").fetchone()['count']
                running_bots = conn.execute("SELECT COUNT(*) as count FROM bots WHERE status = 'running'").fetchone()['count']
                total_users = conn.execute("SELECT COUNT(DISTINCT user_id) as count FROM bots").fetchone()['count']
                banned_users = conn.execute("SELECT COUNT(*) as count FROM banned_users").fetchone()['count']
            
            text = f"""
📊 *System Statistics*

Total Bots: {total_bots}
Running Bots: {running_bots}
Total Users: {total_users}
Banned Users: {banned_users}
Active Containers: {len(self.process_manager.active_bots)}
            """
            self.bot.reply_to(message, text, parse_mode='Markdown')
        
        @self.bot.message_handler(commands=['banned'])
        def banned_list(message):
            if message.from_user.id not in Config.ADMIN_IDS:
                return
            
            with self.process_manager.db.connection() as conn:
                banned = conn.execute("""
                    SELECT user_id, reason, banned_at 
                    FROM banned_users 
                    ORDER BY banned_at DESC
                """).fetchall()
            
            if not banned:
                self.bot.reply_to(message, "No banned users")
                return
            
            text = "🚫 *Banned Users*\n\n"
            for user in banned:
                text += f"User: {user['user_id']}\nReason: {user['reason']}\nBanned: {user['banned_at'][:19]}\n\n"
            
            self.bot.reply_to(message, text, parse_mode='Markdown')
        
        @self.bot.message_handler(func=lambda message: True)
        def echo_all(message):
            self.bot.reply_to(message, "Unknown command. Use /help for available commands")
    
    def start(self):
        """Start the bot"""
        print("🤖 Starting Telegram Bot...")
        self.bot.infinity_polling()

# ============================================================================
# WEB ADMIN PANEL (Flask)
# ============================================================================

class AdminWebPanel:
    """Flask web admin panel"""
    
    def __init__(self, process_manager: ProcessManager):
        self.process_manager = process_manager
        self.app = Flask(__name__)
        self.app.secret_key = os.urandom(24)
        CORS(self.app)
        self.setup_routes()
    
    def setup_routes(self):
        """Setup Flask routes"""
        
        @self.app.route('/')
        def index():
            return render_template('admin.html')
        
        @self.app.route('/api/bots')
        def get_bots():
            with self.process_manager.db.connection() as conn:
                bots = conn.execute("""
                    SELECT bot_id, user_id, username, status, start_time, created_at
                    FROM bots
                    ORDER BY created_at DESC
                    LIMIT 100
                """).fetchall()
            
            return jsonify([dict(bot) for bot in bots])
        
        @self.app.route('/api/stats')
        def get_stats():
            with self.process_manager.db.connection() as conn:
                stats = {
                    'total_bots': conn.execute("SELECT COUNT(*) as count FROM bots").fetchone()['count'],
                    'running_bots': conn.execute("SELECT COUNT(*) as count FROM bots WHERE status = 'running'").fetchone()['count'],
                    'total_users': conn.execute("SELECT COUNT(DISTINCT user_id) as count FROM bots").fetchone()['count'],
                    'banned_users': conn.execute("SELECT COUNT(*) as count FROM banned_users").fetchone()['count']
                }
            
            # System stats
            stats['cpu_percent'] = psutil.cpu_percent()
            stats['memory_percent'] = psutil.virtual_memory().percent
            
            return jsonify(stats)
        
        @self.app.route('/api/kill/<bot_id>', methods=['POST'])
        def kill_bot(bot_id):
            with self.process_manager.db.connection() as conn:
                bot = conn.execute(
                    "SELECT user_id FROM bots WHERE bot_id = ?",
                    (bot_id,)
                ).fetchone()
                
                if bot:
                    self.process_manager.stop_bot(bot_id, bot['user_id'])
                    return jsonify({'success': True, 'message': 'Bot killed'})
                
                return jsonify({'success': False, 'message': 'Bot not found'}), 404
        
        @self.app.route('/api/ban/<int:user_id>', methods=['POST'])
        def ban_user(user_id):
            reason = request.json.get('reason', 'Banned by admin')
            
            with self.process_manager.db.connection() as conn:
                conn.execute("""
                    INSERT OR REPLACE INTO banned_users (user_id, reason, banned_by)
                    VALUES (?, ?, ?)
                """, (user_id, reason, 0))
                
                # Stop all user's bots
                bots = conn.execute(
                    "SELECT bot_id FROM bots WHERE user_id = ? AND status = 'running'",
                    (user_id,)
                ).fetchall()
                
                for bot in bots:
                    self.process_manager.stop_bot(bot['bot_id'], user_id)
            
            return jsonify({'success': True, 'message': f'User {user_id} banned'})
    
    def run(self, host='0.0.0.0', port=5000):
        """Run web server"""
        self.app.run(host=host, port=port, debug=False)

# ============================================================================
# MAIN APPLICATION
# ============================================================================

class TelegramBotRunner:
    """Main application class"""
    
    def __init__(self):
        # Initialize components
        self.db = Database(Config.DATABASE_FILE)
        self.docker_manager = DockerManager()
        self.process_manager = ProcessManager(self.db, self.docker_manager)
        self.rate_limiter = RateLimiter()
        self.telegram_handler = TelegramBotHandler(self.process_manager, self.rate_limiter)
        self.web_admin = AdminWebPanel(self.process_manager)
        
        # Setup logging
        logging.basicConfig(
            level=logging.INFO,
            format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
            handlers=[
                logging.FileHandler('bot_runner.log'),
                logging.StreamHandler()
            ]
        )
        
        self.logger = logging.getLogger(__name__)
    
    def start(self):
        """Start all services"""
        self.logger.info("=" * 60)
        self.logger.info("🚀 Starting Telegram Bot Runner Platform")
        self.logger.info("=" * 60)
        
        # Validate config
        try:
            Config.validate()
        except ValueError as e:
            self.logger.error(f"Configuration error: {e}")
            return
        
        # Start web admin in separate thread
        web_thread = threading.Thread(target=self.web_admin.run, daemon=True)
        web_thread.start()
        self.logger.info("✅ Web admin panel started on http://localhost:5000")
        
        # Start Telegram bot
        self.logger.info("🤖 Starting Telegram bot...")
        self.telegram_handler.start()
    
    def stop(self):
        """Stop all services"""
        self.logger.info("Stopping services...")
        # Cleanup would go here
        sys.exit(0)

# ============================================================================
# ENTRY POINT
# ============================================================================

if __name__ == "__main__":
    # Create HTML template for admin panel
    os.makedirs('templates', exist_ok=True)
    
    with open('templates/admin.html', 'w') as f:
        f.write("""
<!DOCTYPE html>
<html>
<head>
    <title>Bot Runner Admin Panel</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, Ubuntu, sans-serif;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            min-height: 100vh;
            padding: 20px;
        }
        .container {
            max-width: 1400px;
            margin: 0 auto;
        }
        .header {
            background: white;
            border-radius: 10px;
            padding: 20px;
            margin-bottom: 20px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
        }
        h1 { color: #333; margin-bottom: 10px; }
        .stats {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 20px;
            margin-bottom: 30px;
        }
        .stat-card {
            background: white;
            border-radius: 10px;
            padding: 20px;
            text-align: center;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
        }
        .stat-value {
            font-size: 2em;
            font-weight: bold;
            color: #667eea;
        }
        .stat-label {
            color: #666;
            margin-top: 10px;
        }
        .bots-table {
            background: white;
            border-radius: 10px;
            overflow: hidden;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
        }
        table {
            width: 100%;
            border-collapse: collapse;
        }
        th, td {
            padding: 12px;
            text-align: left;
            border-bottom: 1px solid #eee;
        }
        th {
            background: #f5f5f5;
            font-weight: 600;
            color: #333;
        }
        .status-running { color: #10b981; font-weight: bold; }
        .status-stopped { color: #6b7280; }
        .status-error { color: #ef4444; }
        button {
            background: #ef4444;
            color: white;
            border: none;
            padding: 5px 10px;
            border-radius: 5px;
            cursor: pointer;
            font-size: 12px;
        }
        button:hover { background: #dc2626; }
        .refresh-btn {
            background: #667eea;
            padding: 10px 20px;
            margin-bottom: 20px;
            font-size: 14px;
        }
        .refresh-btn:hover { background: #5a67d8; }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🤖 Telegram Bot Runner - Admin Panel</h1>
            <p>Manage and monitor all deployed bots</p>
        </div>
        
        <div class="stats" id="stats">
            <div class="stat-card">
                <div class="stat-value" id="total-bots">-</div>
                <div class="stat-label">Total Bots</div>
            </div>
            <div class="stat-card">
                <div class="stat-value" id="running-bots">-</div>
                <div class="stat-label">Running Bots</div>
            </div>
            <div class="stat-card">
                <div class="stat-value" id="total-users">-</div>
                <div class="stat-label">Total Users</div>
            </div>
            <div class="stat-card">
                <div class="stat-value" id="banned-users">-</div>
                <div class="stat-label">Banned Users</div>
            </div>
            <div class="stat-card">
                <div class="stat-value" id="cpu-usage">-</div>
                <div class="stat-label">CPU Usage</div>
            </div>
            <div class="stat-card">
                <div class="stat-value" id="memory-usage">-</div>
                <div class="stat-label">Memory Usage</div>
            </div>
        </div>
        
        <button class="refresh-btn" onclick="refreshData()">🔄 Refresh</button>
        
        <div class="bots-table">
            <table>
                <thead>
                    <tr>
                        <th>Bot ID</th>
                        <th>User ID</th>
                        <th>Username</th>
                        <th>Status</th>
                        <th>Started</th>
                        <th>Actions</th>
                    </tr>
                </thead>
                <tbody id="bots-table-body">
                    <tr><td colspan="6">Loading...</td></tr>
                </tbody>
            </table>
        </div>
    </div>
    
    <script>
        async function refreshData() {
            // Load stats
            const statsRes = await fetch('/api/stats');
            const stats = await statsRes.json();
            document.getElementById('total-bots').textContent = stats.total_bots;
            document.getElementById('running-bots').textContent = stats.running_bots;
            document.getElementById('total-users').textContent = stats.total_users;
            document.getElementById('banned-users').textContent = stats.banned_users;
            document.getElementById('cpu-usage').textContent = stats.cpu_percent + '%';
            document.getElementById('memory-usage').textContent = stats.memory_percent + '%';
            
            // Load bots
            const botsRes = await fetch('/api/bots');
            const bots = await botsRes.json();
            
            const tbody = document.getElementById('bots-table-body');
            if (bots.length === 0) {
                tbody.innerHTML = '<tr><td colspan="6">No bots found</td></tr>';
                return;
            }
            
            tbody.innerHTML = bots.map(bot => `
                <tr>
                    <td><code>${bot.bot_id}</code></td>
                    <td>${bot.user_id}</td>
                    <td>${bot.username || 'N/A'}</td>
                    <td class="status-${bot.status}">${bot.status.toUpperCase()}</td>
                    <td>${bot.start_time ? new Date(bot.start_time).toLocaleString() : 'N/A'}</td>
                    <td>
                        <button onclick="killBot('${bot.bot_id}')">Kill</button>
                        <button onclick="banUser(${bot.user_id})">Ban User</button>
                    </td>
                </tr>
            `).join('');
        }
        
        async function killBot(botId) {
            if (!confirm(`Are you sure you want to kill bot ${botId}?`)) return;
            
            const res = await fetch(`/api/kill/${botId}`, { method: 'POST' });
            const data = await res.json();
            if (data.success) {
                alert('Bot killed successfully');
                refreshData();
            } else {
                alert('Failed to kill bot');
            }
        }
        
        async function banUser(userId) {
            const reason = prompt('Enter ban reason:', 'Violation of terms');
            if (!reason) return;
            
            const res = await fetch(`/api/ban/${userId}`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ reason })
            });
            const data = await res.json();
            if (data.success) {
                alert(`User ${userId} banned`);
                refreshData();
            } else {
                alert('Failed to ban user');
            }
        }
        
        // Refresh every 10 seconds
        refreshData();
        setInterval(refreshData, 10000);
    </script>
</body>
</html>
        """)
    
    # Create requirements file
    with open('requirements.txt', 'w') as f:
        f.write("""
flask==2.3.3
flask-cors==4.0.0
pytelegrambotapi==4.12.0
docker==6.1.3
redis==5.0.0
psutil==5.9.5
python-dotenv==1.0.0
sqlalchemy==2.0.20
        """.strip())
    
    # Create Dockerfile for bot containers
    os.makedirs('docker', exist_ok=True)
    with open('docker/Dockerfile.bot', 'w') as f:
        f.write("""
FROM python:3.9-slim

RUN pip install pytelegrambotapi python-telegram-bot requests

RUN useradd -m -u 1000 botuser

WORKDIR /app

USER botuser

CMD ["python", "bot.py"]
        """.strip())
    
    # Run application
    runner = TelegramBotRunner()
    
    try:
        runner.start()
    except KeyboardInterrupt:
        print("\n👋 Shutting down...")
        runner.stop()